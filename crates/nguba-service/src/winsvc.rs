//! Intégration avec le gestionnaire de services Windows (SCM).

use crate::{start_protection, SERVICE_NAME};
use anyhow::{Context, Result};
use nguba_monitor::config::Config;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Appelé quand Windows lance le service : rend la main au SCM.
pub fn run_dispatcher(cfg_path: PathBuf) -> Result<()> {
    let _ = CONFIG_PATH.set(cfg_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("à lancer par Windows (utilisez `install` puis `start`, ou `console` pour tester)")
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = service_body() {
        // Pas de console pour un service : on écrit l'erreur à côté des données.
        let _ = std::fs::write(error_file(), format!("{e:#}"));
    }
}

fn error_file() -> PathBuf {
    nguba_monitor::config::data_dir().join("service-error.txt")
}

fn svc_status(state: ServiceState, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::PRESHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(if state == ServiceState::StopPending { 20 } else { 10 }),
        process_id: None,
    }
}

/// Signe de vie envoyé à Windows pendant le démarrage : la compilation des règles
/// et l'ouverture du coffre peuvent dépasser une minute sur un PC lent.
struct StartPulse {
    stop: mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl StartPulse {
    fn begin(handle: service_control_handler::ServiceStatusHandle) -> std::io::Result<Self> {
        let (stop, rx) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new().name("start-pulse".into()).spawn(move || {
            let mut n = 1;
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(2)) {
                let mut st = svc_status(ServiceState::StartPending, 0);
                st.checkpoint = n;
                n += 1;
                let _ = handle.set_service_status(st);
            }
        })?;
        Ok(Self { stop, thread })
    }

    /// À appeler avant d'annoncer un autre état : aucun « en démarrage » ne peut suivre.
    fn end(self) {
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}

/// Nos programmes, pour reconnaître leurs plantages dans le journal de Windows.
const OUR_EXES: &[&str] = &["nguba-service.exe", "nguba.exe", "nguba-ui.exe"];

/// Explique, d'après le journal de Windows, pourquoi la protection précédente
/// ne s'est pas arrêtée proprement (redémarrage de l'ordinateur, coupure,
/// écran bleu, plantage, ou arrêt forcé), puis l'inscrit au journal.
fn report_previous_stop(prev: crate::selfprotect::PreviousRun, planned: Option<String>) {
    use nguba_monitor::winevents;
    if let Some(reason) = planned {
        crate::log_event(&nguba_monitor::MonitorEvent::SelfProtection {
            time: nguba_monitor::now_secs(),
            kind: "planned".into(),
            detail: format!("La protection a été arrêtée puis relancée volontairement ({reason}). Rien d'anormal."),
            title: Some("Protection relancée après une mise à jour".into()),
            severity: Some("info".into()),
            cause: None,
        });
        return;
    }
    let boot = winevents::boot_time();
    let days = ((nguba_monitor::now_secs().saturating_sub(prev.last_alive)) / 86_400 + 2).min(60);
    let events = winevents::recent(days, SERVICE_NAME, OUR_EXES).unwrap_or_default();
    let d = winevents::diagnose(prev.last_alive, boot, &events);
    crate::log_event(&nguba_monitor::MonitorEvent::SelfProtection {
        time: nguba_monitor::now_secs(),
        kind: d.kind.into(),
        detail: d.detail,
        title: Some(d.title),
        severity: Some(d.severity.into()),
        cause: d.cause,
    });
}

fn service_body() -> Result<()> {
    let data = nguba_monitor::config::data_dir();
    let _ = std::fs::create_dir_all(&data);
    let (tx, rx) = mpsc::channel();
    let data2 = data.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            // Arrêt demandé (par l'utilisateur, une mise à jour ou l'arrêt de
            // Windows) : on le note tout de suite. Si Windows coupe le service avant
            // la fin du rangement, ce ne sera pas pris pour un arrêt forcé.
            crate::selfprotect::end(&data2);
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(svc_status(ServiceState::StartPending, 0))?;
    // L'erreur d'un ancien démarrage ne doit pas être prise pour celle-ci.
    let _ = std::fs::remove_file(error_file());
    let pulse = StartPulse::begin(handle)?;
    crate::startup::begin();

    // Autoprotection : processus et dossier de données verrouillés, arrêt anormal détecté.
    let started = nguba_monitor::now_secs();
    let previous = crate::selfprotect::begin(&data);
    let planned = crate::selfprotect::take_planned_stop(&data);
    let mut notes = Vec::new();
    let mut errs = crate::selfprotect::harden_data(&data);
    if let Err(e) = crate::selfprotect::harden_process() {
        errs.push(format!("processus : {e}"));
    }
    if !errs.is_empty() {
        notes.push(("harden_failed", errs.join(" ; ")));
    }
    crate::startup::step("droits des dossiers");

    let cfg_path = CONFIG_PATH.get().cloned().unwrap_or_else(|| nguba_monitor::config::data_dir().join("config.json"));
    let result = Config::load_or_create(&cfg_path)
        .map_err(anyhow::Error::from)
        .and_then(|cfg| start_protection(&cfg, Some(&cfg_path), false));
    pulse.end();
    crate::startup::save(&data);
    let monitor = match result {
        Ok(m) => m,
        Err(e) => {
            crate::selfprotect::end(&data);
            // Écrite avant d'annoncer l'arrêt : `enable` la lit aussitôt.
            let _ = std::fs::write(error_file(), format!("{e:#}"));
            handle.set_service_status(svc_status(ServiceState::Stopped, 1))?;
            return Err(e);
        }
    };
    handle.set_service_status(svc_status(ServiceState::Running, 0))?;
    for (kind, detail) in notes {
        crate::log_event(&nguba_monitor::MonitorEvent::SelfProtection { time: nguba_monitor::now_secs(), kind: kind.into(), detail, title: None, severity: None, cause: None });
    }
    if let Some(prev) = previous {
        // La lecture du journal de Windows peut prendre une seconde : hors du démarrage.
        let _ = std::thread::Builder::new().name("previous-stop".into()).spawn(move || report_previous_stop(prev, planned));
    }

    // Attend l'ordre d'arrêt, avec un signe de vie chaque minute.
    while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(60)) {
        crate::selfprotect::heartbeat(&data, started);
    }
    handle.set_service_status(svc_status(ServiceState::StopPending, 0))?;
    crate::selfprotect::end(&data);
    // Le rangement (fin des analyses en cours, des téléchargements...) est borné :
    // au-delà de 15 s, on rend la main à Windows, qui termine le processus.
    let (done_tx, done_rx) = mpsc::channel();
    let _ = std::thread::Builder::new().name("stop".into()).spawn(move || {
        monitor.stop();
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(Duration::from_secs(15));
    handle.set_service_status(svc_status(ServiceState::Stopped, 0))?;
    Ok(())
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .context("accès au gestionnaire de services refusé (lancez la console en administrateur)")
}

fn service_info(exe: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("NGUBA - Protection en temps réel"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    }
}

/// Windows relance le service s'il s'arrête sans qu'on le lui demande (tué, planté).
fn set_recovery(svc: &windows_service::service::Service) {
    use windows_service::service::{ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod};
    let restart = |s| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(s) };
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(2), restart(5), restart(30)]),
    });
    let _ = svc.set_failure_actions_on_non_crash_failures(true);
}

/// Programme à enregistrer pour le service : l'exécutable courant s'il est déjà dans
/// %ProgramFiles%, sinon une copie placée dans %ProgramFiles%\NGUBA (un service
/// SYSTEM ne doit jamais tourner depuis un dossier modifiable par un utilisateur).
fn service_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let pf = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles")).map(PathBuf::from);
    let Some(target) = crate::selfprotect::secure_target(&exe, pf.as_deref()) else {
        return Ok(exe);
    };
    if crate::selfprotect::same_file_content(&exe, &target) {
        return Ok(target);
    }
    if let Some(d) = target.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("création de {}", d.display()))?;
    }
    // Le service peut encore tourner depuis l'ancienne copie : on l'arrête d'abord.
    crate::selfprotect::plan_stop(&nguba_monitor::config::data_dir(), "installation d'une nouvelle version du service");
    if let Ok(m) = manager(ServiceManagerAccess::CONNECT) {
        if let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
            settle(&svc);
            if svc.query_status().map(|s| s.current_state != ServiceState::Stopped).unwrap_or(false) {
                let _ = svc.stop();
                let _ = wait_for(&svc, ServiceState::Stopped);
            }
        }
    }
    let mut last = None;
    for _ in 0..20 {
        match std::fs::copy(&exe, &target) {
            Ok(_) => return Ok(target),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(anyhow::anyhow!("copie du service vers {} impossible : {}", target.display(), last.map(|e| e.to_string()).unwrap_or_default()))
}

pub fn install() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let exe = service_exe()?;
    let svc = m.create_service(&service_info(exe.clone()), ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    svc.set_description("Analyse les nouveaux fichiers et met les menaces en quarantaine.")?;
    set_recovery(&svc);
    println!("Service {SERVICE_NAME} installé ({}).", exe.display());
    println!("Démarrez-le avec : nguba-service start");
    Ok(())
}

/// Retire le service de l'ancienne version (« CubicDefender », jusqu'à la 0.16)
/// et sa copie sous Program Files, pour qu'une seule protection tourne.
pub fn remove_legacy_service() {
    let Ok(m) = manager(ServiceManagerAccess::CONNECT) else { return };
    let old = nguba_engine::legacy::OLD_SERVICE;
    if let Ok(svc) = m.open_service(old, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        if svc.query_status().map(|s| s.current_state != ServiceState::Stopped).unwrap_or(false) {
            let _ = svc.stop();
            let _ = wait_for(&svc, ServiceState::Stopped);
        }
        if svc.delete().is_ok() {
            println!("Ancien service {old} (CUBIC DEFENDER) retiré.");
        }
        drop(svc);
        // Laisse le gestionnaire de services libérer le programme.
        std::thread::sleep(Duration::from_millis(500));
    }
    let pf = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles")).map(PathBuf::from);
    if let Some(dir) = pf.map(|p| p.join(nguba_engine::legacy::OLD_PROGRAM_DIR)) {
        for n in ["cubic-defender-service.exe", "cubic-defender-service.exe.old"] {
            let _ = std::fs::remove_file(dir.join(n));
        }
        // Supprimé seulement s'il est vide (une installation complète de l'ancienne
        // version s'y trouve peut-être encore : l'installateur s'en charge).
        let _ = std::fs::remove_dir(&dir);
    }
}

pub fn uninstall() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        for _ in 0..50 {
            if svc.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    svc.delete()?;
    println!("Service {SERVICE_NAME} désinstallé.");
    Ok(())
}

/// Un service en cours de démarrage n'accepte pas l'arrêt : on attend qu'il ait fini.
fn settle(svc: &windows_service::service::Service) {
    if svc.query_status().is_ok_and(|s| s.current_state == ServiceState::StartPending) {
        let _ = wait_for(svc, ServiceState::Running);
    }
}

/// Attend un arrêt, ou la fin d'un démarrage. Un service encore « en démarrage »
/// n'est pas en panne : on lui laisse `START_LIMIT`. S'il s'arrête, inutile
/// d'attendre : on donne la cause qu'il a notée.
fn wait_for(svc: &windows_service::service::Service, want: ServiceState) -> Result<()> {
    const STOP_LIMIT: Duration = Duration::from_secs(20);
    const START_LIMIT: Duration = Duration::from_secs(240);
    let begin = std::time::Instant::now();
    loop {
        let state = svc.query_status()?.current_state;
        if state == want {
            return Ok(());
        }
        if want == ServiceState::Running {
            if state == ServiceState::Stopped {
                let why = std::fs::read_to_string(error_file()).unwrap_or_default();
                let why = if why.trim().is_empty() { "il s'est arrêté sans donner de raison".to_string() } else { why.trim().to_string() };
                anyhow::bail!("la protection n'a pas démarré : {why}");
            }
            if begin.elapsed() > START_LIMIT {
                anyhow::bail!("la protection démarre toujours après {} minutes ; regardez l'accueil de NGUBA dans un moment", START_LIMIT.as_secs() / 60);
            }
        } else if begin.elapsed() > STOP_LIMIT {
            anyhow::bail!("le service n'a pas atteint l'état {want:?}");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub fn start() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    svc.start(&[] as &[&OsStr])?;
    wait_for(&svc, ServiceState::Running)?;
    println!("Service démarré : la protection en temps réel est active.");
    Ok(())
}

pub fn stop() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    svc.stop()?;
    wait_for(&svc, ServiceState::Stopped)?;
    println!("Service arrêté.");
    Ok(())
}

pub fn status() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    match m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(svc) => println!("Service {SERVICE_NAME} : {:?}", svc.query_status()?.current_state),
        Err(_) => println!("Service {SERVICE_NAME} : non installé"),
    }
    Ok(())
}

/// Le service enregistré pointe-t-il vers cet exécutable ? (Un ancien essai
/// lancé depuis un autre dossier, supprimé depuis, donnait « fichier introuvable ».)
fn points_to(configured: &std::path::Path, exe: &std::path::Path) -> bool {
    let c = configured.to_string_lossy().to_lowercase();
    let c = c.trim().trim_start_matches('"');
    let e = exe.to_string_lossy().to_lowercase();
    c.starts_with(e.as_str())
}

/// Installe le service s'il n'existe pas (ou le répare s'il pointe vers un
/// autre dossier), puis le démarre s'il ne tourne pas.
pub fn enable() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    if m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_err() {
        install()?;
    }
    let svc = m.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG,
    )?;
    let exe = service_exe()?;
    let configured = svc.query_config()?.executable_path;
    set_recovery(&svc);
    settle(&svc);
    if !points_to(&configured, &exe) {
        println!("Le service pointait vers {} : il utilise maintenant {}.", configured.display(), exe.display());
        if svc.query_status()?.current_state != ServiceState::Stopped {
            let _ = svc.stop();
            let _ = wait_for(&svc, ServiceState::Stopped);
        }
        svc.change_config(&service_info(exe.clone())).context("mise à jour du service impossible")?;
    }
    if svc.query_status()?.current_state != ServiceState::Running {
        svc.start(&[] as &[&OsStr]).map_err(|e| {
            let missing = matches!(&e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(2));
            if missing {
                anyhow::anyhow!("démarrage impossible : le programme du service est introuvable ({}). Réinstallez NGUBA.", exe.display())
            } else {
                anyhow::anyhow!("démarrage du service impossible : {e}")
            }
        })?;
        wait_for(&svc, ServiceState::Running)?;
    }
    println!("Protection en temps réel active.");
    Ok(())
}

/// Arrête le service s'il tourne (sans le désinstaller).
pub fn disable() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) else {
        println!("Service non installé.");
        return Ok(());
    };
    settle(&svc);
    if svc.query_status()?.current_state != ServiceState::Stopped {
        svc.stop()?;
        wait_for(&svc, ServiceState::Stopped)?;
    }
    println!("Protection en temps réel désactivée.");
    Ok(())
}

/// Installe une nouvelle version de l'application : revérifie la signature et
/// les empreintes (le dossier préparé est modifiable par l'utilisateur), arrête
/// la protection, remplace les programmes puis relance la protection.
pub fn app_update(staged: &std::path::Path, install_dir: &std::path::Path) -> Result<()> {
    // Vérification une seule fois, octets gardés en mémoire (CD-01), version
    // plus récente que celle-ci exigée (CD-05).
    let v = nguba_update::app::verify_staged(staged, nguba_engine::bundle::PUBLIC_KEY_HEX, env!("CARGO_PKG_VERSION")).map_err(anyhow::Error::msg)?;
    let m = manager(ServiceManagerAccess::CONNECT)?;
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS).ok();
    if let Some(s) = &svc {
        settle(s);
    }
    let was_running = svc.as_ref().is_some_and(|s| s.query_status().map(|st| st.current_state == ServiceState::Running).unwrap_or(false));
    if let (Some(s), true) = (&svc, was_running) {
        crate::selfprotect::plan_stop(&nguba_monitor::config::data_dir(), &format!("mise à jour de NGUBA vers la version {}", v.release.version));
        let _ = s.stop();
        wait_for(s, ServiceState::Stopped)?;
    }
    let done = nguba_update::app::install_files(&v, install_dir).map_err(anyhow::Error::msg)?;
    println!("Version {} installée : {}.", v.release.version, done.join(", "));
    if was_running {
        // Le programme du service n'est jamais lancé depuis le dossier de
        // l'application (modifiable par l'utilisateur en version portable) :
        // les octets vérifiés sont écrits directement dans %ProgramFiles%\NGUBA
        // (réservé aux administrateurs) et lancés depuis là.
        let installed = install_dir.join("nguba-service.exe");
        let pf = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles")).map(PathBuf::from);
        let runner = match crate::selfprotect::secure_target(&installed, pf.as_deref()) {
            Some(secure) => {
                if let Some(bytes) = v.bytes("nguba-service.exe") {
                    if let Some(d) = secure.parent() {
                        std::fs::create_dir_all(d)?;
                    }
                    let mut last = None;
                    for _ in 0..20 {
                        match std::fs::write(&secure, bytes) {
                            Ok(()) => {
                                last = None;
                                break;
                            }
                            Err(e) => last = Some(e),
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    if let Some(e) = last {
                        anyhow::bail!("copie du service vers {} impossible : {e}", secure.display());
                    }
                }
                if secure.is_file() { secure } else { installed }
            }
            None => installed,
        };
        let st = std::process::Command::new(&runner).arg("enable").status()?;
        if !st.success() {
            anyhow::bail!("la nouvelle version est installée mais la protection n'a pas redémarré : activez-la depuis l'accueil");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_path_comparison() {
        use std::path::Path;
        let exe = Path::new(r"C:\Program Files\NGUBA\nguba-service.exe");
        assert!(super::points_to(Path::new(r#""C:\Program Files\NGUBA\nguba-service.exe" service"#), exe));
        assert!(super::points_to(Path::new(r"c:\program files\nguba\nguba-service.exe service"), exe));
        assert!(!super::points_to(Path::new(r"C:\Users\x\Downloads\v0.3.0\nguba-service.exe service"), exe));
    }
}

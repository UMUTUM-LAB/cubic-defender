//! Intégration avec le gestionnaire de services Windows (SCM).

use crate::{start_protection, SERVICE_NAME};
use anyhow::{Context, Result};
use cubic_monitor::config::Config;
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
        let _ = std::fs::write(cubic_monitor::config::data_dir().join("service-error.txt"), format!("{e:#}"));
    }
}

fn svc_status(state: ServiceState, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_body() -> Result<()> {
    let (tx, rx) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(svc_status(ServiceState::StartPending, 0))?;

    let cfg_path = CONFIG_PATH.get().cloned().unwrap_or_else(|| cubic_monitor::config::data_dir().join("config.json"));
    let result = Config::load_or_create(&cfg_path)
        .map_err(anyhow::Error::from)
        .and_then(|cfg| start_protection(&cfg, false));
    let monitor = match result {
        Ok(m) => m,
        Err(e) => {
            handle.set_service_status(svc_status(ServiceState::Stopped, 1))?;
            return Err(e);
        }
    };
    handle.set_service_status(svc_status(ServiceState::Running, 0))?;

    let _ = rx.recv(); // attend l'ordre d'arrêt
    handle.set_service_status(svc_status(ServiceState::StopPending, 0))?;
    monitor.stop();
    handle.set_service_status(svc_status(ServiceState::Stopped, 0))?;
    Ok(())
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .context("accès au gestionnaire de services refusé (lancez la console en administrateur)")
}

pub fn install() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let exe = std::env::current_exe()?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("CUBIC DEFENDER - Protection en temps réel"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = m.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    svc.set_description("Analyse les nouveaux fichiers et met les menaces en quarantaine.")?;
    println!("Service {SERVICE_NAME} installé ({}).", exe.display());
    println!("Démarrez-le avec : cubic-defender-service start");
    Ok(())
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

fn wait_for(svc: &windows_service::service::Service, want: ServiceState) -> Result<()> {
    for _ in 0..100 {
        if svc.query_status()?.current_state == want {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    anyhow::bail!("le service n'a pas atteint l'état {want:?} (voir %ProgramData%\\CubicDefender\\service-error.txt)")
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

/// Installe le service s'il n'existe pas, puis le démarre s'il ne tourne pas.
pub fn enable() -> Result<()> {
    let m = manager(ServiceManagerAccess::CONNECT)?;
    if m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_err() {
        install()?;
    }
    let svc = m.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    if svc.query_status()?.current_state != ServiceState::Running {
        svc.start(&[] as &[&OsStr])?;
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
    if svc.query_status()?.current_state != ServiceState::Stopped {
        svc.stop()?;
        wait_for(&svc, ServiceState::Stopped)?;
    }
    println!("Protection en temps réel désactivée.");
    Ok(())
}

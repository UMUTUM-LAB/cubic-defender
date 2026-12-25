//! `nguba-service.exe` : protection en temps réel.
//!
//! - `console`   : lance la surveillance dans la fenêtre actuelle (pour tester).
//! - `install`   : installe le service Windows « Nguba » (démarrage auto).
//! - `start` / `stop` / `status` / `uninstall` : gestion du service.
//! - `service`   : point d'entrée appelé par Windows, pas à lancer à la main.
//!
//! Chaque détection est ajoutée (une ligne JSON) à
//! `%ProgramData%\Nguba\events.jsonl`.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nguba_engine::quarantine::Quarantine;
use nguba_engine::Engine;
use nguba_monitor::config::{data_dir, Config};
use nguba_monitor::{Monitor, MonitorEvent, MonitorOptions};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod planner;
mod selfprotect;
mod shield;
#[cfg_attr(not(windows), allow(dead_code))]
mod startup;
mod traffic;
#[cfg(windows)]
mod exploitguard;
#[cfg(windows)]
mod amsiwatch;
#[cfg(windows)]
mod winetw;
#[cfg(windows)]
mod winsvc;

pub const SERVICE_NAME: &str = "Nguba";

#[derive(Parser)]
#[command(name = "nguba-service", version, about = "NGUBA - protection en temps réel")]
struct Cli {
    /// Fichier de configuration (par défaut : %ProgramData%\Nguba\config.json)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Lance la surveillance dans cette fenêtre (Ctrl+C pour arrêter)
    Console {
        /// S'arrête tout seul après N secondes (utile pour les tests)
        #[arg(long)]
        for_secs: Option<u64>,
        /// Surveille ces dossiers au lieu de ceux de la configuration
        #[arg(long = "watch")]
        watch: Vec<PathBuf>,
    },
    /// Installe le service Windows (à lancer en administrateur)
    Install,
    /// Désinstalle le service Windows
    Uninstall,
    /// Démarre le service
    Start,
    /// Arrête le service
    Stop,
    /// Affiche l'état du service
    Status,
    /// Installe le service si besoin, puis le démarre (utilisé par l'interface)
    Enable,
    /// Arrête le service s'il tourne (utilisé par l'interface)
    Disable,
    /// Règle les analyses automatiques (utilisé par l'interface, en administrateur)
    Configure {
        /// Analyse planifiée : off, quick ou full
        #[arg(long)]
        schedule: Option<String>,
        /// daily ou weekly
        #[arg(long)]
        frequency: Option<String>,
        /// Jour pour weekly : 1 = lundi ... 7 = dimanche
        #[arg(long)]
        day: Option<u8>,
        /// Heure locale HH:MM
        #[arg(long)]
        time: Option<String>,
        /// Analyse automatique des clés USB : on ou off
        #[arg(long)]
        usb: Option<String>,
        /// Alerte « premier accès à Internet » : on ou off
        #[arg(long)]
        new_apps: Option<String>,
        /// Seuil de l'alerte de fuite de données (Mo envoyés en 10 minutes)
        #[arg(long)]
        exfil_mb: Option<u64>,
        /// Garde anti-exploit : on ou off
        #[arg(long)]
        exploit_guard: Option<String>,
        /// Arrêt des lancements suspects : off, critique ou haute
        #[arg(long)]
        exploit_block: Option<String>,
        /// Score de risque des nouveaux exécutables : on ou off
        #[arg(long)]
        risk: Option<String>,
        /// Seuil d'alerte du score de risque (1-100)
        #[arg(long)]
        risk_alert: Option<u32>,
        /// Seuil de mise en quarantaine du score de risque (0 = jamais)
        #[arg(long)]
        risk_quarantine: Option<u32>,
        /// Coffre de sauvegarde des documents : on ou off
        #[arg(long)]
        vault: Option<String>,
        /// Taille maximale du coffre (Go)
        #[arg(long)]
        vault_gb: Option<u64>,
        /// Restauration automatique après un rançongiciel : on ou off
        #[arg(long)]
        auto_restore: Option<String>,
        /// Bases de signatures communautaires (YARA Forge) : on ou off
        #[arg(long)]
        community_rules: Option<String>,
        /// Garde contre les attaques automatisées (agents d'IA, ARTEX) : on ou off
        #[arg(long)]
        agent_guard: Option<String>,
        /// Fichiers pièges dans les profils : on ou off
        #[arg(long)]
        decoys: Option<String>,
        /// Surveillance des essais de mots de passe en rafale : on ou off
        #[arg(long)]
        logon_watch: Option<String>,
        /// Blocage 24 h des adresses qui essaient des mots de passe en rafale : on ou off
        #[arg(long)]
        auto_block: Option<String>,
        /// Posture adaptative et apprentissage : on ou off
        #[arg(long)]
        adaptive: Option<String>,
    },
    /// Oublie un indicateur appris (fausse alerte) : programme, empreinte ou adresse
    Forget {
        /// exe_path, exe_sha256, ip ou domain
        #[arg(long)]
        kind: String,
        #[arg(long)]
        value: String,
    },
    /// Installe une nouvelle version téléchargée par l'interface (administrateur)
    AppUpdate {
        /// Dossier où l'interface a téléchargé et vérifié la nouvelle version
        #[arg(long)]
        staged: PathBuf,
        /// Dossier des programmes à remplacer
        #[arg(long)]
        install_dir: PathBuf,
    },
    /// Point d'entrée du service (appelé par Windows)
    #[command(hide = true)]
    Service,
}

/// Taille maximale du journal des événements avant rotation.
const LOG_MAX: u64 = 5 * 1024 * 1024;

/// Le service passe en priorité CPU basse : il ne doit jamais
/// ralentir la machine, même pendant une rafale d'analyses.
#[cfg(windows)]
pub fn lower_priority() {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS};
    // Pas de « mode arrière-plan » (E/S très basses) : il retarderait la
    // détection quand le disque est chargé. Priorité CPU inférieure à la normale.
    unsafe {
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    }
}

#[cfg(not(windows))]
pub fn lower_priority() {}

fn main() {
    let cli = Cli::parse_from(nguba_engine::elevout::args());
    if let Err(e) = run(cli) {
        eprintln!("Erreur : {e:#}");
        std::process::exit(2);
    }
}

fn config_path(cli_path: Option<PathBuf>) -> PathBuf {
    cli_path.unwrap_or_else(|| data_dir().join("config.json"))
}

fn run(cli: Cli) -> Result<()> {
    // Reprise des données de l'ancienne version (CUBIC DEFENDER, jusqu'à la 0.16) :
    // l'ancien service est d'abord retiré pour libérer ses fichiers.
    #[cfg(windows)]
    if matches!(cli.command, Command::Install | Command::Enable | Command::Service | Command::AppUpdate { .. }) {
        winsvc::remove_legacy_service();
    }
    nguba_engine::legacy::migrate_machine_data();
    let cfg_path = config_path(cli.config);
    match cli.command {
        Command::Console { for_secs, watch } => {
            let mut cfg = Config::load_or_create(&cfg_path)
                .with_context(|| format!("lecture de {}", cfg_path.display()))?;
            if !watch.is_empty() {
                cfg.watch_paths = watch;
            }
            let monitor = start_protection(&cfg, Some(&cfg_path), true)?;
            match for_secs {
                Some(s) => std::thread::sleep(Duration::from_secs(s)),
                None => loop {
                    std::thread::sleep(Duration::from_secs(3600))
                },
            }
            monitor.stop();
            Ok(())
        }
        Command::Configure { schedule, frequency, day, time, usb, new_apps, exfil_mb, exploit_guard, exploit_block, risk, risk_alert, risk_quarantine, vault, vault_gb, auto_restore, community_rules, agent_guard, decoys, logon_watch, auto_block, adaptive } => {
            let mut cfg = Config::load_or_create(&cfg_path).with_context(|| format!("lecture de {}", cfg_path.display()))?;
            let s = &mut cfg.schedule;
            match schedule.as_deref() {
                None => {}
                Some("off") => s.enabled = false,
                Some(k) => {
                    s.enabled = true;
                    s.kind = k.to_string();
                }
            }
            if let Some(f) = frequency {
                s.frequency = f;
            }
            if let Some(d) = day {
                s.weekday = d;
            }
            if let Some(t) = time {
                let (h, m) = t.split_once(':').context("heure attendue au format HH:MM")?;
                s.hour = h.trim().parse().context("heure invalide")?;
                s.minute = m.trim().parse().context("minute invalide")?;
            }
            s.validate().map_err(anyhow::Error::msg)?;
            if let Some(c) = community_rules {
                cfg.community_rules = match c.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => anyhow::bail!("--community-rules attend on ou off"),
                };
                if !cfg.community_rules {
                    // Retrait immédiat : les règles ne seront plus chargées.
                    let _ = nguba_update::sources::update_all(&data_dir(), false, false);
                }
            }
            if let Some(u) = usb {
                cfg.usb_autoscan = match u.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => anyhow::bail!("--usb attend on ou off"),
                };
            }
            if let Some(n) = new_apps {
                cfg.privacy.new_program_alerts = match n.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => anyhow::bail!("--new-apps attend on ou off"),
                };
            }
            if let Some(mb) = exfil_mb {
                anyhow::ensure!((1..=100_000).contains(&mb), "--exfil-mb : entre 1 et 100000");
                cfg.privacy.exfil_threshold_mb = mb;
            }
            let onoff = |v: &str, flag: &str| -> Result<bool> {
                match v {
                    "on" => Ok(true),
                    "off" => Ok(false),
                    _ => anyhow::bail!("--{flag} attend on ou off"),
                }
            };
            let a = &mut cfg.advanced;
            if let Some(v) = exploit_guard {
                a.exploit_guard = onoff(&v, "exploit-guard")?;
            }
            if let Some(v) = exploit_block {
                (a.exploit_block, a.exploit_block_high) = match v.as_str() {
                    "off" => (false, false),
                    "critique" => (true, false),
                    "haute" => (true, true),
                    _ => anyhow::bail!("--exploit-block attend off, critique ou haute"),
                };
            }
            if let Some(v) = risk {
                a.risk_scoring = onoff(&v, "risk")?;
            }
            if let Some(v) = risk_alert {
                anyhow::ensure!((1..=100).contains(&v), "--risk-alert : entre 1 et 100");
                a.risk_alert_score = v;
            }
            if let Some(v) = risk_quarantine {
                anyhow::ensure!(v <= 100, "--risk-quarantine : entre 0 et 100");
                a.risk_quarantine_score = v;
            }
            if let Some(v) = vault {
                a.vault.enabled = onoff(&v, "vault")?;
            }
            if let Some(g) = vault_gb {
                anyhow::ensure!((1..=1000).contains(&g), "--vault-gb : entre 1 et 1000");
                a.vault.max_total_mb = g * 1024;
            }
            if let Some(v) = auto_restore {
                a.vault.auto_restore = onoff(&v, "auto-restore")?;
            }
            if let Some(v) = agent_guard {
                a.agent_guard = onoff(&v, "agent-guard")?;
            }
            if let Some(v) = decoys {
                a.decoys = onoff(&v, "decoys")?;
            }
            if let Some(v) = logon_watch {
                a.logon_watch = onoff(&v, "logon-watch")?;
            }
            if let Some(v) = auto_block {
                a.auto_block_attackers = onoff(&v, "auto-block")?;
            }
            if let Some(v) = adaptive {
                a.adaptive = onoff(&v, "adaptive")?;
            }
            cfg.save(&cfg_path).with_context(|| format!("écriture de {}", cfg_path.display()))?;
            println!(
                "Réglages enregistrés : {}",
                serde_json::to_string(&serde_json::json!({ "schedule": cfg.schedule, "usb_autoscan": cfg.usb_autoscan, "privacy": cfg.privacy, "advanced": cfg.advanced }))?
            );
            Ok(())
        }
        Command::Forget { kind, value } => {
            anyhow::ensure!(["exe_path", "exe_sha256", "ip", "domain"].contains(&kind.as_str()), "--kind attend exe_path, exe_sha256, ip ou domain");
            let f = shield::posture_file();
            let mut p = nguba_behavior::posture::Posture::load(&f);
            let removed = p.forget(&kind, &value);
            // Un programme oublié : son empreinte aussi.
            if kind == "exe_path" {
                if let Ok(data) = std::fs::read(&value) {
                    p.forget("exe_sha256", &nguba_engine::sha256_hex(&data));
                }
            }
            p.save(&f).with_context(|| format!("écriture de {}", f.display()))?;
            // Service en marche : il applique l'oubli à sa prochaine vérification (1 min).
            let mut req = std::fs::read_to_string(shield::forget_file()).unwrap_or_default();
            req.push_str(&format!("{kind}\t{}\n", value.trim().to_lowercase()));
            if kind == "exe_path" {
                if let Ok(data) = std::fs::read(&value) {
                    req.push_str(&format!("exe_sha256\t{}\n", nguba_engine::sha256_hex(&data)));
                }
            }
            let _ = std::fs::write(shield::forget_file(), req);
            #[cfg(windows)]
            if kind == "ip" {
                let _ = shield::unblock_ip(&value);
            }
            println!("{}", if removed { "Indicateur oublié." } else { "Indicateur inconnu." });
            Ok(())
        }
        #[cfg(windows)]
        Command::Service => winsvc::run_dispatcher(cfg_path),
        #[cfg(windows)]
        Command::Install => winsvc::install(),
        #[cfg(windows)]
        Command::Uninstall => winsvc::uninstall(),
        #[cfg(windows)]
        Command::Start => winsvc::start(),
        #[cfg(windows)]
        Command::Stop => winsvc::stop(),
        #[cfg(windows)]
        Command::Status => winsvc::status(),
        #[cfg(windows)]
        Command::Enable => winsvc::enable(),
        #[cfg(windows)]
        Command::Disable => winsvc::disable(),
        #[cfg(windows)]
        Command::AppUpdate { staged, install_dir } => winsvc::app_update(&staged, &install_dir),
        #[cfg(not(windows))]
        _ => anyhow::bail!("cette commande n'existe que sous Windows"),
    }
}

pub type Sink = Arc<dyn Fn(MonitorEvent) + Send + Sync>;

/// Protection en cours : la surveillance + le thread de mise à jour des règles.
pub struct Protection {
    monitor: Arc<Mutex<Option<Monitor>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    updater: Option<std::thread::JoinHandle<()>>,
    planner: Option<planner::Planner>,
    traffic: Option<traffic::Traffic>,
    #[cfg(windows)]
    guard: Option<exploitguard::ExploitGuard>,
    #[cfg(windows)]
    amsi: Option<amsiwatch::AmsiWatch>,
    #[cfg(windows)]
    logons: Option<std::thread::JoinHandle<()>>,
}

impl Protection {
    pub fn stop(mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(u) = self.updater.take() {
            u.thread().unpark();
            let _ = u.join();
        }
        if let Some(p) = self.planner.take() {
            p.stop();
        }
        if let Some(t) = self.traffic.take() {
            t.stop();
        }
        if let Some(m) = self.monitor.lock().unwrap().take() {
            m.stop();
        }
        #[cfg(windows)]
        {
            drop(self.guard.take());
            exploitguard::stop_session();
            drop(self.amsi.take());
            if let Some(l) = self.logons.take() {
                let _ = l.join();
            }
            amsiwatch::stop_session();
            winetw::stop_session();
        }
    }
}

/// Attribution ETW partagée (démarrée une seule fois).
#[cfg(windows)]
fn etw(sink: &Sink) -> Option<Arc<winetw::EtwAttribution>> {
    static ETW: std::sync::OnceLock<Option<Arc<winetw::EtwAttribution>>> = std::sync::OnceLock::new();
    ETW.get_or_init(|| match winetw::EtwAttribution::start() {
        Ok(e) => Some(Arc::new(e)),
        Err(e) => {
            sink(MonitorEvent::ScanError { path: PathBuf::from("ETW"), error: e });
            None
        }
    })
    .clone()
}

fn build_monitor(cfg: &Config, sink: Sink) -> Result<Monitor> {
    let data = data_dir();
    // Pas de cache de règles compilées ici : un fichier de cache modifiable
    // serait chargé par un service SYSTEM. On recompile (priorité basse).
    let mut engine = Engine::load(&data, cfg.extra_rules_dir.as_deref())?;
    engine.set_max_file_size(cfg.max_file_size_mb.saturating_mul(1024 * 1024));
    startup::step("règles");
    let quarantine = if cfg.auto_quarantine {
        Some(Quarantine::open(data.join("Quarantine"))?)
    } else {
        None
    };
    // Les dossiers du coffre sont aussi surveillés (sauvegarde à chaque modification).
    let mut paths = cfg.watch_paths.clone();
    let vault_cfg = &cfg.advanced.vault;
    if cfg.behavior && vault_cfg.enabled {
        for f in vault_cfg.effective_folders() {
            let k = f.to_string_lossy().to_lowercase();
            if !paths.iter().any(|p| {
                let pk = p.to_string_lossy().to_lowercase();
                k == pk || k.starts_with(&format!("{pk}\\"))
            }) {
                paths.push(f);
            }
        }
    }
    let mut opts = MonitorOptions::new(paths, Duration::from_millis(cfg.settle_ms), quarantine);
    opts.behavior = cfg.behavior;
    if cfg.behavior && vault_cfg.enabled {
        match nguba_monitor::vault::Vault::open(&data, vault_cfg.clone()) {
            Ok(v) => opts.vault = Some(Arc::new(Mutex::new(v))),
            Err(e) => sink(MonitorEvent::ScanError { path: nguba_monitor::vault::vault_dir(&data), error: format!("coffre indisponible : {e}") }),
        }
    }
    if cfg.advanced.risk_scoring {
        opts.risk = Some((cfg.advanced.risk_alert_score.clamp(1, 100), cfg.advanced.risk_quarantine_score));
    }
    opts.canaries = cfg.behavior && cfg.canaries;
    startup::step("quarantaine et coffre");
    #[cfg(windows)]
    if cfg.behavior {
        if let Some(e) = etw(&sink) {
            opts.attributor = Some(e.attributor());
        }
        if cfg.kill_ransomware {
            opts.responder = Some(winetw::responder(Quarantine::open(data.join("Quarantine")).ok()));
        }
    }
    startup::step("suivi des écritures (ETW)");
    let m = Monitor::start(Arc::new(engine), opts, move |ev| sink(ev))?;
    startup::step("dossiers surveillés");
    Ok(m)
}

/// Démarre la surveillance selon la configuration, et la recherche périodique
/// de nouvelles règles. `echo` : affiche aussi les événements dans la console.
/// `cfg_path` : fichier relu régulièrement par les analyses automatiques (planifiée, USB).
pub fn start_protection(cfg: &Config, cfg_path: Option<&std::path::Path>, echo: bool) -> Result<Protection> {
    lower_priority();
    let data = data_dir();
    std::fs::create_dir_all(&data).with_context(|| format!("création de {}", data.display()))?;
    let log_path = data.join("events.jsonl");
    let open_log = {
        let log_path = log_path.clone();
        move || OpenOptions::new().create(true).append(true).open(&log_path)
    };
    let log = Arc::new(Mutex::new(
        open_log().with_context(|| format!("ouverture de {}", log_path.display()))?,
    ));
    let sink: Sink = Arc::new(move |ev: MonitorEvent| {
        let line = serde_json::to_string(&ev).unwrap_or_default();
        if let Ok(mut f) = log.lock() {
            let _ = writeln!(f, "{line}");
            // Rotation : le journal ne dépasse jamais ~5 Mo (+ 1 archive).
            if f.metadata().map(|m| m.len() > LOG_MAX).unwrap_or(false) {
                let _ = std::fs::rename(&log_path, log_path.with_extension("old.jsonl"));
                if let Ok(nf) = open_log() {
                    *f = nf;
                }
            }
        }
        if echo {
            print_event(&ev);
        }
    });

    // Posture adaptative et apprentissage : chaque événement passe par le bouclier.
    let sink = shield::wrap(sink, cfg.advanced.adaptive);
    let monitor = Arc::new(Mutex::new(Some(build_monitor(cfg, sink.clone())?)));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let updater = if cfg.update_interval_hours > 0 {
        let (cfg, monitor, stop, sink) = (cfg.clone(), monitor.clone(), stop.clone(), sink.clone());
        Some(std::thread::spawn(move || {
            let url = cfg.update_url.clone().filter(|u| !u.is_empty())
                .unwrap_or_else(|| nguba_update::DEFAULT_UPDATE_URL.to_string());
            let mut wait = Duration::from_secs(60); // première vérification 1 min après le démarrage
            loop {
                std::thread::park_timeout(wait);
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                wait = Duration::from_secs(cfg.update_interval_hours * 3600);
                let mut reload = false;
                match nguba_update::check_and_install(&url, &data_dir()) {
                    Ok(nguba_update::Outcome::Installed { from, to }) => {
                        sink(MonitorEvent::RulesUpdated { time: nguba_monitor::now_secs(), from, to });
                        reload = true;
                    }
                    Ok(nguba_update::Outcome::UpToDate { .. }) => {}
                    Err(e) => sink(MonitorEvent::UpdateFailed { time: nguba_monitor::now_secs(), error: e }),
                }
                // Bases communautaires : une petite vérification, téléchargement
                // seulement quand la source publie une nouvelle version.
                for r in nguba_update::sources::update_all(&data_dir(), cfg.community_rules, false) {
                    match r {
                        Ok(nguba_update::sources::SourceOutcome::Installed { id, tag, kept, total }) => {
                            sink(MonitorEvent::SourcesUpdated { time: nguba_monitor::now_secs(), source: id, tag, kept, total });
                            reload = true;
                        }
                        Ok(nguba_update::sources::SourceOutcome::Disabled { .. }) => reload = true,
                        Ok(_) => {}
                        Err(e) => sink(MonitorEvent::UpdateFailed { time: nguba_monitor::now_secs(), error: e }),
                    }
                }
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                if reload {
                    // Redémarre la surveillance avec les nouvelles règles.
                    let mut guard = monitor.lock().unwrap();
                    match build_monitor(&cfg, sink.clone()) {
                        Ok(new) => {
                            if let Some(old) = guard.replace(new) {
                                old.stop();
                            }
                        }
                        Err(e) => sink(MonitorEvent::UpdateFailed { time: nguba_monitor::now_secs(), error: e.to_string() }),
                    }
                }
            }
        }))
    } else {
        None
    };
    let planner = cfg_path.map(|p| planner::start(p.to_path_buf(), sink.clone()));
    let traffic = traffic::start(cfg, cfg_path.map(|p| p.to_path_buf()), sink.clone());
    startup::step("trafic");
    #[cfg(windows)]
    let guard = exploitguard::start(&cfg.advanced, sink.clone());
    startup::step("suivi des programmes (ETW)");
    #[cfg(windows)]
    let amsi = amsiwatch::start(&cfg.advanced, cfg.extra_rules_dir.clone(), sink.clone());
    startup::step("scripts (AMSI)");
    // Fichiers pièges : création, puis surveillance des ouvertures (ETW Kernel-File).
    shield::setup_decoys(cfg.advanced.decoys, &sink);
    #[cfg(windows)]
    if cfg.advanced.decoys {
        let list = shield::global().decoys.read().unwrap().watch_list();
        if !list.is_empty() && etw(&sink).is_some() {
            let (tx, rx) = std::sync::mpsc::channel::<(u32, String)>();
            winetw::set_decoy_watch(list, tx);
            let sink = sink.clone();
            let _ = std::thread::Builder::new().name("decoy-watch".into()).spawn(move || {
                while let Ok((pid, path)) = rx.recv() {
                    shield::on_decoy_open(pid, &path, &sink);
                }
            });
        }
    }
    #[cfg(windows)]
    let logons = (cfg.advanced.logon_watch || cfg.advanced.adaptive).then(|| shield::start_logon_watch(cfg.advanced.logon_watch, cfg.advanced.auto_block_attackers, sink.clone(), stop.clone()));
    startup::step("fichiers pièges et connexions");
    Ok(Protection {
        monitor,
        stop,
        updater,
        planner,
        traffic,
        #[cfg(windows)]
        guard,
        #[cfg(windows)]
        amsi,
        #[cfg(windows)]
        logons,
    })
}

/// Ajoute un événement au journal du service (en dehors de la surveillance).
pub fn log_event(ev: &MonitorEvent) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(data_dir().join("events.jsonl")) {
        let _ = writeln!(f, "{}", serde_json::to_string(ev).unwrap_or_default());
    }
}

fn print_event(ev: &MonitorEvent) {
    match ev {
        MonitorEvent::Started { paths, rules } => {
            println!("Protection active ({rules} règle(s)). Dossiers surveillés :");
            for p in paths {
                println!("  {}", p.display());
            }
        }
        MonitorEvent::WatchFailed { path, error } => eprintln!("Impossible de surveiller {} : {error}", path.display()),
        MonitorEvent::Threat { path, detections, quarantine_id, quarantine_error, .. } => {
            let names: Vec<_> = detections.iter().map(|d| d.rule.as_str()).collect();
            println!("MENACE   {}  [{}]", path.display(), names.join(", "));
            match (quarantine_id, quarantine_error) {
                (Some(id), _) => println!("         -> mis en quarantaine (id {id})"),
                (None, Some(e)) => println!("         -> quarantaine impossible : {e}"),
                _ => {}
            }
        }
        MonitorEvent::ScanError { path, error } => eprintln!("ERREUR   {} : {error}", path.display()),
        MonitorEvent::Behavior { verdict, actions, .. } => {
            let who = match &verdict.actor {
                nguba_behavior::Actor::Process { pid } => format!(
                    "processus {pid} ({})",
                    verdict.image.as_ref().map(|i| i.display().to_string()).unwrap_or_else(|| "?".into())
                ),
                nguba_behavior::Actor::Folder { path } => format!("activité dans {}", path.display()),
            };
            println!("COMPORTEMENT {:?} (score {})  {who}", verdict.level, verdict.score);
            println!("         {}", verdict.reasons.join(" ; "));
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::RulesUpdated { from, to, .. } => println!("Règles mises à jour : {from} -> {to}"),
        MonitorEvent::SourcesUpdated { source, tag, kept, total, .. } => println!("Base {source} mise à jour : version {tag}, {kept}/{total} règles"),
        MonitorEvent::ScanStarted { kind, reason, targets, .. } => println!("ANALYSE  {kind} ({reason}) : {} cible(s)", targets.len()),
        MonitorEvent::ScanFinished { kind, scanned, threats, seconds, .. } => {
            println!("ANALYSE  {kind} terminée : {scanned} fichier(s), {threats} menace(s) en {seconds:.0} s")
        }
        MonitorEvent::UpdateFailed { error, .. } => eprintln!("Mise à jour des règles impossible : {error}"),
        MonitorEvent::NewProgramOnline { exe, remote, .. } => println!("RÉSEAU   premier accès à Internet : {exe} -> {remote}"),
        MonitorEvent::ExfiltrationSuspected { exe, sent, received, window_secs, severity, .. } => println!(
            "FUITE    ({severity}) {exe} a envoyé {} Mo (reçu {} Mo) en {window_secs} s",
            sent / 1_048_576,
            received / 1_048_576
        ),
        MonitorEvent::SelfProtection { kind, detail, .. } => println!("AUTOPROTECTION [{kind}] {detail}"),
        MonitorEvent::ExploitBehavior { image, cmdline, parent_image, finding, actions, .. } => {
            println!("EXPLOIT  [{:?}] {} ({})", finding.severity, finding.title, finding.mitre);
            println!("         {parent_image} -> {image}");
            if !cmdline.is_empty() {
                println!("         {cmdline}");
            }
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::ScriptThreat { app, image, score, reasons, rules, actions, .. } => {
            println!("SCRIPT   {score}/100  {app} ({image})");
            for r in reasons.iter().chain(rules.iter()) {
                println!("         {r}");
            }
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::RiskyFile { path, score, quarantine_id, .. } => {
            println!("RISQUE   {score}/100  {}{}", path.display(), quarantine_id.as_ref().map(|q| format!(" (quarantaine {q})")).unwrap_or_default())
        }
        MonitorEvent::FilesRestored { restored, failed, set_aside, .. } => {
            println!("COFFRE   {restored} fichier(s) restauré(s), {set_aside} mis de côté, {failed} échec(s)")
        }
        MonitorEvent::VaultReady { files, bytes, seconds, .. } => {
            println!("COFFRE   première sauvegarde : {files} fichier(s), {} Mo en {seconds:.0} s", bytes / 1_048_576)
        }
        MonitorEvent::DecoyTouched { image, path, title, actions, .. } => {
            println!("PIÈGE    {title}");
            println!("         {image} -> {}", path.display());
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::DecoysReady { created, total, .. } => println!("PIÈGES   {} créé(s), {total} en place", created.len()),
        MonitorEvent::LogonAttack { finding, actions, .. } => {
            println!("CONNEXIONS [{}] {}", finding.severity, finding.title);
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::PostureChanged { from, to, cause, .. } => println!("POSTURE  {} -> {} ({cause})", from.label(), to.label()),
        MonitorEvent::Learned { kind, value, reason, .. } => println!("APPRIS   {kind} {value} ({reason})"),
        MonitorEvent::Stopped => println!("Protection arrêtée."),
    }
}

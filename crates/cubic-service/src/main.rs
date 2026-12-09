//! `cubic-defender-service.exe` : protection en temps réel.
//!
//! - `console`   : lance la surveillance dans la fenêtre actuelle (pour tester).
//! - `install`   : installe le service Windows « CubicDefender » (démarrage auto).
//! - `start` / `stop` / `status` / `uninstall` : gestion du service.
//! - `service`   : point d'entrée appelé par Windows, pas à lancer à la main.
//!
//! Chaque détection est ajoutée (une ligne JSON) à
//! `%ProgramData%\CubicDefender\events.jsonl`.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use cubic_engine::quarantine::Quarantine;
use cubic_engine::Engine;
use cubic_monitor::config::{data_dir, Config};
use cubic_monitor::{Monitor, MonitorEvent, MonitorOptions};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod planner;
mod selfprotect;
mod traffic;
#[cfg(windows)]
mod winetw;
#[cfg(windows)]
mod winsvc;

pub const SERVICE_NAME: &str = "CubicDefender";

#[derive(Parser)]
#[command(name = "cubic-defender-service", version, about = "CUBIC DEFENDER - protection en temps réel")]
struct Cli {
    /// Fichier de configuration (par défaut : %ProgramData%\CubicDefender\config.json)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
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
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("Erreur : {e:#}");
        std::process::exit(2);
    }
}

fn config_path(cli_path: Option<PathBuf>) -> PathBuf {
    cli_path.unwrap_or_else(|| data_dir().join("config.json"))
}

fn run(cli: Cli) -> Result<()> {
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
        Command::Configure { schedule, frequency, day, time, usb, new_apps, exfil_mb } => {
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
            cfg.save(&cfg_path).with_context(|| format!("écriture de {}", cfg_path.display()))?;
            println!(
                "Réglages enregistrés : {}",
                serde_json::to_string(&serde_json::json!({ "schedule": cfg.schedule, "usb_autoscan": cfg.usb_autoscan, "privacy": cfg.privacy }))?
            );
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
        winetw::stop_session();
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
    let quarantine = if cfg.auto_quarantine {
        Some(Quarantine::open(data.join("Quarantine"))?)
    } else {
        None
    };
    let mut opts = MonitorOptions::new(cfg.watch_paths.clone(), Duration::from_millis(cfg.settle_ms), quarantine);
    opts.behavior = cfg.behavior;
    opts.canaries = cfg.behavior && cfg.canaries;
    #[cfg(windows)]
    if cfg.behavior {
        if let Some(e) = etw(&sink) {
            opts.attributor = Some(e.attributor());
        }
        if cfg.kill_ransomware {
            opts.responder = Some(winetw::responder(Quarantine::open(data.join("Quarantine")).ok()));
        }
    }
    Ok(Monitor::start(Arc::new(engine), opts, move |ev| sink(ev))?)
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

    let monitor = Arc::new(Mutex::new(Some(build_monitor(cfg, sink.clone())?)));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let updater = if cfg.update_interval_hours > 0 {
        let (cfg, monitor, stop, sink) = (cfg.clone(), monitor.clone(), stop.clone(), sink.clone());
        Some(std::thread::spawn(move || {
            let url = cfg.update_url.clone().filter(|u| !u.is_empty())
                .unwrap_or_else(|| cubic_update::DEFAULT_UPDATE_URL.to_string());
            let mut wait = Duration::from_secs(60); // première vérification 1 min après le démarrage
            loop {
                std::thread::park_timeout(wait);
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                wait = Duration::from_secs(cfg.update_interval_hours * 3600);
                match cubic_update::check_and_install(&url, &data_dir()) {
                    Ok(cubic_update::Outcome::Installed { from, to }) => {
                        sink(MonitorEvent::RulesUpdated { time: cubic_monitor::now_secs(), from, to });
                        // Redémarre la surveillance avec les nouvelles règles.
                        let mut guard = monitor.lock().unwrap();
                        match build_monitor(&cfg, sink.clone()) {
                            Ok(new) => {
                                if let Some(old) = guard.replace(new) {
                                    old.stop();
                                }
                            }
                            Err(e) => sink(MonitorEvent::UpdateFailed { time: cubic_monitor::now_secs(), error: e.to_string() }),
                        }
                    }
                    Ok(cubic_update::Outcome::UpToDate { .. }) => {}
                    Err(e) => sink(MonitorEvent::UpdateFailed { time: cubic_monitor::now_secs(), error: e }),
                }
            }
        }))
    } else {
        None
    };
    let planner = cfg_path.map(|p| planner::start(p.to_path_buf(), sink.clone()));
    let traffic = traffic::start(cfg, cfg_path.map(|p| p.to_path_buf()), sink.clone());
    Ok(Protection { monitor, stop, updater, planner, traffic })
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
                cubic_behavior::Actor::Process { pid } => format!(
                    "processus {pid} ({})",
                    verdict.image.as_ref().map(|i| i.display().to_string()).unwrap_or_else(|| "?".into())
                ),
                cubic_behavior::Actor::Folder { path } => format!("activité dans {}", path.display()),
            };
            println!("COMPORTEMENT {:?} (score {})  {who}", verdict.level, verdict.score);
            println!("         {}", verdict.reasons.join(" ; "));
            for a in actions {
                println!("         -> {a}");
            }
        }
        MonitorEvent::RulesUpdated { from, to, .. } => println!("Règles mises à jour : {from} -> {to}"),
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
        MonitorEvent::Stopped => println!("Protection arrêtée."),
    }
}

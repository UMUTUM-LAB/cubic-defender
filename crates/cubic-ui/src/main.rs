//! Interface graphique de CUBIC DEFENDER (Tauri).
//!
//! La fenêtre est une page web (dossier `ui/`) affichée par WebView2. Elle
//! appelle les fonctions Rust marquées `#[tauri::command]` ci-dessous.
//! Les actions qui demandent les droits administrateur (service, quarantaine)
//! lancent les deux autres exécutables avec une demande UAC.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod elevate;

use cubic_engine::quarantine::{Quarantine, QuarantineEntry};
use cubic_engine::{Engine, ScanEvent};
use cubic_monitor::config::{data_dir, Config};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};

struct AppState {
    engine: std::sync::Mutex<Arc<Engine>>,
    cancel: Arc<AtomicBool>,
}

#[derive(Serialize)]
struct Status {
    version: &'static str,
    rules: usize,
    rules_version: u64,
    /// "running", "stopped", "starting", "stopping", "not_installed", "unknown"
    service: String,
    watch_paths: Vec<String>,
    auto_quarantine: bool,
    quarantine_count: usize,
    threats_total: usize,
}

#[derive(Serialize, Clone)]
struct Progress {
    scanned: u64,
    threats: u64,
    current: String,
}

#[derive(Serialize, Clone)]
struct Threat {
    path: String,
    rules: Vec<String>,
    sha256: String,
    quarantine_id: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ScanSummary {
    scanned: u64,
    skipped: u64,
    errors: u64,
    seconds: f64,
    cancelled: bool,
    threats: Vec<Threat>,
}

fn quarantine_dir() -> PathBuf {
    data_dir().join("Quarantine")
}

fn read_config() -> Config {
    let p = data_dir().join("config.json");
    fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Lit les lignes « threat » du journal du service, de la plus récente à la plus ancienne.
fn read_threat_events() -> Vec<serde_json::Value> {
    let Ok(text) = fs::read_to_string(data_dir().join("events.jsonl")) else {
        return Vec::new();
    };
    let mut v: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| matches!(e.get("event").and_then(|x| x.as_str()), Some("threat" | "behavior")))
        .collect();
    v.reverse();
    v
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Status {
    let cfg = read_config();
    let quarantine_count = Quarantine::open(quarantine_dir())
        .and_then(|q| q.list())
        .map(|l| l.len())
        .unwrap_or(0);
    Status {
        version: env!("CARGO_PKG_VERSION"),
        rules: state.engine.lock().unwrap().rule_count(),
        rules_version: state.engine.lock().unwrap().rules_version(),
        service: elevate::service_state(),
        watch_paths: cfg.watch_paths.iter().map(|p| p.display().to_string()).collect(),
        auto_quarantine: cfg.auto_quarantine,
        quarantine_count,
        threats_total: read_threat_events().len(),
    }
}

#[tauri::command]
fn recent_events(limit: usize) -> Vec<serde_json::Value> {
    read_threat_events().into_iter().take(limit).collect()
}

/// Dossiers de l'analyse rapide : Téléchargements, Bureau, Documents de l'utilisateur.
#[tauri::command]
fn quick_scan_paths() -> Vec<String> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    let Some(home) = home.map(PathBuf::from) else { return Vec::new() };
    ["Downloads", "Desktop", "Documents"]
        .iter()
        .map(|s| home.join(s))
        .filter(|p| p.is_dir())
        .map(|p| p.display().to_string())
        .collect()
}

#[tauri::command]
async fn scan(
    app: AppHandle,
    state: State<'_, AppState>,
    targets: Vec<String>,
    quarantine: bool,
) -> Result<ScanSummary, String> {
    if targets.is_empty() {
        return Err("Aucun dossier à analyser.".into());
    }
    let engine = state.engine.lock().unwrap().clone();
    let cancel = state.cancel.clone();
    cancel.store(false, Ordering::Relaxed);

    tauri::async_runtime::spawn_blocking(move || {
        let vault = if quarantine { Quarantine::open(quarantine_dir()).ok() } else { None };
        let start = Instant::now();
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let mut sum = ScanSummary { scanned: 0, skipped: 0, errors: 0, seconds: 0.0, cancelled: false, threats: vec![] };
        for t in &targets {
            engine.scan_path_cancellable(std::path::Path::new(t), &cancel, |ev| {
                let current = match ev {
                    ScanEvent::Scanned(r) => {
                        sum.scanned += 1;
                        let current = r.path.display().to_string();
                        if r.is_infected() {
                            let (qid, err) = match &vault {
                                Some(v) => match v.add(&r.path, &r.detections) {
                                    Ok(e) => (Some(e.id), None),
                                    Err(e) => (None, Some(format!("quarantaine impossible : {e}"))),
                                },
                                None => (None, None),
                            };
                            sum.threats.push(Threat {
                                path: current.clone(),
                                rules: r.detections.iter().map(|d| d.rule.clone()).collect(),
                                sha256: r.sha256,
                                quarantine_id: qid,
                                error: err,
                            });
                        }
                        current
                    }
                    ScanEvent::Skipped { path, .. } => {
                        sum.skipped += 1;
                        path.display().to_string()
                    }
                    ScanEvent::Error { path, .. } => {
                        sum.errors += 1;
                        path.display().to_string()
                    }
                };
                if last_emit.elapsed() > Duration::from_millis(120) {
                    last_emit = Instant::now();
                    let _ = app.emit("scan-progress", Progress { scanned: sum.scanned, threats: sum.threats.len() as u64, current });
                }
            });
        }
        sum.cancelled = cancel.load(Ordering::Relaxed);
        sum.seconds = start.elapsed().as_secs_f64();
        sum
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn list_quarantine() -> Result<Vec<QuarantineEntry>, String> {
    let mut l = Quarantine::open(quarantine_dir()).and_then(|q| q.list()).map_err(|e| e.to_string())?;
    l.reverse(); // plus récent d'abord
    Ok(l)
}

/// `action` : "restore" ou "delete". Passe par `cubic-defender.exe` en administrateur.
#[tauri::command]
async fn quarantine_action(id: String, action: String) -> Result<String, String> {
    if !matches!(action.as_str(), "restore" | "delete") || id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("Action invalide.".into());
    }
    tauri::async_runtime::spawn_blocking(move || elevate::run_tool("cubic-defender.exe", &["quarantine", &action, &id]))
        .await
        .map_err(|e| e.to_string())?
}

/// Active ou désactive la protection en temps réel (service Windows).
#[tauri::command]
async fn set_protection(enabled: bool) -> Result<String, String> {
    let arg = if enabled { "enable" } else { "disable" };
    tauri::async_runtime::spawn_blocking(move || elevate::run_tool("cubic-defender-service.exe", &[arg]))
        .await
        .map_err(|e| e.to_string())?
}

/// Télécharge les nouvelles règles (en administrateur), puis les recharge.
#[tauri::command]
async fn update_rules(state: State<'_, AppState>) -> Result<String, String> {
    let out = tauri::async_runtime::spawn_blocking(|| elevate::run_tool("cubic-defender.exe", &["update"]))
        .await
        .map_err(|e| e.to_string())??;
    if let Ok(e) = load_engine() {
        *state.engine.lock().unwrap() = Arc::new(e);
    }
    Ok(out)
}

fn load_engine() -> Result<Engine, cubic_engine::EngineError> {
    Engine::load(&data_dir(), None).or_else(|_| Engine::new())
}

fn main() {
    let engine = load_engine().expect("règles intégrées invalides");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState { engine: std::sync::Mutex::new(Arc::new(engine)), cancel: Arc::new(AtomicBool::new(false)) })
        .invoke_handler(tauri::generate_handler![
            get_status,
            recent_events,
            quick_scan_paths,
            scan,
            cancel_scan,
            list_quarantine,
            quarantine_action,
            set_protection,
            update_rules
        ])
        .run(tauri::generate_context!())
        .expect("impossible de lancer l'interface");
}

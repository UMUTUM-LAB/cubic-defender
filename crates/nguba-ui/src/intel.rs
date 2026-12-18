//! Intelligence réseau dans l'interface : observation en arrière-plan toutes
//! les 5 secondes (tant que NGUBA tourne, même réduit près de
//! l'horloge), notifications des anomalies graves, commandes de la vue
//! « Intelligence ».

use crate::{admin_arg, background, background as ui_bg, lower_thread_priority, osint_db, run_admin};
use nguba_intel::respond::{self, Action};
use nguba_intel::{Engine, Severity, Status};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tauri::{AppHandle, Emitter};

type Slot = Arc<Mutex<Option<Arc<nguba_osint::Osint>>>>;

static ENGINE: OnceLock<Arc<Mutex<Engine>>> = OnceLock::new();

fn engine() -> Arc<Mutex<Engine>> {
    ENGINE.get_or_init(|| Arc::new(Mutex::new(Engine::load(&nguba_intel::default_dir(), nguba_net::now_secs())))).clone()
}

/// Lance l'observation en arrière-plan.
pub fn start(app: AppHandle, osint: Slot) {
    std::thread::Builder::new()
        .name("intel".into())
        .spawn(move || {
            lower_thread_priority();
            let dir = nguba_intel::default_dir();
            let eng = engine();
            let mut col = nguba_intel::collect::Collector::default();
            let mut tick: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_secs(nguba_intel::SAMPLE_SECS));
                tick += 1;
                let now = nguba_net::now_secs();
                let obs = col.sample(now);
                let db = osint_db(&osint);
                let ctx = nguba_intel::LiveContext { osint: &db };
                let new = eng.lock().unwrap().observe(&obs, &ctx);
                if !new.is_empty() {
                    let s = ui_bg::UiSettings::load(&ui_bg::settings_path());
                    if s.notifications {
                        use tauri_plugin_notification::NotificationExt;
                        let grave: Vec<_> = new.iter().filter(|f| f.severity >= Severity::High).collect();
                        if let Some(f) = grave.first() {
                            let body = if grave.len() > 1 {
                                format!("{} (+{} autre(s)). Ouvrez Intelligence pour l'explication et la riposte.", f.title, grave.len() - 1)
                            } else {
                                format!("{}. Ouvrez Intelligence pour l'explication et la riposte.", f.title)
                            };
                            let _ = app.notification().builder().title("Anomalie réseau").body(body).show();
                        }
                    }
                    let _ = app.emit("intel-findings", new.len());
                }
                if tick.is_multiple_of(6) {
                    let _ = eng.lock().unwrap().save(&dir);
                }
            }
        })
        .ok();
}

fn save(e: &Engine) {
    let _ = e.save(&nguba_intel::default_dir());
}

#[tauri::command]
pub async fn intel_overview() -> Result<nguba_intel::Overview, String> {
    background(|| engine().lock().unwrap().overview(nguba_net::now_secs())).await
}

/// `status` : open, ack (vue) ou allow (c'est normal).
#[tauri::command]
pub async fn intel_set(id: String, status: String) -> Result<bool, String> {
    let st = match status.as_str() {
        "open" => Status::Open,
        "ack" => Status::Acknowledged,
        "allow" => Status::Allowed,
        _ => return Err("état inconnu".into()),
    };
    background(move || {
        let eng = engine();
        let mut e = eng.lock().unwrap();
        let ok = e.set_status(&id, st);
        save(&e);
        ok
    })
    .await
}

#[tauri::command]
pub async fn intel_reset() -> Result<(), String> {
    background(|| {
        let eng = engine();
        let mut e = eng.lock().unwrap();
        e.reset(nguba_net::now_secs());
        save(&e);
    })
    .await
}

/// Simulation : ce qui sera fait, sans rien changer.
#[tauri::command]
pub async fn intel_plan(action: Action) -> Result<respond::Plan, String> {
    respond::plan(&action)
}

/// Exécution (UAC) par la ligne de commande, qui l'inscrit au journal d'audit.
#[tauri::command]
pub async fn intel_apply(action: Action) -> Result<String, String> {
    respond::plan(&action)?;
    let mut args = vec!["intel".to_string(), "respond".to_string()];
    for a in action.cli_args() {
        args.push(admin_arg(&a)?);
    }
    args.push("--apply".into());
    run_admin("nguba.exe", args).await
}

#[tauri::command]
pub async fn intel_active() -> Result<respond::Active, String> {
    background(respond::active).await
}

/// Vue d'ensemble actuelle (pour le rapport comportemental).
pub fn overview_now() -> nguba_intel::Overview {
    engine().lock().unwrap().overview(nguba_net::now_secs())
}

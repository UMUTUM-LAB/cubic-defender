//! Vue « Bouclier IA » : protection contre les attaques automatisées
//! (ARTEX et agents d'IA), agents d'IA installés, fichiers pièges, posture
//! adaptative, rapport comportemental imprimable.
//!
//! L'inventaire des agents d'IA tourne ici, dans l'interface (au nom de
//! l'utilisateur, qui possède ces fichiers de configuration) : toutes les
//! minutes, il compare avec l'inventaire précédent et prévient de tout
//! nouvel outil MCP ou réglage risqué.

use crate::{background, read_events, run_admin};
use nguba_behavior::aiconfig::{self, Inventory};
use nguba_monitor::config::{data_dir, Config};
use std::path::PathBuf;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

fn home() -> PathBuf {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default()
}

fn appdata() -> PathBuf {
    std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home().join("AppData").join("Roaming"))
}

fn dir() -> PathBuf {
    nguba_net::user_dir().join("bouclier")
}

fn inv_path() -> PathBuf {
    dir().join("agents-ia.json")
}

fn changes_path() -> PathBuf {
    dir().join("agents-ia-changements.jsonl")
}

/// Inventaire actuel, comparé au précédent ; les changements sont journalisés.
pub fn check_agents() -> (Inventory, Vec<aiconfig::Change>) {
    let now = nguba_net::now_secs();
    let new = aiconfig::inventory(&home(), &appdata(), now);
    let old: Inventory = std::fs::read(inv_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let changes = aiconfig::diff(&old, &new);
    let _ = std::fs::create_dir_all(dir());
    if old.files != new.files || old.time == 0 {
        let _ = std::fs::write(inv_path(), serde_json::to_vec(&new).unwrap_or_default());
    }
    if !changes.is_empty() {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(changes_path()) {
            for c in &changes {
                let mut v = serde_json::to_value(c).unwrap_or_default();
                v["time"] = now.into();
                let _ = writeln!(f, "{v}");
            }
        }
    }
    (new, changes)
}

fn recent_changes(limit: usize) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(changes_path()).unwrap_or_default();
    let mut v: Vec<serde_json::Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v.truncate(limit);
    v
}

/// Surveillance des agents d'IA en arrière-plan (toutes les minutes).
pub fn start(app: AppHandle) {
    std::thread::Builder::new()
        .name("ai-agents".into())
        .spawn(move || {
            crate::lower_thread_priority();
            std::thread::sleep(Duration::from_secs(20));
            loop {
                let (_, changes) = check_agents();
                let grave: Vec<_> = changes.iter().filter(|c| c.severity != "info").collect();
                if let Some(c) = grave.first() {
                    let s = crate::background::UiSettings::load(&crate::background::settings_path());
                    if s.notifications {
                        use tauri_plugin_notification::NotificationExt;
                        let body = if grave.len() > 1 { format!("{} (+{} autre(s)). Ouvrez Bouclier IA pour vérifier.", c.title, grave.len() - 1) } else { format!("{}. Ouvrez Bouclier IA pour vérifier.", c.title) };
                        let _ = app.notification().builder().title("Agent d'IA modifié").body(body).show();
                    }
                    let _ = app.emit("ai-agents-changed", grave.len());
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        })
        .ok();
}

const SHIELD_EVENTS: &[&str] = &["decoy_touched", "decoys_ready", "logon_attack", "posture_changed", "learned", "exploit_behavior"];

/// Règles de la garde contre les attaques automatisées.
pub const AGENT_RULES: &[&str] = &[
    "agent_recon_burst", "agent_secret_sweep", "agent_retry_loop", "webshell_exec", "agent_staging", "oob_exfil", "tunnel_tool", "agentic_framework",
    "ad_attack", "offensive_tool", "ai_agent_hijack", "learned_threat",
];

#[tauri::command]
pub async fn shield_overview() -> Result<serde_json::Value, String> {
    background(|| {
        let cfg = Config::load_or_default(&data_dir().join("config.json"));
        let posture: serde_json::Value = std::fs::read(data_dir().join("posture.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let decoys: serde_json::Value = std::fs::read(data_dir().join("decoys.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let blocked: serde_json::Value = std::fs::read(data_dir().join("blocked-attackers.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let events: Vec<serde_json::Value> = read_events(SHIELD_EVENTS, 400)
            .into_iter()
            .filter(|e| e.get("event").and_then(|k| k.as_str()) != Some("exploit_behavior") || e.get("rule").and_then(|r| r.as_str()).is_some_and(|r| AGENT_RULES.contains(&r)))
            .take(200)
            .collect();
        let (ai, _) = check_agents();
        let me = home().to_string_lossy().to_lowercase();
        let my_decoys: Vec<serde_json::Value> = decoys
            .get("decoys")
            .and_then(|d| d.as_array())
            .map(|d| d.iter().filter(|x| x.get("path").and_then(|p| p.as_str()).is_some_and(|p| p.to_lowercase().starts_with(&me))).map(|x| serde_json::json!({"path": x["path"], "kind": x["kind"], "created": x["created"]})).collect())
            .unwrap_or_default();
        let total_decoys = decoys.get("decoys").and_then(|d| d.as_array()).map(|d| d.len()).unwrap_or(0);
        serde_json::json!({
            "service": crate::elevate::service_state(),
            "settings": cfg.advanced,
            "exploit_guard": cfg.advanced.exploit_guard,
            "posture": posture,
            "decoys": my_decoys,
            "decoys_total": total_decoys,
            "blocked": blocked,
            "events": events,
            "ai": ai,
            "ai_changes": recent_changes(50),
            "now": nguba_privacy::now_secs(),
        })
    })
    .await
}

#[tauri::command]
pub async fn shield_save(agent_guard: bool, decoys: bool, logon_watch: bool, auto_block: bool, adaptive: bool) -> Result<String, String> {
    let onoff = |b: bool| if b { "on" } else { "off" }.to_string();
    run_admin(
        "nguba-service.exe",
        vec![
            "configure".into(),
            "--agent-guard".into(),
            onoff(agent_guard),
            "--decoys".into(),
            onoff(decoys),
            "--logon-watch".into(),
            onoff(logon_watch),
            "--auto-block".into(),
            onoff(auto_block),
            "--adaptive".into(),
            onoff(adaptive),
        ],
    )
    .await
}

/// Oublie un indicateur appris (fausse alerte).
#[tauri::command]
pub async fn shield_forget(kind: String, value: String) -> Result<String, String> {
    if !["exe_path", "exe_sha256", "ip", "domain"].contains(&kind.as_str()) {
        return Err("type inconnu".into());
    }
    let v = crate::admin_arg(&value)?;
    run_admin("nguba-service.exe", vec!["forget".into(), "--kind".into(), kind, "--value".into(), v]).await
}

/// Vérifie un fichier (ou tous les fichiers texte d'un dossier) avant de le
/// confier à un agent d'IA : consignes cachées, texte invisible...
#[tauri::command]
pub async fn ai_check_path(path: String) -> Result<serde_json::Value, String> {
    background(move || {
        let p = PathBuf::from(&path);
        let mut results = Vec::new();
        let mut checked = 0usize;
        if p.is_dir() {
            for e in walk(&p, 0).into_iter().take(3000) {
                if let Some(a) = nguba_behavior::promptguard::analyze_file(&e) {
                    checked += 1;
                    if a.score >= nguba_behavior::promptguard::SUSPECT {
                        results.push(serde_json::json!({"path": e, "analysis": a}));
                    }
                }
            }
        } else if let Some(a) = nguba_behavior::promptguard::analyze_file(&p) {
            checked = 1;
            results.push(serde_json::json!({"path": p, "analysis": a}));
        } else {
            return Err("fichier illisible ou trop gros (8 Mo au plus)".to_string());
        }
        results.sort_by_key(|r| std::cmp::Reverse(r["analysis"]["score"].as_u64().unwrap_or(0)));
        Ok(serde_json::json!({"checked": checked, "results": results, "dir": p.is_dir()}))
    })
    .await?
}

fn walk(dir: &std::path::Path, depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if depth > 8 {
        return out;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_lowercase();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if !matches!(name.as_str(), "node_modules" | ".git" | "target" | "__pycache__" | ".venv" | "venv") {
                out.extend(walk(&p, depth + 1));
            }
        } else {
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if nguba_behavior::promptguard::TEXT_EXTS.contains(&ext.as_str()) || nguba_behavior::promptguard::is_agent_rules_file(&p) {
                out.push(p);
            }
        }
    }
    out
}

#[tauri::command]
pub async fn ai_check_text(text: String) -> Result<nguba_behavior::promptguard::Analysis, String> {
    if text.len() > 2_000_000 {
        return Err("texte trop long".into());
    }
    background(move || nguba_behavior::promptguard::analyze(&text)).await
}

/// Rapport comportemental (réseau + applications) : HTML ouvert dans le navigateur.
#[tauri::command]
pub async fn behavior_report(days: u64) -> Result<String, String> {
    let days = days.clamp(1, 365);
    background(move || {
        let now = nguba_net::now_secs();
        let overview = crate::intel::overview_now();
        let events = read_events(
            &["threat", "behavior", "exploit_behavior", "script_threat", "risky_file", "exfiltration_suspected", "decoy_touched", "logon_attack", "self_protection"],
            5000,
        );
        let posture: Option<serde_json::Value> = std::fs::read(data_dir().join("posture.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let decoys = std::fs::read(data_dir().join("decoys.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v.get("decoys").and_then(|d| d.as_array()).map(|d| d.len())).unwrap_or(0);
        let (ai, _) = check_agents();
        let ai = serde_json::to_value(&ai).ok();
        let inv = nguba_net::inventory::Inventory::load(&nguba_net::ops::Paths::default().devices);
        let devices: Vec<serde_json::Value> = inv.devices.iter().filter_map(|d| serde_json::to_value(d).ok()).collect();
        let computer = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "cet ordinateur".into());
        let input = nguba_intel::behavior_report::Input {
            now,
            days,
            computer,
            version: env!("CARGO_PKG_VERSION").into(),
            network: &overview,
            events: &events,
            posture: posture.as_ref(),
            ai: ai.as_ref(),
            devices: &devices,
            decoys,
        };
        let html = nguba_intel::behavior_report::render(&input);
        let out_dir = nguba_net::user_dir().join("rapports");
        std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
        let out = out_dir.join(format!("rapport-comportemental-{now}.html"));
        std::fs::write(&out, html).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        let _ = std::process::Command::new("rundll32").arg("url.dll,FileProtocolHandler").arg(&out).spawn();
        Ok(out.display().to_string())
    })
    .await?
}

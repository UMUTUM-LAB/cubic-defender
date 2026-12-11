//! Journal d'audit : chaque action réseau (autorisée ou refusée) est notée,
//! avec la date, l'utilisateur Windows, les cibles et le résultat.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const AUDIT_FILE: &str = "net-audit.jsonl";
const MAX_SIZE: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub time: u64,
    pub user: String,
    /// `scope_add`, `scope_remove`, `discover`, `port_scan`, `refused`...
    pub action: String,
    pub target: String,
    #[serde(default)]
    pub detail: serde_json::Value,
}

pub fn default_path() -> PathBuf {
    crate::user_dir().join(AUDIT_FILE)
}

fn user() -> String {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "?".into())
}

/// Ajoute une ligne au journal (rotation à 5 Mo). Les erreurs d'écriture sont ignorées.
pub fn record(path: &Path, action: &str, target: &str, detail: serde_json::Value) {
    let e = AuditEntry { time: crate::now_secs(), user: user(), action: action.into(), target: target.into(), detail };
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    if fs::metadata(path).map(|m| m.len() > MAX_SIZE).unwrap_or(false) {
        let _ = fs::rename(path, path.with_extension("old.jsonl"));
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", serde_json::to_string(&e).unwrap_or_default());
    }
}

/// Dernières entrées, de la plus récente à la plus ancienne.
pub fn recent(path: &Path, limit: usize) -> Vec<AuditEntry> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut v: Vec<AuditEntry> = text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(limit).collect();
    v.truncate(limit);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_and_read_back() {
        let p = std::env::temp_dir().join(format!("nguba-audit-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&p);
        record(&p, "scope_add", "10.0.0.0/24", serde_json::json!({"label": "labo"}));
        record(&p, "refused", "8.8.8.8", serde_json::Value::Null);
        let r = recent(&p, 10);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].action, "refused");
        let _ = fs::remove_file(&p);
    }
}

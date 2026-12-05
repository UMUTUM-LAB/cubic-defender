//! Analyse réseau de CUBIC DEFENDER.
//!
//! Toute action active (découverte, scan de ports) ne vise que des cibles du
//! **périmètre déclaré** par l'utilisateur ([`scope`]) et est inscrite dans un
//! **journal d'audit** ([`audit`]). Il n'y a pas de scan « au hasard » sur Internet.
//!
//! - [`discover`] : cartes réseau, passerelle, appareils voisins (ping + table ARP).
//! - [`portscan`] : scan de ports TCP (connexion complète) avec bannières.
//! - [`connections`] : connexions actives de cet ordinateur, par programme.

pub mod audit;
pub mod connections;
pub mod discover;
pub mod portscan;
pub mod scope;
pub mod services;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Dossier des réglages réseau de l'utilisateur :
/// `%LOCALAPPDATA%\CubicDefender` (sinon `./cubic-data-user`).
pub fn user_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("CubicDefender"))
        .unwrap_or_else(|| PathBuf::from("cubic-data-user"))
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub mod ops {
    //! Actions complètes : vérification du périmètre, exécution, audit.
    //! Utilisées à l'identique par la ligne de commande et l'interface.

    use crate::{audit, discover, portscan, scope::Scope, services};
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    /// Emplacements du périmètre et du journal (modifiables pour les tests).
    #[derive(Debug, Clone)]
    pub struct Paths {
        pub scope: PathBuf,
        pub audit: PathBuf,
    }

    impl Default for Paths {
        fn default() -> Self {
            Self { scope: Scope::default_path(), audit: audit::default_path() }
        }
    }

    impl Paths {
        pub fn in_dir(dir: &Path) -> Self {
            Self { scope: dir.join(crate::scope::SCOPE_FILE), audit: dir.join(audit::AUDIT_FILE) }
        }
    }

    fn check(p: &Paths, action: &str, spec: &str) -> Result<Vec<std::net::IpAddr>, String> {
        Scope::load(&p.scope).resolve(spec).inspect_err(|e| {
            audit::record(&p.audit, "refused", spec, json!({ "action": action, "reason": e }));
        })
    }

    pub fn scope_add(p: &Paths, target: &str, label: &str) -> Result<bool, String> {
        let mut s = Scope::load(&p.scope);
        let added = s.add(target, label)?;
        if added {
            s.save(&p.scope).map_err(|e| format!("enregistrement du périmètre impossible : {e}"))?;
            audit::record(&p.audit, "scope_add", target, json!({ "label": label }));
        }
        Ok(added)
    }

    pub fn scope_remove(p: &Paths, target: &str) -> Result<bool, String> {
        let mut s = Scope::load(&p.scope);
        let removed = s.remove(target)?;
        if removed {
            s.save(&p.scope).map_err(|e| format!("enregistrement du périmètre impossible : {e}"))?;
            audit::record(&p.audit, "scope_remove", target, serde_json::Value::Null);
        }
        Ok(removed)
    }

    pub fn discover(
        p: &Paths,
        spec: &str,
        cancel: &AtomicBool,
        progress: impl Fn(u64, u64) + Sync,
    ) -> Result<discover::DiscoverReport, String> {
        let targets = check(p, "discover", spec)?;
        let r = discover::discover(&targets, cancel, progress);
        audit::record(
            &p.audit,
            "discover",
            spec,
            json!({ "addresses": targets.len(), "found": r.hosts.len(), "seconds": r.seconds, "cancelled": r.cancelled }),
        );
        Ok(r)
    }

    pub fn port_scan(
        p: &Paths,
        spec: &str,
        ports: &str,
        cancel: &AtomicBool,
        progress: impl Fn(u64, u64) + Sync,
    ) -> Result<portscan::ScanReport, String> {
        let ports = services::parse_ports(ports)?;
        let targets = check(p, "port_scan", spec)?;
        let opts = portscan::ScanOptions { ports, ..Default::default() };
        let r = portscan::scan(&targets, &opts, cancel, progress);
        let open: Vec<String> =
            r.hosts.iter().flat_map(|h| h.open.iter().map(move |o| format!("{}:{}", h.ip, o.port))).collect();
        audit::record(
            &p.audit,
            "port_scan",
            spec,
            json!({ "addresses": targets.len(), "ports": opts.ports.len(), "open": open, "seconds": r.seconds, "cancelled": r.cancelled }),
        );
        Ok(r)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn out_of_scope_is_refused_and_logged() {
            let dir = std::env::temp_dir().join(format!("cubic-ops-{}", std::process::id()));
            let p = Paths::in_dir(&dir);
            let cancel = AtomicBool::new(false);
            let err = port_scan(&p, "127.0.0.1", "1", &cancel, |_, _| {}).unwrap_err();
            assert!(err.contains("hors du périmètre"));
            assert!(scope_add(&p, "127.0.0.1", "test").unwrap());
            assert!(port_scan(&p, "127.0.0.1", "1", &cancel, |_, _| {}).is_ok());
            let log = audit::recent(&p.audit, 10);
            let actions: Vec<&str> = log.iter().map(|e| e.action.as_str()).collect();
            assert_eq!(actions, ["port_scan", "scope_add", "refused"]);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

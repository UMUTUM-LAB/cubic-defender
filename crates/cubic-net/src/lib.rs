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
pub mod capture;
pub mod connections;
pub mod discover;
pub mod fingerprint;
pub mod live;
pub mod osguess;
pub mod packets;
pub mod portscan;
pub mod scope;
pub mod services;
pub mod udp;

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

    /// Ce que l'utilisateur demande pour un scan de ports.
    #[derive(Debug, Clone)]
    pub struct PortScanRequest {
        /// Ports TCP : `top`, `all`, `1-1024`, `22,80`... (vide = aucun)
        pub tcp: String,
        /// Ports UDP : `top`, `53,161`... (vide = pas de scan UDP)
        pub udp: String,
        /// Identification des services et versions.
        pub versions: bool,
    }

    impl Default for PortScanRequest {
        fn default() -> Self {
            Self { tcp: "top".into(), udp: String::new(), versions: true }
        }
    }

    pub fn port_scan(
        p: &Paths,
        spec: &str,
        req: &PortScanRequest,
        cancel: &AtomicBool,
        progress: impl Fn(u64, u64) + Sync,
    ) -> Result<portscan::ScanReport, String> {
        let ports = if req.tcp.trim().is_empty() || req.tcp.trim() == "none" { Vec::new() } else { services::parse_ports(&req.tcp)? };
        let udp_ports = match req.udp.trim() {
            "" | "none" => Vec::new(),
            "top" => crate::udp::TOP_UDP.to_vec(),
            u => services::parse_ports(u)?,
        };
        if ports.is_empty() && udp_ports.is_empty() {
            return Err("Aucun port à analyser.".into());
        }
        if udp_ports.len() > 1024 {
            return Err("UDP : 1024 ports au maximum par scan (le scan UDP est lent).".into());
        }
        let targets = check(p, "port_scan", spec)?;
        let opts = portscan::ScanOptions { ports, udp_ports, versions: req.versions, ..Default::default() };
        let r = portscan::scan(&targets, &opts, cancel, progress);
        let open: Vec<String> = r
            .hosts
            .iter()
            .flat_map(|h| {
                h.open.iter().map(move |o| format!("{}:{}/tcp", h.ip, o.port)).chain(
                    h.udp.iter().filter(|u| u.state == "open").map(move |u| format!("{}:{}/udp", h.ip, u.port)),
                )
            })
            .collect();
        audit::record(
            &p.audit,
            "port_scan",
            spec,
            json!({ "addresses": targets.len(), "ports": opts.ports.len(), "udp_ports": opts.udp_ports.len(), "versions": opts.versions, "open": open, "seconds": r.seconds, "cancelled": r.cancelled }),
        );
        Ok(r)
    }

    /// Résultat d'une capture : fichier .pcapng + analyse.
    #[derive(Debug, Clone, serde::Serialize)]
    pub struct CaptureReport {
        pub file: String,
        pub capture_seconds: f64,
        pub stopped_early: bool,
        pub filters: Vec<String>,
        pub analysis: crate::packets::Analysis,
    }

    /// Capture le trafic des adresses du périmètre (pktmon, administrateur).
    #[allow(clippy::too_many_arguments)]
    pub fn capture(
        p: &Paths,
        seconds: u64,
        max_mb: u64,
        out_dir: Option<&Path>,
        stop_file: Option<&Path>,
        live_file: Option<&Path>,
        cancel: &AtomicBool,
        progress: impl Fn(u64, u64),
    ) -> Result<CaptureReport, String> {
        let scope = Scope::load(&p.scope);
        let filters: Vec<String> = scope.entries.iter().map(|e| e.target.to_string()).collect();
        if filters.is_empty() {
            let e = "Le périmètre est vide : ajoutez d'abord les réseaux ou adresses dont vous voulez capturer le trafic.".to_string();
            audit::record(&p.audit, "refused", "capture", json!({ "action": "capture", "reason": e }));
            return Err(e);
        }
        let seconds = seconds.clamp(5, 3600);
        let dir = out_dir.map(Path::to_path_buf).unwrap_or_else(crate::capture::default_dir);
        let opts = crate::capture::CaptureOptions {
            filters: filters.clone(),
            seconds,
            max_mb,
            output: crate::capture::new_file_name(&dir),
            stop_file: stop_file.map(Path::to_path_buf),
            live_file: live_file.map(Path::to_path_buf),
        };
        let r = match crate::capture::capture(&opts, cancel, progress) {
            Ok(r) => r,
            Err(e) => {
                audit::record(&p.audit, "capture_failed", &filters.join(" "), json!({ "error": e }));
                return Err(e);
            }
        };
        let bytes = std::fs::read(&r.file).map_err(|e| format!("lecture de {} impossible : {e}", r.file.display()))?;
        let analysis = crate::packets::analyze_file(&bytes)?;
        audit::record(
            &p.audit,
            "capture",
            &filters.join(" "),
            json!({ "seconds": r.seconds, "packets": analysis.packets, "bytes": analysis.bytes, "alerts": analysis.alerts.len(), "file": r.file }),
        );
        Ok(CaptureReport { file: r.file.display().to_string(), capture_seconds: r.seconds, stopped_early: r.stopped_early, filters, analysis })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn out_of_scope_is_refused_and_logged() {
            let dir = std::env::temp_dir().join(format!("cubic-ops-{}", std::process::id()));
            let p = Paths::in_dir(&dir);
            let cancel = AtomicBool::new(false);
            let req = PortScanRequest { tcp: "1".into(), ..Default::default() };
            let err = port_scan(&p, "127.0.0.1", &req, &cancel, |_, _| {}).unwrap_err();
            assert!(err.contains("hors du périmètre"));
            assert!(scope_add(&p, "127.0.0.1", "test").unwrap());
            assert!(port_scan(&p, "127.0.0.1", &req, &cancel, |_, _| {}).is_ok());
            let log = audit::recent(&p.audit, 10);
            let actions: Vec<&str> = log.iter().map(|e| e.action.as_str()).collect();
            assert_eq!(actions, ["port_scan", "scope_add", "refused"]);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

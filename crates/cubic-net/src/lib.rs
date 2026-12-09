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
pub mod checks;
pub mod connections;
pub mod discover;
pub mod fingerprint;
pub mod history;
pub mod inventory;
pub mod live;
pub mod osguess;
pub mod packets;
pub mod portscan;
pub mod report;
pub mod scope;
pub mod services;
pub mod traceroute;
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

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub mod ops {
    //! Actions complètes : vérification du périmètre, exécution, audit.
    //! Utilisées à l'identique par la ligne de commande et l'interface.

    use crate::{audit, discover, portscan, scope::Scope, services};
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    /// Emplacements du périmètre, du journal, de l'historique et de
    /// l'inventaire (modifiables pour les tests).
    #[derive(Debug, Clone)]
    pub struct Paths {
        pub scope: PathBuf,
        pub audit: PathBuf,
        pub history: PathBuf,
        pub devices: PathBuf,
    }

    impl Default for Paths {
        fn default() -> Self {
            Self { scope: Scope::default_path(), audit: audit::default_path(), history: crate::history::default_dir(), devices: crate::inventory::default_path() }
        }
    }

    impl Paths {
        pub fn in_dir(dir: &Path) -> Self {
            Self {
                scope: dir.join(crate::scope::SCOPE_FILE),
                audit: dir.join(audit::AUDIT_FILE),
                history: dir.join("net-history"),
                devices: dir.join("devices.json"),
            }
        }
    }

    /// Profils de scan, du plus léger au plus poussé.
    pub const PROFILES: &[(&str, &str)] = &[
        ("rapide", "ports les plus courants, sans identification : quelques secondes"),
        ("standard", "ports courants, services et versions, vérifications de sécurité"),
        ("complet", "les 65 535 ports TCP + UDP courants, versions et vérifications : long"),
        ("discret", "ports courants, très lentement et peu de connexions à la fois (moins visible, ne sature pas un petit équipement)"),
    ];

    /// Réglages d'un profil : (ports TCP, ports UDP, versions, vérifications, connexions simultanées, délai ms, pause ms).
    pub fn profile(name: &str) -> Option<(&'static str, &'static str, bool, bool, usize, u64, u64)> {
        Some(match name {
            "rapide" => ("top", "", false, false, 256, 500, 0),
            "standard" => ("top", "", true, true, 128, 800, 0),
            "complet" => ("all", "top", true, true, 384, 600, 0),
            "discret" => ("top", "", true, true, 4, 1500, 250),
            _ => return None,
        })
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
        let mut r = discover::discover(&targets, cancel, progress);
        if !r.cancelled {
            // Inventaire : appareils jamais vus auparavant.
            let mut inv = crate::inventory::Inventory::load(&p.devices);
            let seen: Vec<crate::inventory::Seen> = r.hosts.iter().filter(|h| !h.is_self).map(|h| crate::inventory::Seen { ip: h.ip.to_string(), mac: h.mac.clone(), name: h.hostname.clone() }).collect();
            r.new_devices = inv.observe(&seen, crate::now_secs()).into_iter().map(|d| d.ip).collect();
            let _ = inv.save(&p.devices);
            r.diff = crate::history::record(&p.history, &crate::history::Snapshot::from_discover(spec, &r));
        }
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
        /// Vérifications de sécurité sur les services trouvés.
        pub checks: bool,
        /// Profil (rapide, standard, complet, discret) : remplace les réglages ci-dessus.
        pub profile: Option<String>,
    }

    impl Default for PortScanRequest {
        fn default() -> Self {
            Self { tcp: "top".into(), udp: String::new(), versions: true, checks: true, profile: None }
        }
    }

    pub fn port_scan(
        p: &Paths,
        spec: &str,
        req: &PortScanRequest,
        cancel: &AtomicBool,
        progress: impl Fn(u64, u64) + Sync,
    ) -> Result<portscan::ScanReport, String> {
        let mut req = req.clone();
        let mut tuning = None;
        if let Some(name) = req.profile.clone() {
            let (tcp, udp, versions, checks, workers, timeout, delay) = profile(&name).ok_or_else(|| format!("profil inconnu : {name} (rapide, standard, complet, discret)"))?;
            req.tcp = tcp.into();
            req.udp = udp.into();
            req.versions = versions;
            req.checks = checks;
            tuning = Some((workers, timeout, delay));
        }
        let req = &req;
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
        let mut opts = portscan::ScanOptions { ports, udp_ports, versions: req.versions, checks: req.checks && req.versions, ..Default::default() };
        if let Some((workers, timeout, delay)) = tuning {
            opts.workers = workers;
            opts.timeout = std::time::Duration::from_millis(timeout);
            opts.delay_ms = delay;
        }
        let mut r = portscan::scan(&targets, &opts, cancel, progress);
        r.profile = req.profile.clone();
        if !r.cancelled {
            r.diff = crate::history::record(&p.history, &crate::history::Snapshot::from_ports(spec, req.profile.as_deref(), &r));
        }
        let findings: usize = r.hosts.iter().map(|h| h.findings.len()).sum();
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
            json!({ "addresses": targets.len(), "profile": req.profile, "ports": opts.ports.len(), "udp_ports": opts.udp_ports.len(), "versions": opts.versions, "checks": opts.checks, "open": open, "findings": findings, "seconds": r.seconds, "cancelled": r.cancelled }),
        );
        Ok(r)
    }

    /// Traceroute vers une machine du périmètre.
    pub fn traceroute(p: &Paths, spec: &str, max_hops: u8) -> Result<crate::traceroute::Trace, String> {
        let targets = check(p, "traceroute", spec)?;
        if targets.len() != 1 {
            return Err("Traceroute : indiquez une seule adresse.".into());
        }
        let t = crate::traceroute::trace(targets[0], max_hops);
        match &t {
            Ok(t) => audit::record(&p.audit, "traceroute", spec, json!({ "hops": t.hops.len(), "reached": t.reached })),
            Err(e) => audit::record(&p.audit, "traceroute", spec, json!({ "error": e })),
        }
        t
    }

    /// Surveillance passive : nouveaux appareils dans la table ARP (aucun paquet envoyé).
    pub fn watch_new_devices(p: &Paths) -> Vec<crate::inventory::Device> {
        let mut inv = crate::inventory::Inventory::load(&p.devices);
        let new = inv.observe(&crate::inventory::passive_neighbors(), crate::now_secs());
        let _ = inv.save(&p.devices);
        if !new.is_empty() {
            audit::record(&p.audit, "new_devices", "réseau local", json!({ "devices": new.iter().map(|d| format!("{} {}", d.ip, d.mac.clone().unwrap_or_default())).collect::<Vec<_>>() }));
        }
        new
    }

    /// Rapport HTML d'un scan enregistré (le plus récent si `file` est vide).
    fn report_source(p: &Paths, file: Option<&Path>) -> Result<PathBuf, String> {
        match file {
            Some(f) => Ok(f.to_path_buf()),
            None => crate::history::list(&p.history)
                .into_iter()
                .find(|e| e.kind == "ports")
                .map(|e| e.file)
                .ok_or_else(|| "Aucun scan de ports enregistré : lancez d'abord un scan.".to_string()),
        }
    }

    /// Logiciels avec version repérés dans le scan du rapport (pour chercher les CVE).
    pub fn report_products(p: &Paths, file: Option<&Path>) -> Vec<(String, String)> {
        let Some(snap) = report_source(p, file).ok().and_then(|f| crate::history::load(&f)) else { return Vec::new() };
        let mut v: Vec<(String, String)> = snap.hosts.iter().flat_map(|h| h.ports.iter()).filter_map(|o| Some((o.product.clone()?, o.version.clone()?))).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn report(p: &Paths, file: Option<&Path>, vulns: &serde_json::Value, out: &Path) -> Result<PathBuf, String> {
        let entries = crate::history::list(&p.history);
        let chosen = report_source(p, file)?;
        let snap = crate::history::load(&chosen).ok_or("scan enregistré illisible")?;
        let prev = entries.iter().filter(|e| e.kind == snap.kind && e.target == snap.target && e.time < snap.time).find_map(|e| crate::history::load(&e.file));
        let diff = prev.map(|old| crate::history::diff(&old, &snap));
        let author = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "?".into());
        let html = crate::report::html(&snap, diff.as_ref(), vulns, &author);
        if let Some(d) = out.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        std::fs::write(out, html).map_err(|e| format!("écriture du rapport impossible : {e}"))?;
        audit::record(&p.audit, "report", &snap.target, json!({ "file": out }));
        Ok(out.to_path_buf())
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

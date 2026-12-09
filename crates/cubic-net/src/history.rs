//! Historique des scans et comparaison avec le précédent : machines
//! apparues ou disparues, ports ouverts ou fermés, versions changées.
//! Fichiers JSON dans `%LOCALAPPDATA%\CubicDefender\net-history`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 300;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapPort {
    pub port: u16,
    pub proto: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapHost {
    pub ip: String,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ports: Vec<SnapPort>,
    #[serde(default)]
    pub findings: Vec<crate::checks::Finding>,
    /// Système estimé.
    #[serde(default)]
    pub os: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub time: u64,
    /// `ports` (scan de ports) ou `discover` (découverte).
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub profile: Option<String>,
    pub hosts: Vec<SnapHost>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PortChange {
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub service: Option<String>,
    /// Version avant / après (pour les changements de version).
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Diff {
    /// Date du scan de référence.
    pub since: u64,
    pub new_hosts: Vec<String>,
    pub gone_hosts: Vec<String>,
    pub opened: Vec<PortChange>,
    pub closed: Vec<PortChange>,
    pub changed: Vec<PortChange>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.new_hosts.is_empty() && self.gone_hosts.is_empty() && self.opened.is_empty() && self.closed.is_empty() && self.changed.is_empty()
    }
}

pub fn default_dir() -> PathBuf {
    crate::user_dir().join("net-history")
}

impl Snapshot {
    pub fn from_ports(target: &str, profile: Option<&str>, r: &crate::portscan::ScanReport) -> Self {
        let hosts = r
            .hosts
            .iter()
            .map(|h| SnapHost {
                ip: h.ip.to_string(),
                mac: None,
                name: None,
                ports: h
                    .open
                    .iter()
                    .map(|o| SnapPort { port: o.port, proto: "tcp".into(), service: o.service.clone(), product: o.product.clone(), version: o.version.clone() })
                    .chain(h.udp.iter().filter(|u| u.state == "open").map(|u| SnapPort { port: u.port, proto: "udp".into(), service: u.service.clone(), product: None, version: None }))
                    .collect(),
                findings: h.findings.clone(),
                os: h.os.as_ref().map(|o| o.family.clone()),
            })
            .collect();
        Snapshot { time: crate::now_secs(), kind: "ports".into(), target: target.into(), profile: profile.map(str::to_string), hosts }
    }

    pub fn from_discover(target: &str, r: &crate::discover::DiscoverReport) -> Self {
        let hosts = r.hosts.iter().map(|h| SnapHost { ip: h.ip.to_string(), mac: h.mac.clone(), name: h.hostname.clone(), ports: Vec::new(), findings: Vec::new(), os: h.os.as_ref().map(|o| o.family.clone()) }).collect();
        Snapshot { time: crate::now_secs(), kind: "discover".into(), target: target.into(), profile: None, hosts }
    }
}

fn label(p: &SnapPort) -> Option<String> {
    match (&p.product, &p.version) {
        (Some(a), Some(v)) => Some(format!("{a} {v}")),
        (Some(a), None) => Some(a.clone()),
        _ => None,
    }
}

/// Compare deux scans de la même cible.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Diff {
    let mut d = Diff { since: old.time, ..Default::default() };
    let find = |s: &Snapshot, ip: &str| s.hosts.iter().find(|h| h.ip == ip).cloned();
    for h in &new.hosts {
        match find(old, &h.ip) {
            None => {
                d.new_hosts.push(h.ip.clone());
                for p in &h.ports {
                    d.opened.push(PortChange { ip: h.ip.clone(), port: p.port, proto: p.proto.clone(), service: p.service.clone(), before: None, after: label(p) });
                }
            }
            Some(o) => {
                for p in &h.ports {
                    match o.ports.iter().find(|x| x.port == p.port && x.proto == p.proto) {
                        None => d.opened.push(PortChange { ip: h.ip.clone(), port: p.port, proto: p.proto.clone(), service: p.service.clone(), before: None, after: label(p) }),
                        Some(x) if label(x).is_some() && label(p).is_some() && label(x) != label(p) => {
                            d.changed.push(PortChange { ip: h.ip.clone(), port: p.port, proto: p.proto.clone(), service: p.service.clone(), before: label(x), after: label(p) })
                        }
                        _ => {}
                    }
                }
                for x in &o.ports {
                    if !h.ports.iter().any(|p| p.port == x.port && p.proto == x.proto) {
                        d.closed.push(PortChange { ip: h.ip.clone(), port: x.port, proto: x.proto.clone(), service: x.service.clone(), before: label(x), after: None });
                    }
                }
            }
        }
    }
    for o in &old.hosts {
        if find(new, &o.ip).is_none() {
            d.gone_hosts.push(o.ip.clone());
        }
    }
    d
}

/// Enregistre le scan ; renvoie les différences avec le dernier scan du même type et de la même cible.
pub fn record(dir: &Path, snap: &Snapshot) -> Option<Diff> {
    let prev = list(dir).into_iter().find(|e| e.kind == snap.kind && e.target == snap.target).and_then(|e| load(&e.file));
    let _ = std::fs::create_dir_all(dir);
    let safe: String = snap.target.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).take(60).collect();
    let file = dir.join(format!("{}-{}-{safe}.json", snap.time, snap.kind));
    if let Ok(j) = serde_json::to_vec(snap) {
        let _ = std::fs::write(&file, j);
    }
    // Rotation : on garde les plus récents.
    let mut files = list(dir);
    if files.len() > MAX_FILES {
        for e in files.drain(MAX_FILES..) {
            let _ = std::fs::remove_file(e.file);
        }
    }
    prev.map(|p| diff(&p, snap))
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub time: u64,
    pub kind: String,
    pub target: String,
    pub profile: Option<String>,
    pub hosts: usize,
    pub ports: usize,
    pub findings: usize,
    pub file: PathBuf,
}

/// Scans enregistrés, du plus récent au plus ancien.
pub fn list(dir: &Path) -> Vec<Entry> {
    let mut out: Vec<Entry> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| {
            let s = load(&e.path())?;
            Some(Entry {
                time: s.time,
                kind: s.kind,
                target: s.target,
                profile: s.profile,
                hosts: s.hosts.len(),
                ports: s.hosts.iter().map(|h| h.ports.len()).sum(),
                findings: s.hosts.iter().map(|h| h.findings.len()).sum(),
                file: e.path(),
            })
        })
        .collect();
    out.sort_by(|a, b| b.time.cmp(&a.time).then(b.file.cmp(&a.file)));
    out
}

pub fn load(file: &Path) -> Option<Snapshot> {
    serde_json::from_slice(&std::fs::read(file).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::type_complexity)]
    fn snap(t: u64, hosts: Vec<(&str, Vec<(u16, Option<&str>)>)>) -> Snapshot {
        Snapshot {
            time: t,
            kind: "ports".into(),
            target: "192.168.1.0/24".into(),
            profile: None,
            hosts: hosts
                .into_iter()
                .map(|(ip, ports)| SnapHost {
                    ip: ip.into(),
                    mac: None,
                    name: None,
                    ports: ports.into_iter().map(|(p, v)| SnapPort { port: p, proto: "tcp".into(), service: None, product: v.map(|_| "OpenSSH".into()), version: v.map(str::to_string) }).collect(),
                    findings: Vec::new(),
                    os: None,
                })
                .collect(),
        }
    }

    #[test]
    fn diff_and_record() {
        let dir = std::env::temp_dir().join(format!("cubic-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = snap(100, vec![("10.0.0.1", vec![(22, Some("8.9")), (80, None)]), ("10.0.0.2", vec![(445, None)])]);
        assert!(record(&dir, &a).is_none());
        let b = snap(200, vec![("10.0.0.1", vec![(22, Some("9.6")), (3389, None)]), ("10.0.0.3", vec![(23, None)])]);
        let d = record(&dir, &b).unwrap();
        assert_eq!(d.since, 100);
        assert_eq!(d.new_hosts, vec!["10.0.0.3"]);
        assert_eq!(d.gone_hosts, vec!["10.0.0.2"]);
        assert_eq!(d.opened.iter().map(|p| p.port).collect::<Vec<_>>(), vec![3389, 23]);
        assert_eq!(d.closed.iter().map(|p| p.port).collect::<Vec<_>>(), vec![80]);
        assert_eq!(d.changed[0].before.as_deref(), Some("OpenSSH 8.9"));
        assert_eq!(d.changed[0].after.as_deref(), Some("OpenSSH 9.6"));
        let l = list(&dir);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].time, 200);
        assert!(diff(&b, &b).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

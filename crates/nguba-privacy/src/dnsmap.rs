//! Noms de domaine **par programme** : quel exécutable a demandé quel nom.
//!
//! Le cache DNS de Windows (lu par l'intelligence réseau) donne les noms
//! résolus, mais pas qui les a demandés. Le service écoute en plus le
//! fournisseur ETW Microsoft-Windows-DNS-Client (événement 3008, « requête
//! terminée »), qui donne le processus, le nom et les adresses obtenues. Le
//! résumé est écrit dans `%ProgramData%\Nguba\dns-by-program.json`, lisible
//! par l'interface, pour attribuer à un programme un nom généré par
//! algorithme, un tunnel DNS ou un DNS dynamique.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = "dns-by-program.json";
/// Un nom non redemandé depuis 24 h est oublié.
pub const KEEP_SECS: u64 = 86_400;
const MAX_NAMES: usize = 5000;
const MAX_PROGRAMS_PER_NAME: usize = 8;

/// Une requête vue par l'ETW (avant regroupement).
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub exe: String,
    pub name: String,
    pub ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NameEntry {
    /// Exécutable -> nombre de requêtes.
    pub programs: BTreeMap<String, u64>,
    pub ips: Vec<IpAddr>,
    pub first: u64,
    pub last: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsMap {
    pub updated: u64,
    pub names: BTreeMap<String, NameEntry>,
}

pub fn default_path() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("nguba-data"));
    let dir = if std::env::var_os("ProgramData").is_some() { base.join("Nguba") } else { base };
    dir.join(FILE_NAME)
}

impl DnsMap {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn add(&mut self, q: &Query, now: u64) {
        let name = q.name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || name.len() > 253 || q.exe.is_empty() {
            return;
        }
        if !self.names.contains_key(&name) && self.names.len() >= MAX_NAMES {
            self.prune(now, true);
            if self.names.len() >= MAX_NAMES {
                return;
            }
        }
        let e = self.names.entry(name).or_insert_with(|| NameEntry { first: now, ..Default::default() });
        e.last = now;
        if e.programs.contains_key(&q.exe) || e.programs.len() < MAX_PROGRAMS_PER_NAME {
            *e.programs.entry(q.exe.clone()).or_default() += 1;
        }
        for ip in &q.ips {
            if !e.ips.contains(ip) && e.ips.len() < 16 {
                e.ips.push(*ip);
            }
        }
        self.updated = now;
    }

    /// Oublie les noms trop anciens (ou la moitié la plus ancienne si `hard`).
    pub fn prune(&mut self, now: u64, hard: bool) {
        self.names.retain(|_, e| now.saturating_sub(e.last) < KEEP_SECS);
        if hard && self.names.len() >= MAX_NAMES {
            let mut lasts: Vec<u64> = self.names.values().map(|e| e.last).collect();
            lasts.sort_unstable();
            let cut = lasts[lasts.len() / 2];
            self.names.retain(|_, e| e.last > cut);
        }
    }

    /// Programme principal ayant demandé `name` (le plus fréquent).
    pub fn program_of(&self, name: &str) -> Option<&str> {
        let e = self.names.get(&name.trim_end_matches('.').to_ascii_lowercase())?;
        e.programs.iter().max_by_key(|(_, n)| **n).map(|(p, _)| p.as_str())
    }

    /// Programmes ayant demandé un nom qui se résout en `ip`.
    pub fn programs_for_ip(&self, ip: IpAddr) -> Vec<(&str, &str)> {
        self.names
            .iter()
            .filter(|(_, e)| e.ips.contains(&ip))
            .flat_map(|(n, e)| e.programs.keys().map(move |p| (p.as_str(), n.as_str())))
            .collect()
    }
}

/// Lit le champ `QueryResults` de l'événement 3008 :
/// `"type:  5 cdn.example.net;93.184.216.34;::ffff:93.184.216.34;"`.
pub fn parse_results(s: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for part in s.split(';') {
        let p = part.trim();
        if p.is_empty() || p.starts_with("type:") {
            continue;
        }
        let p = p.strip_prefix("::ffff:").unwrap_or(p);
        if let Ok(ip) = p.parse::<IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_parsing() {
        let ips = parse_results("type:  5 edge.example.net;93.184.216.34;::ffff:93.184.216.34;2606:2800:220:1::1;");
        assert_eq!(ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap(), "2606:2800:220:1::1".parse().unwrap()]);
        assert!(parse_results("").is_empty());
    }

    #[test]
    fn map_attribution_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join(FILE_NAME);
        let mut m = DnsMap::default();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..3 {
            m.add(&Query { exe: r"C:\Users\a\AppData\Roaming\x\agent.exe".into(), name: "QWXZT8.example.com.".into(), ips: vec![ip] }, 100);
        }
        m.add(&Query { exe: r"C:\Windows\System32\svchost.exe".into(), name: "qwxzt8.example.com".into(), ips: vec![] }, 101);
        m.save(&f).unwrap();
        let m2 = DnsMap::load(&f);
        assert_eq!(m2.program_of("qwxzt8.example.com"), Some(r"C:\Users\a\AppData\Roaming\x\agent.exe"));
        assert_eq!(m2.programs_for_ip(ip).len(), 2);
        let mut m3 = m2.clone();
        m3.prune(100 + KEEP_SECS + 5, false);
        assert!(m3.names.is_empty());
    }
}

//! Inventaire des appareils connus du réseau local, pour signaler les
//! **nouveaux appareils**. Il est alimenté par les découvertes et par une
//! lecture passive de la table ARP de Windows (aucun paquet envoyé).
//! Fichier : `%LOCALAPPDATA%\CubicDefender\devices.json`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Device {
    /// Adresse MAC (ou adresse IP si la MAC est inconnue).
    pub key: String,
    pub ip: String,
    pub mac: Option<String>,
    pub name: Option<String>,
    /// Nom donné par l'utilisateur (« Imprimante du bureau »...).
    #[serde(default)]
    pub label: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Validé par l'utilisateur (appareil connu et légitime).
    #[serde(default)]
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub devices: Vec<Device>,
    /// Date de la première observation : tant qu'elle est récente, rien n'est « nouveau ».
    pub since: u64,
}

pub fn default_path() -> PathBuf {
    crate::user_dir().join("devices.json")
}

/// Appareil vu sur le réseau.
#[derive(Debug, Clone)]
pub struct Seen {
    pub ip: String,
    pub mac: Option<String>,
    pub name: Option<String>,
}

impl Inventory {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)
    }

    /// Intègre des observations ; renvoie les appareils jamais vus. La toute
    /// première observation sert de référence (aucun appareil n'est « nouveau »).
    pub fn observe(&mut self, seen: &[Seen], now: u64) -> Vec<Device> {
        let baseline = self.devices.is_empty() && self.since == 0;
        if self.since == 0 {
            self.since = now;
        }
        let mut new = Vec::new();
        for s in seen {
            let key = s.mac.clone().map(|m| m.to_lowercase()).unwrap_or_else(|| s.ip.clone());
            match self.devices.iter_mut().find(|d| d.key == key) {
                Some(d) => {
                    d.last_seen = now;
                    d.ip = s.ip.clone();
                    if s.name.is_some() {
                        d.name = s.name.clone();
                    }
                }
                None => {
                    let d = Device { key, ip: s.ip.clone(), mac: s.mac.clone(), name: s.name.clone(), label: None, first_seen: now, last_seen: now, trusted: baseline };
                    if !baseline {
                        new.push(d.clone());
                    }
                    self.devices.push(d);
                }
            }
        }
        new
    }

    pub fn set(&mut self, key: &str, label: Option<String>, trusted: bool) -> bool {
        let k = key.trim().to_lowercase().replace('-', ":");
        match self.devices.iter_mut().find(|d| d.key == k || d.ip == key.trim()) {
            Some(d) => {
                // `None` garde le nom actuel ; une chaîne vide l'efface.
                if let Some(l) = label {
                    d.label = Some(l).filter(|l| !l.trim().is_empty());
                }
                d.trusted = trusted;
                true
            }
            None => false,
        }
    }
}

/// Lecture passive : voisins de la table ARP situés sur les réseaux locaux.
pub fn passive_neighbors() -> Vec<Seen> {
    let nets = crate::discover::local_networks();
    let mut out: Vec<Seen> = crate::discover::neighbors()
        .into_iter()
        .filter(|n| n.mac.as_deref().is_some_and(|m| {
            let m = m.to_uppercase();
            m != "FF:FF:FF:FF:FF:FF" && !m.starts_with("01:00:5E") && !m.starts_with("33:33")
        }))
        .filter(|n| nets.iter().any(|net| net.contains(&n.ip)))
        .map(|n| Seen { ip: n.ip.to_string(), mac: n.mac, name: None })
        .collect();
    out.dedup_by(|a, b| a.mac == b.mac);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_then_new_devices() {
        let mut inv = Inventory::default();
        let a = Seen { ip: "192.168.1.10".into(), mac: Some("AA:BB:CC:00:00:01".into()), name: None };
        assert!(inv.observe(std::slice::from_ref(&a), 100).is_empty(), "première observation = référence");
        assert!(inv.devices[0].trusted);
        let b = Seen { ip: "192.168.1.50".into(), mac: Some("aa:bb:cc:00:00:02".into()), name: Some("tel".into()) };
        let moved = Seen { ip: "192.168.1.11".into(), ..a.clone() };
        let n = inv.observe(&[moved, b], 200);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].ip, "192.168.1.50");
        assert!(!n[0].trusted);
        assert_eq!(inv.devices[0].ip, "192.168.1.11");
        assert!(inv.set("aa:bb:cc:00:00:02", Some("Téléphone".into()), true));
        let p = std::env::temp_dir().join(format!("cubic-inv-{}.json", std::process::id()));
        inv.save(&p).unwrap();
        assert_eq!(Inventory::load(&p).devices.len(), 2);
        let _ = std::fs::remove_file(p);
    }
}

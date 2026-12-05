//! Périmètre autorisé : les réseaux et adresses que l'utilisateur déclare
//! avoir le droit d'analyser (son réseau, un client sous mandat, un labo...).

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

/// Nombre maximal d'adresses visées par une seule action (un /20 en IPv4).
pub const MAX_HOSTS: usize = 4096;

pub const SCOPE_FILE: &str = "net-scope.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScopeEntry {
    /// Réseau ou adresse, ex. `192.168.1.0/24` ou `10.0.0.5`.
    pub target: IpNet,
    /// Description libre (ex. « Réseau du bureau », « Client X, mandat du 12/01 »).
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub added_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scope {
    pub entries: Vec<ScopeEntry>,
}

/// Lit `192.168.1.0/24`, `10.0.0.5` ou `fe80::1`.
pub fn parse_net(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    if s.contains('/') {
        s.parse::<IpNet>().map(|n| n.trunc()).map_err(|_| format!("« {s} » n'est pas un réseau valide (ex. 192.168.1.0/24)"))
    } else {
        s.parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| format!("« {s} » n'est pas une adresse IP valide (ex. 192.168.1.10 ou 192.168.1.0/24)"))
    }
}

impl Scope {
    pub fn default_path() -> PathBuf {
        crate::user_dir().join(SCOPE_FILE)
    }

    pub fn load(path: &Path) -> Scope {
        fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap_or_default())?;
        fs::rename(tmp, path)
    }

    /// Ajoute une cible ; renvoie `false` si elle y était déjà.
    pub fn add(&mut self, target: &str, label: &str) -> Result<bool, String> {
        let net = parse_net(target)?;
        if self.entries.iter().any(|e| e.target == net) {
            return Ok(false);
        }
        self.entries.push(ScopeEntry { target: net, label: label.trim().to_string(), added_at: crate::now_secs() });
        Ok(true)
    }

    pub fn remove(&mut self, target: &str) -> Result<bool, String> {
        let net = parse_net(target)?;
        let before = self.entries.len();
        self.entries.retain(|e| e.target != net);
        Ok(self.entries.len() != before)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|e| e.target.contains(&ip))
    }

    /// Transforme une cible (réseau, adresse ou nom d'hôte) en liste d'adresses,
    /// en vérifiant que **chacune** est dans le périmètre.
    pub fn resolve(&self, spec: &str) -> Result<Vec<IpAddr>, String> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err("Aucune cible indiquée.".into());
        }
        let addrs: Vec<IpAddr> = if let Ok(net) = parse_net(spec) {
            expand(net)?
        } else {
            // Nom d'hôte : résolu, puis chaque adresse est vérifiée.
            let mut v: Vec<IpAddr> = (spec, 0)
                .to_socket_addrs()
                .map_err(|e| format!("« {spec} » introuvable : {e}"))?
                .map(|a| a.ip())
                .collect();
            v.sort();
            v.dedup();
            v
        };
        if addrs.is_empty() {
            return Err(format!("« {spec} » ne contient aucune adresse."));
        }
        if let Some(out) = addrs.iter().find(|a| !self.contains(**a)) {
            return Err(format!(
                "{out} est hors du périmètre autorisé. Ajoutez d'abord la cible au périmètre (réseau ou adresse que vous avez le droit d'analyser)."
            ));
        }
        Ok(addrs)
    }
}

/// Adresses d'un réseau (sans l'adresse réseau ni la diffusion en IPv4).
pub fn expand(net: IpNet) -> Result<Vec<IpAddr>, String> {
    let too_big = || format!("{net} contient trop d'adresses (maximum {MAX_HOSTS} par action) : découpez-le en réseaux plus petits.");
    let bits = net.max_prefix_len() - net.prefix_len();
    if bits > 12 {
        return Err(too_big());
    }
    let v: Vec<IpAddr> = net.hosts().collect();
    if v.len() > MAX_HOSTS {
        return Err(too_big());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_contains() {
        let mut s = Scope::default();
        assert!(s.add("192.168.1.0/24", "maison").unwrap());
        assert!(!s.add("192.168.1.7/24", "").unwrap(), "même réseau après troncature");
        assert!(s.add("10.0.0.5", "").unwrap());
        assert!(s.contains("192.168.1.200".parse().unwrap()));
        assert!(s.contains("10.0.0.5".parse().unwrap()));
        assert!(!s.contains("10.0.0.6".parse().unwrap()));
        assert!(!s.contains("8.8.8.8".parse().unwrap()));
        assert!(s.add("pas une ip", "").is_err());
    }

    #[test]
    fn resolve_checks_every_address() {
        let mut s = Scope::default();
        s.add("192.168.1.0/25", "").unwrap();
        assert_eq!(s.resolve("192.168.1.0/25").unwrap().len(), 126);
        assert!(s.resolve("192.168.1.0/24").unwrap_err().contains("hors du périmètre"));
        assert!(s.resolve("8.8.8.8").is_err());
        assert_eq!(s.resolve("192.168.1.10").unwrap(), vec!["192.168.1.10".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn huge_networks_are_refused() {
        let mut s = Scope::default();
        s.add("10.0.0.0/8", "").unwrap();
        assert!(s.resolve("10.0.0.0/8").unwrap_err().contains("trop d'adresses"));
        assert_eq!(s.resolve("10.0.0.0/20").unwrap().len(), 4094);
        s.add("0.0.0.0/0", "").unwrap();
        assert!(s.resolve("0.0.0.0/0").is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("cubic-net-scope-{}", std::process::id()));
        let p = dir.join(SCOPE_FILE);
        let mut s = Scope::default();
        s.add("127.0.0.1", "test").unwrap();
        s.save(&p).unwrap();
        assert!(Scope::load(&p).contains("127.0.0.1".parse().unwrap()));
        let _ = fs::remove_dir_all(dir);
    }
}

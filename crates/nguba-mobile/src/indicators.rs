//! Logiciels espions connus pour téléphone : paquets, certificats et serveurs.
//! Liste intégrée, remplaçable par une version plus récente signée par NGUBA.

use nguba_engine::bundle;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

const FILE: &str = "mobile-indicators.json";
const SIG: &str = "mobile-indicators.json.sig";

#[derive(Deserialize)]
struct Family {
    name: String,
    packages: Vec<String>,
    certs: Vec<String>,
    domains: Vec<String>,
}

#[derive(Deserialize)]
struct Raw {
    format: u32,
    version: u64,
    families: Vec<Family>,
}

pub struct Indicators {
    pub version: u64,
    pub families: usize,
    packages: HashMap<String, String>,
    certs: HashMap<String, String>,
    domains: HashMap<String, String>,
}

impl Indicators {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        let raw: Raw = serde_json::from_slice(bytes).map_err(|e| invalid(e.to_string()))?;
        if raw.format != 1 {
            return Err(invalid(format!("format inconnu : {}", raw.format)));
        }
        let mut s = Self {
            version: raw.version,
            families: raw.families.len(),
            packages: HashMap::new(),
            certs: HashMap::new(),
            domains: HashMap::new(),
        };
        for f in raw.families {
            s.packages.extend(f.packages.into_iter().map(|p| (p, f.name.clone())));
            s.certs.extend(f.certs.into_iter().map(|c| (c.to_ascii_uppercase(), f.name.clone())));
            s.domains.extend(f.domains.into_iter().map(|d| (d, f.name.clone())));
        }
        Ok(s)
    }

    pub fn embedded() -> Self {
        Self::parse(include_bytes!("../indicators/mobile-indicators.json")).expect("liste intégrée invalide")
    }

    /// La plus récente entre la liste intégrée et celle installée (dont la
    /// signature est revérifiée à chaque chargement).
    pub fn load(data_dir: &Path) -> Self {
        let own = Self::embedded();
        let installed = || {
            let b = fs::read(data_dir.join(FILE)).ok()?;
            let sig = fs::read_to_string(data_dir.join(SIG)).ok()?;
            bundle::verify_detached_with(&b, &sig, bundle::PUBLIC_KEY_HEX).ok()?;
            Self::parse(&b).ok()
        };
        match installed() {
            Some(i) if i.version > own.version => i,
            _ => own,
        }
    }

    pub fn install(data_dir: &Path, bytes: &[u8], sig: &str) -> io::Result<u64> {
        bundle::verify_detached_with(bytes, sig, bundle::PUBLIC_KEY_HEX)?;
        let v = Self::parse(bytes)?.version;
        if v > Self::load(data_dir).version {
            let tmp = data_dir.join("mobile-indicators.tmp");
            fs::write(&tmp, bytes)?;
            fs::write(data_dir.join(SIG), sig.trim())?;
            fs::rename(&tmp, data_dir.join(FILE))?;
        }
        Ok(v)
    }

    pub fn package(&self, p: &str) -> Option<&str> {
        self.packages.get(p).map(String::as_str)
    }

    pub fn cert(&self, sha1: &str) -> Option<&str> {
        self.certs.get(sha1).map(String::as_str)
    }

    /// Serveur d'un logiciel espion cité dans `text` (sous-domaines compris).
    pub fn domain_in(&self, text: &str) -> Option<(&str, &str)> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')).filter(|t| t.contains('.')).find_map(|host| {
            let host = host.trim_matches('.').to_ascii_lowercase();
            let mut h = host.as_str();
            loop {
                if let Some((d, f)) = self.domains.get_key_value(h) {
                    return Some((d.as_str(), f.as_str()));
                }
                h = h.split_once('.')?.1;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_list_works() {
        let i = Indicators::embedded();
        assert!(i.families > 100);
        assert_eq!(i.package("com.mxspy"), Some("TheTruthSpy"));
        assert_eq!(i.cert("31A6ECECD97CF39BC4126B8745CD94A7C30BF81C"), Some("TheTruthSpy"));
        assert_eq!(i.domain_in("https://x.stage.spystealth.com/api?q=1").unwrap().1, "SpyStealth");
        assert!(i.domain_in("https://www.google.com/").is_none());
        assert!(i.package("com.whatsapp").is_none());
    }

    #[test]
    fn unsigned_list_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let b = br#"{"format":1,"version":9999999999,"families":[]}"#;
        assert!(Indicators::install(d.path(), b, &"00".repeat(64)).is_err());
        assert!(!d.path().join(FILE).exists());
    }
}

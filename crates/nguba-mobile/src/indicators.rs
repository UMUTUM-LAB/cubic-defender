//! Applications malveillantes connues : empreintes, certificats, identifiants et serveurs.
//! Liste intégrée, remplaçable par une version plus récente signée par NGUBA.

use nguba_engine::bundle;
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

const FILE: &str = "mobile-indicators.json";
const SIG: &str = "mobile-indicators.json.sig";

#[derive(Deserialize)]
struct Family {
    name: String,
    /// `espion`, `maliciel` ou `suivi`.
    kind: String,
    packages: Vec<String>,
    certs: Vec<String>,
    domains: Vec<String>,
    /// SHA-1 ou SHA-256 d'un APK ou d'un fichier qu'il contient.
    hashes: Vec<String>,
}

/// Famille reconnue.
#[derive(Debug, PartialEq)]
pub struct Known {
    pub name: String,
    pub kind: Kind,
    /// Ses certificats sont connus : un autre certificat rend l'identifiant peu probant.
    pub has_certs: bool,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind {
    Spyware,
    Malware,
    /// Outil honnête de suivi ou de contrôle à distance, qu'un proche peut détourner.
    Tracker,
}

impl Known {
    /// « du logiciel espion X » ou « du logiciel malveillant X ».
    pub fn du(&self) -> String {
        let what = match self.kind {
            Kind::Spyware => "logiciel espion",
            Kind::Malware => "logiciel malveillant",
            Kind::Tracker => "logiciel de suivi à distance",
        };
        format!("du {what} {}", self.name)
    }

    pub fn kind(&self) -> &'static str {
        match self.kind {
            Kind::Spyware => "espion",
            Kind::Malware => "maliciel",
            Kind::Tracker => "suivi",
        }
    }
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
    packages: HashMap<String, Arc<Known>>,
    certs: HashMap<String, Arc<Known>>,
    domains: HashMap<String, Arc<Known>>,
    hashes: HashMap<String, Arc<Known>>,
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
            hashes: HashMap::new(),
        };
        for f in raw.families {
            let k = Arc::new(Known {
                kind: match f.kind.as_str() {
                    "espion" => Kind::Spyware,
                    "suivi" => Kind::Tracker,
                    _ => Kind::Malware,
                },
                has_certs: !f.certs.is_empty(),
                name: f.name,
            });
            let with = |v: Vec<String>| v.into_iter().map(|x| (x, k.clone())).collect::<Vec<_>>();
            s.packages.extend(with(f.packages));
            s.certs.extend(with(f.certs));
            s.domains.extend(with(f.domains));
            s.hashes.extend(with(f.hashes));
        }
        Ok(s)
    }

    #[cfg(test)]
    pub(crate) fn for_test(name: &str, cert: &str, hash: &str) -> Self {
        let f = serde_json::json!({ "name": name, "kind": "espion", "packages": [], "certs": [cert], "domains": [], "hashes": [hash] });
        Self::parse(serde_json::json!({ "format": 1, "version": 1, "families": [f] }).to_string().as_bytes()).unwrap()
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

    pub fn package(&self, p: &str) -> Option<&Known> {
        self.packages.get(p).map(|k| &**k)
    }

    /// `hash` : SHA-1 ou SHA-256 du certificat, en majuscules.
    pub fn cert(&self, hash: &str) -> Option<&Known> {
        self.certs.get(hash).map(|k| &**k)
    }

    /// Contenu connu (APK, code DEX, bibliothèque).
    pub fn content(&self, data: &[u8]) -> Option<&Known> {
        self.hash(&hex::encode(Sha256::digest(data))).or_else(|| self.hash(&hex::encode(Sha1::digest(data))))
    }

    /// `hash` : SHA-1 ou SHA-256, en minuscules.
    pub fn hash(&self, hash: &str) -> Option<&Known> {
        self.hashes.get(hash).map(|k| &**k)
    }

    /// Serveur d'une famille connue cité dans `text` (sous-domaines compris).
    pub fn domain_in(&self, text: &str) -> Option<(&str, &Known)> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')).filter(|t| t.contains('.')).find_map(|host| self.server(host))
    }

    /// Famille connue du serveur `host` ou d'un de ses domaines parents.
    pub fn domain(&self, host: &str) -> Option<&Known> {
        self.server(host).map(|x| x.1)
    }

    fn server(&self, host: &str) -> Option<(&str, &Known)> {
        let host = host.trim_matches('.').to_ascii_lowercase();
        let mut h = host.as_str();
        loop {
            if let Some((d, f)) = self.domains.get_key_value(h) {
                return Some((d.as_str(), &**f));
            }
            h = h.split_once('.')?.1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_list_works() {
        let i = Indicators::embedded();
        assert!(i.families > 100);
        assert_eq!(i.package("com.mxspy").unwrap().name, "TheTruthSpy");
        assert_eq!(i.cert("31A6ECECD97CF39BC4126B8745CD94A7C30BF81C").unwrap().name, "TheTruthSpy");
        assert_eq!(i.hash("52a449004ae06af208ec164cadc7a6470fd2908d").unwrap().kind(), "maliciel");
        assert_eq!(i.domain_in("https://x.stage.spystealth.com/api?q=1").unwrap().1.name, "SpyStealth");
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

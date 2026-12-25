//! Contrôle de Nguba elle-même : l'APK installée est-elle bien la nôtre ?
//!
//! Android vérifie à l'installation que chaque octet d'une APK correspond à sa
//! signature. Une copie modifiée doit donc être signée par une autre clé.

use crate::apk::{hash_reader, Apk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io;
use std::sync::OnceLock;

/// Empreinte SHA-256 du certificat qui signe toutes les versions publiées.
pub const CERT: &str = "203d72275074fa6c1be0a3a95d73443142112fb4361cf70ed493adab278d982e";
const PACKAGE: &str = "com.umutumlab.nguba";

/// Certificat de la version d'essai en marche : ses copies ne sont pas des imitations.
static TRIAL: OnceLock<String> = OnceLock::new();

pub fn ours(cert: &[u8]) -> bool {
    let c = hex::encode(Sha256::digest(cert));
    c == CERT || TRIAL.get() == Some(&c)
}

/// L'application se présente-t-elle comme Nguba ? `label` en minuscules.
pub fn claims(package: &str, label: &str) -> bool {
    package == PACKAGE || package.starts_with(&format!("{PACKAGE}.")) || label.split(|c: char| !c.is_alphanumeric()).any(|w| w == "nguba")
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// APK installée.
    pub path: String,
    /// Empreintes SHA-256 des certificats, selon Android.
    pub certs: Vec<String>,
    pub debuggable: bool,
}

#[derive(Debug, Serialize)]
pub struct Check {
    /// `ok`, `info` ou `danger`.
    pub level: &'static str,
    pub title: &'static str,
    pub detail: &'static str,
    /// Empreinte du fichier, à comparer avec celle donnée au téléchargement.
    pub sha256: String,
    pub cert: String,
}

pub fn check(f: &Facts) -> io::Result<Check> {
    let mut a = Apk::open(File::open(&f.path)?)?;
    // Le certificat est relu dans le fichier : Android et lui doivent être d'accord.
    let inside: Vec<String> = a.certificates().iter().map(|c| hex::encode(Sha256::digest(c))).collect();
    let good = |l: &[String]| !l.is_empty() && l.iter().any(|c| c.eq_ignore_ascii_case(CERT));
    let (level, title, detail) = if good(&inside) && good(&f.certs) {
        ("ok", "Nguba est intacte", "Cette application est signée par la clé de Nguba. Android refuse d'installer une copie modifiée qui garderait cette signature.")
    } else if f.debuggable {
        if let Some(c) = inside.first() {
            let _ = TRIAL.set(c.clone());
        }
        ("info", "Version d'essai de Nguba", "Elle n'est pas signée par la clé des versions publiées. Ne l'utilisez pas pour protéger un vrai téléphone.")
    } else {
        ("danger", "Cette Nguba n'est pas l'originale", "Elle est signée par quelqu'un d'autre : elle a pu être modifiée. Désinstallez-la, puis reprenez l'APK auprès de sa vraie source.")
    };
    Ok(Check { level, title, detail, sha256: hash_reader(File::open(&f.path)?)?.sha256, cert: inside.first().cloned().unwrap_or_default() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::test_support::{v2_block, zip};

    #[test]
    fn foreign_signature_is_a_danger() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), zip(&[("AndroidManifest.xml", b"x")], 0, &v2_block(b"AUTRE"))).unwrap();
        let path = f.path().display().to_string();
        // Même si Android est trompé et annonce le bon certificat.
        let c = check(&Facts { path: path.clone(), certs: vec![CERT.into()], debuggable: false }).unwrap();
        assert_eq!((c.level, c.sha256.len(), c.cert), ("danger", 64, hex::encode(Sha256::digest(b"AUTRE"))));
        assert!(!ours(b"AUTRE"));
        assert_eq!(check(&Facts { path, debuggable: true, ..Default::default() }).unwrap().level, "info");
        assert!(ours(b"AUTRE") && !ours(b"ENCORE UN"));
        assert!(check(&Facts::default()).is_err());
    }

    #[test]
    fn who_claims_to_be_nguba() {
        assert!(claims("com.umutumlab.nguba", "") && claims("a.b", "nguba antivirus") && claims("com.umutumlab.nguba.sms", "x"));
        assert!(!claims("com.umutumlab.ngubalex", "x") && !claims("a.b", "ngubane"));
    }
}

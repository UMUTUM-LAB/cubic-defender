//! Paquets de règles et leur signature.
//!
//! Un paquet = un fichier JSON (`rules-bundle.json`) contenant toutes les
//! règles + un numéro de version, accompagné d'une signature Ed25519
//! (`rules-bundle.json.sig`, 64 octets en hexadécimal). Seuls les paquets
//! signés avec la clé privée de NGUBA sont acceptés : un pirate qui
//! détournerait le téléchargement ne peut pas injecter ses propres règles.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Clé publique de signature des règles (la clé privée est un secret GitHub).
pub const PUBLIC_KEY_HEX: &str = include_str!("../rules-signing.pub").trim_ascii();

pub const BUNDLE_FILE: &str = "rules-bundle.json";
pub const SIG_FILE: &str = "rules-bundle.json.sig";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFile {
    /// Chemin relatif, ex. `third_party/reversinglabs/yara/ransomware/Win32.Ransomware.X.yara`
    pub path: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundle {
    pub format: u32,
    /// Numéro de version (AAAAMMJJNN) : plus grand = plus récent.
    pub version: u64,
    pub files: Vec<RuleFile>,
}

impl RuleBundle {
    /// Règles de base, intégrées à la compilation.
    pub fn embedded() -> Self {
        serde_json::from_reader(io::BufReader::new(flate2::read::GzDecoder::new(
            &include_bytes!(concat!(env!("OUT_DIR"), "/embedded_rules.json.gz"))[..],
        )))
            .expect("paquet de règles intégré invalide")
    }

    pub fn from_json(bytes: &[u8]) -> io::Result<Self> {
        let b: Self = serde_json::from_slice(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if b.format != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("format de paquet inconnu : {}", b.format)));
        }
        Ok(b)
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn decode_hex<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    let v = hex::decode(s.trim()).map_err(|_| invalid("hexadécimal invalide"))?;
    v.try_into().map_err(|_| invalid("longueur invalide"))
}

/// Vérifie la signature d'un paquet avec une clé publique donnée (hex).
pub fn verify_with(bytes: &[u8], sig_hex: &str, public_key_hex: &str) -> io::Result<RuleBundle> {
    let key = VerifyingKey::from_bytes(&decode_hex::<32>(public_key_hex)?).map_err(|_| invalid("clé publique invalide"))?;
    let sig = Signature::from_bytes(&decode_hex::<64>(sig_hex)?);
    key.verify_strict(bytes, &sig).map_err(|_| invalid("signature invalide : paquet refusé"))?;
    RuleBundle::from_json(bytes)
}

/// Vérifie une signature détachée (n'importe quel contenu) avec une clé donnée.
pub fn verify_detached_with(bytes: &[u8], sig_hex: &str, public_key_hex: &str) -> io::Result<()> {
    let key = VerifyingKey::from_bytes(&decode_hex::<32>(public_key_hex)?).map_err(|_| invalid("clé publique invalide"))?;
    let sig = Signature::from_bytes(&decode_hex::<64>(sig_hex)?);
    key.verify_strict(bytes, &sig).map_err(|_| invalid("signature invalide : fichier refusé"))
}

/// Vérifie avec la clé officielle de NGUBA.
pub fn verify(bytes: &[u8], sig_hex: &str) -> io::Result<RuleBundle> {
    verify_with(bytes, sig_hex, PUBLIC_KEY_HEX)
}

/// Dossier où sont installées les règles mises à jour.
pub fn rules_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("rules")
}

/// Paquet installé (re-vérifié à chaque chargement), s'il existe et est valide.
pub fn load_installed(data_dir: &Path) -> Option<RuleBundle> {
    let dir = rules_dir(data_dir);
    let bytes = fs::read(dir.join(BUNDLE_FILE)).ok()?;
    let sig = fs::read_to_string(dir.join(SIG_FILE)).ok()?;
    verify(&bytes, &sig).ok()
}

/// Le plus récent entre les règles intégrées et les règles installées.
pub fn best(data_dir: &Path) -> RuleBundle {
    let embedded = RuleBundle::embedded();
    match load_installed(data_dir) {
        Some(b) if b.version > embedded.version => b,
        _ => embedded,
    }
}

/// Règles réellement chargées : le paquet signé le plus récent + les bases
/// communautaires installées (voir [`crate::sources`]).
pub fn effective(data_dir: &Path) -> RuleBundle {
    let mut b = best(data_dir);
    b.files.extend(crate::sources::installed_files(data_dir));
    b
}

/// Installe un paquet après vérification de la signature ET compilation
/// d'essai. Remplacement atomique (fichier temporaire puis renommage).
pub fn install(data_dir: &Path, bytes: &[u8], sig_hex: &str) -> io::Result<RuleBundle> {
    let bundle = verify(bytes, sig_hex)?;
    crate::Engine::from_bundle(&bundle, None).map_err(|e| invalid(e.to_string()))?;
    let dir = rules_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let tmp_b = dir.join(format!("{BUNDLE_FILE}.tmp"));
    let tmp_s = dir.join(format!("{SIG_FILE}.tmp"));
    fs::write(&tmp_b, bytes)?;
    fs::write(&tmp_s, sig_hex.trim())?;
    fs::rename(&tmp_b, dir.join(BUNDLE_FILE))?;
    fs::rename(&tmp_s, dir.join(SIG_FILE))?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn signed(version: u64) -> (Vec<u8>, String, String) {
        let b = RuleBundle {
            format: 1,
            version,
            files: vec![RuleFile { path: "t.yar".into(), source: "rule T { condition: false }".into() }],
        };
        let bytes = serde_json::to_vec(&b).unwrap();
        let sig = hex::encode(key().sign(&bytes).to_bytes());
        (bytes, sig, hex::encode(key().verifying_key().to_bytes()))
    }

    #[test]
    fn embedded_bundle_has_many_rules() {
        let b = RuleBundle::embedded();
        assert!(b.files.len() > 100, "{} fichiers", b.files.len());
        assert!(b.files.iter().any(|f| f.path == "nguba/eicar.yar"));
    }

    #[test]
    fn good_signature_is_accepted() {
        let (bytes, sig, pk) = signed(5);
        assert_eq!(verify_with(&bytes, &sig, &pk).unwrap().version, 5);
    }

    #[test]
    fn tampered_bundle_is_rejected() {
        let (mut bytes, sig, pk) = signed(5);
        let i = bytes.iter().position(|&c| c == b'5').unwrap();
        bytes[i] = b'9';
        assert!(verify_with(&bytes, &sig, &pk).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let (bytes, sig, _) = signed(5);
        let other = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(verify_with(&bytes, &sig, &other).is_err());
    }

    #[test]
    fn unsigned_install_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (bytes, sig, _) = signed(5); // signé avec une clé de test, pas la clé officielle
        assert!(install(dir.path(), &bytes, &sig).is_err());
        assert!(load_installed(dir.path()).is_none());
        assert_eq!(best(dir.path()).version, RuleBundle::embedded().version);
    }
}

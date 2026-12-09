//! Mise à jour de l'application elle-même.
//!
//! Le dépôt de mises à jour publie `app-latest.json` (signé : `app-latest.json.sig`,
//! même clé Ed25519 que les règles). Ce fichier donne la version et, pour chaque
//! programme, son adresse et son empreinte SHA-256 : un fichier téléchargé n'est
//! accepté que s'il correspond exactement à l'empreinte signée.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "app-latest.json";
pub const MANIFEST_SIG: &str = "app-latest.json.sig";
/// Programmes qu'une mise à jour peut remplacer (rien d'autre n'est accepté).
pub const ALLOWED: &[&str] = &["cubic-defender.exe", "cubic-defender-service.exe", "cubic-defender-ui.exe"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppFile {
    pub name: String,
    /// Chemin relatif au dossier des mises à jour (ou adresse complète https).
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppRelease {
    pub version: String,
    /// Date de publication (AAAA-MM-JJ).
    pub date: String,
    /// Nouveautés, en quelques lignes.
    pub notes: Vec<String>,
    pub files: Vec<AppFile>,
}

/// Compare deux versions « a.b.c » : la première est-elle plus récente ?
pub fn newer(remote: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split(['.', '-']).take(3).map(|x| x.parse().unwrap_or(0)).collect() };
    parse(remote) > parse(current)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Vérifie la signature et le contenu d'un manifeste.
pub fn parse_manifest(bytes: &[u8], sig: &str, public_key_hex: &str) -> Result<AppRelease, String> {
    cubic_engine::bundle::verify_detached_with(bytes, sig, public_key_hex).map_err(|e| e.to_string())?;
    let r: AppRelease = serde_json::from_slice(bytes).map_err(|e| format!("manifeste illisible : {e}"))?;
    if r.files.is_empty() || r.files.iter().any(|f| !ALLOWED.contains(&f.name.as_str()) || f.sha256.len() != 64) {
        return Err("manifeste refusé : fichiers inattendus".into());
    }
    Ok(r)
}

fn base(url: &str) -> String {
    if url.ends_with('/') { url.to_string() } else { format!("{url}/") }
}

/// Version publiée, avec son manifeste signé (gardé pour revérification).
#[derive(Debug, Clone)]
pub struct Available {
    pub release: AppRelease,
    pub manifest: Vec<u8>,
    pub sig: String,
}

/// Nouvelle version disponible ? (`None` si l'application est à jour.)
pub fn check(base_url: &str, current: &str) -> Result<Option<Available>, String> {
    let b = base(base_url);
    let sig = String::from_utf8(crate::fetch(&format!("{b}{MANIFEST_SIG}"))?).map_err(|_| "signature illisible".to_string())?;
    let manifest = crate::fetch(&format!("{b}{MANIFEST}"))?;
    let release = parse_manifest(&manifest, &sig, cubic_engine::bundle::PUBLIC_KEY_HEX)?;
    Ok(newer(&release.version, current).then_some(Available { release, manifest, sig }))
}

/// Range un fichier téléchargé s'il correspond à son empreinte signée.
pub fn store_verified(f: &AppFile, bytes: &[u8], dir: &Path) -> Result<PathBuf, String> {
    if !ALLOWED.contains(&f.name.as_str()) {
        return Err(format!("{} : fichier non autorisé", f.name));
    }
    if sha256_hex(bytes) != f.sha256.to_lowercase() {
        return Err(format!("{} : empreinte différente de celle annoncée, téléchargement refusé", f.name));
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let p = dir.join(&f.name);
    std::fs::write(&p, bytes).map_err(|e| e.to_string())?;
    Ok(p)
}

/// Télécharge et vérifie tous les programmes de la version dans `dir`.
pub fn download(base_url: &str, a: &Available, dir: &Path, progress: impl Fn(usize, usize)) -> Result<(), String> {
    let b = base(base_url);
    let r = &a.release;
    for (i, f) in r.files.iter().enumerate() {
        progress(i, r.files.len());
        let url = if f.url.starts_with("https://") { f.url.clone() } else { format!("{b}{}", f.url) };
        let bytes = crate::fetch(&url)?;
        store_verified(f, &bytes, dir)?;
    }
    progress(r.files.len(), r.files.len());
    write_manifest(a, dir)
}

/// Garde le manifeste signé à côté des programmes téléchargés.
pub fn write_manifest(a: &Available, dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST), &a.manifest).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST_SIG), &a.sig).map_err(|e| e.to_string())
}

/// Vérifie à nouveau un dossier préparé avant de l'installer en administrateur :
/// signature du manifeste puis empreinte de chaque programme (le dossier est
/// modifiable par l'utilisateur, on ne lui fait donc pas confiance).
pub fn verify_staged(dir: &Path, public_key_hex: &str) -> Result<AppRelease, String> {
    let manifest = std::fs::read(dir.join(MANIFEST)).map_err(|e| e.to_string())?;
    let sig = std::fs::read_to_string(dir.join(MANIFEST_SIG)).map_err(|e| e.to_string())?;
    let r = parse_manifest(&manifest, &sig, public_key_hex)?;
    for f in &r.files {
        if !ALLOWED.contains(&f.name.as_str()) {
            return Err(format!("{} : fichier non autorisé", f.name));
        }
        let bytes = std::fs::read(dir.join(&f.name)).map_err(|e| format!("{} : {e}", f.name))?;
        if sha256_hex(&bytes) != f.sha256.to_lowercase() {
            return Err(format!("{} : fichier modifié depuis le téléchargement", f.name));
        }
    }
    Ok(r)
}

/// Installe les programmes préparés dans `install_dir`. Un programme en cours
/// d'exécution (l'interface) est d'abord renommé en `.old` : Windows le permet.
pub fn install_files(staged: &Path, r: &AppRelease, install_dir: &Path) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for f in &r.files {
        let src = staged.join(&f.name);
        let dst = install_dir.join(&f.name);
        let old = install_dir.join(format!("{}.old", f.name));
        let _ = std::fs::remove_file(&old);
        if dst.exists() {
            std::fs::rename(&dst, &old).map_err(|e| format!("{} : {e}", dst.display()))?;
        }
        if let Err(e) = std::fs::copy(&src, &dst) {
            let _ = std::fs::rename(&old, &dst); // retour arrière
            return Err(format!("{} : {e}", dst.display()));
        }
        done.push(f.name.clone());
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn release(bytes: &[u8]) -> AppRelease {
        AppRelease {
            version: "0.14.0".into(),
            date: "2026-12-09".into(),
            notes: vec!["essai".into()],
            files: vec![AppFile { name: "cubic-defender.exe".into(), url: "app/0.14.0/cubic-defender.exe".into(), sha256: sha256_hex(bytes), size: bytes.len() as u64 }],
        }
    }

    #[test]
    fn versions() {
        assert!(newer("0.14.0", "0.13.1"));
        assert!(newer("1.0.0", "0.99.9"));
        assert!(!newer("0.13.1", "0.13.1"));
        assert!(!newer("0.13.0", "0.13.1"));
    }

    #[test]
    fn signed_manifest_and_hash_checks() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pubhex = hex::encode(key.verifying_key().to_bytes());
        let exe = b"MZ nouveau programme";
        let m = serde_json::to_vec(&release(exe)).unwrap();
        let sig = hex::encode(key.sign(&m).to_bytes());
        let r = parse_manifest(&m, &sig, &pubhex).unwrap();
        let mut bad = m.clone();
        bad[5] ^= 1;
        assert!(parse_manifest(&bad, &sig, &pubhex).is_err(), "manifeste modifié refusé");

        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        assert!(store_verified(&r.files[0], b"MZ autre chose", &staged).is_err(), "contenu différent refusé");
        store_verified(&r.files[0], exe, &staged).unwrap();
        write_manifest(&Available { release: r.clone(), manifest: m.clone(), sig: sig.clone() }, &staged).unwrap();
        verify_staged(&staged, &pubhex).unwrap();

        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("cubic-defender.exe"), b"ancien").unwrap();
        install_files(&staged, &r, &inst).unwrap();
        assert_eq!(std::fs::read(inst.join("cubic-defender.exe")).unwrap(), exe);
        assert_eq!(std::fs::read(inst.join("cubic-defender.exe.old")).unwrap(), b"ancien");

        std::fs::write(staged.join("cubic-defender.exe"), b"piege").unwrap();
        assert!(verify_staged(&staged, &pubhex).is_err(), "fichier modifié après téléchargement refusé");
        std::fs::write(staged.join(MANIFEST), b"{}").unwrap();
        assert!(verify_staged(&staged, &pubhex).is_err(), "manifeste remplacé refusé");
        let evil = AppRelease { files: vec![AppFile { name: "..\\evil.dll".into(), ..r.files[0].clone() }], ..r.clone() };
        let em = serde_json::to_vec(&evil).unwrap();
        assert!(parse_manifest(&em, &hex::encode(key.sign(&em).to_bytes()), &pubhex).is_err());
    }
}

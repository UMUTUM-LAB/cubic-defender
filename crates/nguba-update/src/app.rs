//! Mise à jour de l'application elle-même.
//!
//! Le dépôt de mises à jour publie `nguba-latest.json` (signé : `nguba-latest.json.sig`,
//! même clé Ed25519 que les règles). Ce fichier donne la version et, pour chaque
//! programme, son adresse et son empreinte SHA-256 : un fichier téléchargé n'est
//! accepté que s'il correspond exactement à l'empreinte signée.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "nguba-latest.json";
pub const MANIFEST_SIG: &str = "nguba-latest.json.sig";
/// Programmes qu'une mise à jour peut remplacer (rien d'autre n'est accepté).
pub const ALLOWED: &[&str] = &["nguba.exe", "nguba-service.exe", "nguba-ui.exe"];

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

/// Bibliothèques absentes d'un Windows 10 ou 11 neuf. La mise à jour ne remplace
/// que les programmes d'`ALLOWED` : un exe qui en dépend ne s'ouvrirait plus.
/// (La 0.30.1 en ligne demandait `WebView2Loader.dll`.)
const NOT_IN_WINDOWS: &[&str] = &["webview2loader", "vcruntime", "msvcp", "vcomp", "concrt", "libstdc++", "libgcc", "libwinpthread", "libgomp"];

/// Refuse de publier un programme qui a besoin d'un fichier non fourni.
pub fn check_standalone(name: &str, exe: &[u8]) -> Result<(), String> {
    let pe = nguba_ml::pe::Pe::parse(exe).map_err(|_| format!("{name} : programme Windows illisible"))?;
    let dlls: Vec<String> = pe.imports().iter().map(|i| String::from_utf8_lossy(&i.dll).to_lowercase()).collect();
    if !dlls.iter().any(|d| d.starts_with("kernel32")) {
        return Err(format!("{name} : liste des bibliothèques illisible"));
    }
    match dlls.iter().find(|d| NOT_IN_WINDOWS.iter().any(|n| d.starts_with(n))) {
        Some(d) => Err(format!("{name} a besoin de {d}, que la mise à jour ne fournit pas")),
        None => Ok(()),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Vérifie la signature et le contenu d'un manifeste.
pub fn parse_manifest(bytes: &[u8], sig: &str, public_key_hex: &str) -> Result<AppRelease, String> {
    nguba_engine::bundle::verify_detached_with(bytes, sig, public_key_hex).map_err(|e| e.to_string())?;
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
    let release = parse_manifest(&manifest, &sig, nguba_engine::bundle::PUBLIC_KEY_HEX)?;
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

/// Version préparée et vérifiée : les octets gardés en mémoire sont
/// exactement ceux dont l'empreinte a été contrôlée.
#[derive(Debug, Clone)]
pub struct Verified {
    pub release: AppRelease,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Verified {
    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.files.iter().find(|(n, _)| n == name).map(|(_, b)| b.as_slice())
    }
}

/// Vérifie à nouveau un dossier préparé avant de l'installer en administrateur.
///
/// Le dossier est modifiable par l'utilisateur, on ne lui fait donc pas
/// confiance : signature du manifeste, version strictement plus récente que
/// `current` (pas de retour à une ancienne version signée, constat CD-05),
/// puis chaque programme est lu **une seule fois** en mémoire et son empreinte
/// est contrôlée sur ces octets. L'installation écrit ces mêmes octets : un
/// fichier remplacé après la vérification n'est jamais relu (constat CD-01).
pub fn verify_staged(dir: &Path, public_key_hex: &str, current: &str) -> Result<Verified, String> {
    let read = |n: &str| nguba_engine::safefs::read_verified(&dir.join(n)).map_err(|e| format!("{n} : {e}"));
    let manifest = read(MANIFEST)?;
    let sig = String::from_utf8(read(MANIFEST_SIG)?).map_err(|_| "signature illisible".to_string())?;
    let r = parse_manifest(&manifest, &sig, public_key_hex)?;
    if !newer(&r.version, current) {
        return Err(format!(
            "version {} refusée : elle n'est pas plus récente que la version installée ({current})",
            r.version
        ));
    }
    let mut files = Vec::new();
    for f in &r.files {
        if !ALLOWED.contains(&f.name.as_str()) {
            return Err(format!("{} : fichier non autorisé", f.name));
        }
        let bytes = read(&f.name)?;
        if sha256_hex(&bytes) != f.sha256.to_lowercase() {
            return Err(format!("{} : fichier modifié depuis le téléchargement", f.name));
        }
        files.push((f.name.clone(), bytes));
    }
    Ok(Verified { release: r, files })
}

/// Installe les programmes vérifiés dans `install_dir`, à partir des octets
/// en mémoire. Un programme en cours d'exécution (l'interface) est d'abord
/// renommé en `.old` : Windows le permet.
pub fn install_files(v: &Verified, install_dir: &Path) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for (name, bytes) in &v.files {
        let dst = install_dir.join(name);
        let old = install_dir.join(format!("{name}.old"));
        nguba_engine::safefs::check_no_links(&dst).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&old);
        if std::fs::symlink_metadata(&dst).is_ok() {
            std::fs::rename(&dst, &old).map_err(|e| format!("{} : {e}", dst.display()))?;
        }
        if let Err(e) = nguba_engine::safefs::write_verified(&dst, bytes, false) {
            let _ = std::fs::rename(&old, &dst); // retour arrière
            return Err(format!("{} : {e}", dst.display()));
        }
        done.push(name.clone());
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
            files: vec![AppFile { name: "nguba.exe".into(), url: "app/0.14.0/nguba.exe".into(), sha256: sha256_hex(bytes), size: bytes.len() as u64 }],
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
        let v = verify_staged(&staged, &pubhex, "0.13.1").unwrap();

        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("nguba.exe"), b"ancien").unwrap();
        install_files(&v, &inst).unwrap();
        assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), exe);
        assert_eq!(std::fs::read(inst.join("nguba.exe.old")).unwrap(), b"ancien");

        std::fs::write(staged.join("nguba.exe"), b"piege").unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.13.1").is_err(), "fichier modifié après téléchargement refusé");
        std::fs::write(staged.join(MANIFEST), b"{}").unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.13.1").is_err(), "manifeste remplacé refusé");
        let evil = AppRelease { files: vec![AppFile { name: "..\\evil.dll".into(), ..r.files[0].clone() }], ..r.clone() };
        let em = serde_json::to_vec(&evil).unwrap();
        assert!(parse_manifest(&em, &hex::encode(key.sign(&em).to_bytes()), &pubhex).is_err());
    }

    #[test]
    fn programs_needing_a_missing_dll_are_refused() {
        let pe = |dlls: &[(&str, &[&str])]| nguba_engine::risk::synthetic_pe(b".text\0\0\0", b"x", dlls);
        let k: (&str, &[&str]) = ("KERNEL32.dll", &["Sleep"]);
        assert!(check_standalone("a.exe", &pe(&[k])).is_ok());
        for missing in ["WebView2Loader.dll", "VCRUNTIME140.dll", "MSVCP140.dll"] {
            let e = check_standalone("a.exe", &pe(&[k, (missing, &["f"])])).unwrap_err();
            assert!(e.contains(&missing.to_lowercase()), "{e}");
        }
        assert!(check_standalone("a.exe", b"pas un programme").is_err());
    }

    fn signed_stage(dir: &Path, version: &str, exe: &[u8]) -> String {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut r = release(exe);
        r.version = version.into();
        let m = serde_json::to_vec(&r).unwrap();
        let sig = hex::encode(key.sign(&m).to_bytes());
        store_verified(&r.files[0], exe, dir).unwrap();
        write_manifest(&Available { release: r, manifest: m, sig }, dir).unwrap();
        hex::encode(key.verifying_key().to_bytes())
    }

    /// Attaque CD-01 : le programme vérifié est remplacé juste après la
    /// vérification. Avant la correction, `install_files` relisait le disque
    /// et installait le fichier piégé (exécuté ensuite en SYSTEM).
    #[test]
    fn swap_after_verification_installs_the_verified_bytes() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.20.0", b"MZ programme signe");
        let v = verify_staged(&staged, &pubhex, "0.17.0").unwrap();
        std::fs::write(staged.join("nguba.exe"), b"MZ PIEGE").unwrap();
        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        install_files(&v, &inst).unwrap();
        assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), b"MZ programme signe");
    }

    /// Même attaque, mais avec un programme concurrent qui échange le fichier
    /// en boucle pendant la vérification et l'installation : le résultat est
    /// soit un refus, soit le programme signé, jamais le piège.
    #[test]
    fn racing_swapper_never_gets_its_file_installed() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let good = b"MZ programme signe".to_vec();
        let pubhex = signed_stage(&staged, "0.20.0", &good);
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let target = staged.join("nguba.exe");
        let swapper = std::thread::spawn(move || {
            let mut i = 0u64;
            while !s2.load(Ordering::Relaxed) {
                let content: &[u8] = if i.is_multiple_of(2) { b"MZ PIEGE" } else { b"MZ programme signe" };
                let tmp = target.with_extension(format!("t{i}"));
                let _ = std::fs::write(&tmp, content);
                let _ = std::fs::rename(&tmp, &target);
                i += 1;
            }
        });
        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        let (mut ok, mut refused) = (0, 0);
        for _ in 0..300 {
            match verify_staged(&staged, &pubhex, "0.17.0") {
                Ok(v) => {
                    install_files(&v, &inst).unwrap();
                    assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), good, "le piège a été installé");
                    ok += 1;
                }
                Err(_) => refused += 1,
            }
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(ok + refused == 300);
    }

    /// Attaque CD-05 : rejouer un ancien manifeste authentique (signé) pour
    /// faire réinstaller une version vulnérable, ou réinstaller la même.
    #[test]
    fn downgrade_and_replay_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.14.0", b"MZ ancienne version");
        let e = verify_staged(&staged, &pubhex, "0.17.0").unwrap_err();
        assert!(e.contains("pas plus récente"), "{e}");
        assert!(verify_staged(&staged, &pubhex, "0.14.0").is_err(), "même version rejouée");
        assert!(verify_staged(&staged, &pubhex, "0.13.9").is_ok());
    }

    /// Manifeste signé avec une autre clé (attaquant réseau ou dépôt compromis
    /// sans la clé) : refusé.
    #[test]
    fn manifest_signed_by_another_key_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let _ = signed_stage(&staged, "9.0.0", b"MZ x");
        let other = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(verify_staged(&staged, &other, "0.17.0").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn staged_file_replaced_by_link_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.20.0", b"MZ programme signe");
        let elsewhere = d.path().join("copie.exe");
        std::fs::write(&elsewhere, b"MZ programme signe").unwrap();
        std::fs::remove_file(staged.join("nguba.exe")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, staged.join("nguba.exe")).unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.17.0").is_err());
    }
}

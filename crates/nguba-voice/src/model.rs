//! Modèles de transcription whisper.cpp (poids d'OpenAI Whisper, licence MIT).
//!
//! Ils ne sont pas inclus dans l'installateur (60 à 190 Mo) : l'assistant les
//! télécharge une fois, à son activation, depuis le dépôt officiel de
//! whisper.cpp sur Hugging Face, à une révision figée. Chaque fichier est
//! vérifié par son empreinte SHA-256 au téléchargement **et à chaque
//! chargement** : un modèle modifié sur le disque n'est jamais ouvert.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Révision figée du dépôt ggerganov/whisper.cpp.
pub const REVISION: &str = "5359861c739e955e79d9a303bcbc70fb988958b1";

#[derive(Debug, Clone, Serialize)]
pub struct ModelInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub file: &'static str,
    pub bytes: u64,
    pub sha256: &'static str,
    pub detail: &'static str,
}

pub const MODELS: &[ModelInfo] = &[
    ModelInfo {
        id: "base",
        label: "Standard",
        file: "ggml-base-q5_1.bin",
        bytes: 59_707_625,
        sha256: "422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898",
        detail: "60 Mo, réponse en moins d'une seconde sur la plupart des ordinateurs.",
    },
    ModelInfo {
        id: "small",
        label: "Précis",
        file: "ggml-small-q5_1.bin",
        bytes: 190_085_487,
        sha256: "ae85e4a935d7a567bd102fe55afc16bb595bdb618e11b2fc7591bc08120411bb",
        detail: "190 Mo, comprend mieux les accents et le bruit, mais 2 à 3 fois plus lent.",
    },
];

pub fn find(id: &str) -> Option<&'static ModelInfo> {
    MODELS.iter().find(|m| m.id == id)
}

pub fn url(m: &ModelInfo) -> String {
    format!("https://huggingface.co/ggerganov/whisper.cpp/resolve/{REVISION}/{}", m.file)
}

pub fn path_in(dir: &Path, m: &ModelInfo) -> PathBuf {
    dir.join(m.file)
}

/// Le fichier est-il présent avec la bonne taille (vérification rapide) ?
pub fn present(dir: &Path, m: &ModelInfo) -> bool {
    std::fs::metadata(path_in(dir, m)).map(|md| md.len() == m.bytes).unwrap_or(false)
}

pub fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Vérifie l'empreinte complète ; renvoie le chemin si le modèle est intact.
pub fn verified(dir: &Path, m: &ModelInfo) -> Result<PathBuf, String> {
    let p = path_in(dir, m);
    if !present(dir, m) {
        return Err("Le modèle vocal n'est pas encore téléchargé.".into());
    }
    let got = sha256_file(&p).map_err(|e| format!("Lecture du modèle impossible : {e}"))?;
    if got != m.sha256 {
        return Err("Le modèle vocal a été modifié sur le disque : il ne sera pas utilisé. Téléchargez-le à nouveau.".into());
    }
    Ok(p)
}

/// Télécharge le modèle dans `dir` ; `progress(reçus, total)`. Le fichier
/// n'apparaît sous son nom final qu'une fois l'empreinte vérifiée.
pub fn download(dir: &Path, m: &ModelInfo, mut progress: impl FnMut(u64, u64)) -> Result<PathBuf, String> {
    download_from(&url(m), dir, m, &mut progress)
}

pub fn download_from(url: &str, dir: &Path, m: &ModelInfo, progress: &mut dyn FnMut(u64, u64)) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{}.partiel", m.file));
    let resp = ureq::get(url).timeout(std::time::Duration::from_secs(600)).call().map_err(|e| format!("Téléchargement impossible : {e}"))?;
    let mut r = resp.into_reader().take(m.bytes + 1);
    let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut got = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("Téléchargement interrompu : {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        got += n as u64;
        progress(got, m.bytes);
    }
    drop(f);
    if got != m.bytes || hex::encode(h.finalize()) != m.sha256 {
        let _ = std::fs::remove_file(&tmp);
        return Err("Le fichier reçu ne correspond pas au modèle attendu (empreinte différente) : il a été supprimé.".into());
    }
    let dest = path_in(dir, m);
    std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_coherent() {
        for m in MODELS {
            assert_eq!(m.sha256.len(), 64);
            assert!(url(m).starts_with("https://huggingface.co/ggerganov/whisper.cpp/resolve/"));
            assert!(url(m).contains(REVISION));
        }
        assert!(find("base").is_some() && find("x").is_none());
    }

    #[test]
    fn modele_modifie_refuse() {
        let d = tempfile::tempdir().unwrap();
        let m = ModelInfo { id: "t", label: "t", file: "t.bin", bytes: 5, sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", detail: "" };
        std::fs::write(path_in(d.path(), &m), b"hello").unwrap();
        assert!(verified(d.path(), &m).is_ok());
        std::fs::write(path_in(d.path(), &m), b"hellx").unwrap();
        assert!(verified(d.path(), &m).unwrap_err().contains("modifié"));
        std::fs::write(path_in(d.path(), &m), b"hel").unwrap();
        assert!(verified(d.path(), &m).is_err());
    }
}

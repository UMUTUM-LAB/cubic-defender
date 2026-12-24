//! Fichiers que l'utilisateur a déclarés sains en les sortant de quarantaine.
//!
//! Sans cette liste, un fichier restauré est repris dans la seconde par la
//! protection en temps réel. L'autorisation porte sur le *contenu* (SHA-256) :
//! le même fichier modifié d'un seul octet est de nouveau analysé.
//!
//! La liste est dans le dossier de données, modifiable seulement par le
//! service et les administrateurs : un programme malveillant lancé par
//! l'utilisateur ne peut pas s'y ajouter.

use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = "allowlist.json";

/// Programmes de Nguba déjà distribués qui contiennent en clair des noms
/// d'outils recherchés par des règles, et se font donc accuser à tort.
const OWN_PROGRAMS: &[&str] = &[
    // nguba-service.exe 0.24.1 (version portable), pris pour Mimikatz.
    "b38d5e4a3508f90264bd48041e1ca5d1cfaa55c4d7c0a21a476af2f2b2d50c04",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Allowed {
    pub sha256: String,
    /// Emplacement au moment de l'autorisation (pour l'affichage).
    pub path: PathBuf,
    /// Ce qui l'avait fait mettre en quarantaine.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Date de l'autorisation (secondes depuis 1970).
    #[serde(default)]
    pub added: u64,
}

pub fn is_own_program(sha256: &str) -> bool {
    OWN_PROGRAMS.iter().any(|h| h.eq_ignore_ascii_case(sha256))
}

pub fn file(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

/// Liste actuelle (vide si le fichier manque ou est illisible : dans le doute, on protège).
pub fn list(data_dir: &Path) -> Vec<Allowed> {
    std::fs::read(file(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Ce contenu est-il autorisé (par l'utilisateur, ou programme de Nguba connu) ?
pub fn contains(data_dir: &Path, sha256: &str) -> bool {
    is_own_program(sha256) || list(data_dir).iter().any(|a| a.sha256.eq_ignore_ascii_case(sha256))
}

/// Comme [`contains`], pour un fichier sur le disque. Le fichier n'est lu que
/// si la liste n'est pas vide.
pub fn contains_file(data_dir: &Path, path: &Path) -> bool {
    !list(data_dir).is_empty() && std::fs::read(path).is_ok_and(|d| contains(data_dir, &crate::sha256_hex(&d)))
}

/// Ajoute un fichier. Renvoie `false` s'il y était déjà.
pub fn add(data_dir: &Path, item: Allowed) -> io::Result<bool> {
    let mut l = list(data_dir);
    if l.iter().any(|a| a.sha256.eq_ignore_ascii_case(&item.sha256)) {
        return Ok(false);
    }
    l.push(item);
    save(data_dir, &l)?;
    Ok(true)
}

/// Retire un fichier. Renvoie `false` s'il n'y était pas.
pub fn remove(data_dir: &Path, sha256: &str) -> io::Result<bool> {
    let mut l = list(data_dir);
    let n = l.len();
    l.retain(|a| !a.sha256.eq_ignore_ascii_case(sha256));
    if l.len() == n {
        return Ok(false);
    }
    save(data_dir, &l)?;
    Ok(true)
}

fn save(data_dir: &Path, l: &[Allowed]) -> io::Result<()> {
    crate::safefs::write_verified(&file(data_dir), &serde_json::to_vec_pretty(l).map_err(io::Error::other)?, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eicar;
    use crate::{Engine, ScanEvent};

    #[test]
    fn allowed_content_is_not_reported_again() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let f = dir.path().join("outil.com");
        std::fs::write(&f, eicar()).unwrap();
        let engine = Engine::load(&data, None).unwrap();
        let infected = || matches!(engine.scan_file(&f), ScanEvent::Scanned(r) if r.is_infected());
        assert!(infected());
        let sha256 = crate::sha256_hex(&eicar());
        let item = Allowed { sha256: sha256.clone(), path: f.clone(), rules: vec![], added: 1 };
        assert!(add(&data, item.clone()).unwrap());
        assert!(!add(&data, item).unwrap(), "pas de doublon");
        assert!(!infected(), "autorisé : pris en compte sans recharger le moteur");
        assert!(contains_file(&data, &f));
        // Un contenu différent reste détecté.
        let mut other = eicar();
        other.push(b'\n');
        std::fs::write(&f, other).unwrap();
        assert!(infected());
        std::fs::write(&f, eicar()).unwrap();
        assert!(remove(&data, &sha256.to_uppercase()).unwrap());
        assert!(infected());
    }
}

//! Reprise des données de l'ancien nom du produit (CUBIC DEFENDER, jusqu'à la 0.16).
//!
//! Les versions précédentes rangeaient leurs données dans `%ProgramData%\CubicDefender`
//! et `%LOCALAPPDATA%\CubicDefender`, et installaient le service Windows
//! « CubicDefender ». Au premier lancement de NGUBA, ces dossiers sont renommés
//! (configuration, quarantaine, coffre, journal, historique…) pour que rien ne soit perdu.

use std::path::{Path, PathBuf};

/// Nom du dossier de données des versions 0.1 à 0.16.
pub const OLD_DIR: &str = "CubicDefender";
/// Nom du dossier de données actuel.
pub const NEW_DIR: &str = "Nguba";
/// Service Windows des versions 0.1 à 0.16.
pub const OLD_SERVICE: &str = "CubicDefender";
/// Dossier des versions 0.14 à 0.16 sous Program Files (copie du service).
pub const OLD_PROGRAM_DIR: &str = "CUBIC DEFENDER";

/// Renomme `base\CubicDefender` en `base\Nguba` si seul l'ancien dossier existe.
/// Renvoie le nouveau chemin quand un dossier a été repris.
pub fn migrate_dir(base: &Path) -> Option<PathBuf> {
    let old = base.join(OLD_DIR);
    let new = base.join(NEW_DIR);
    if new.exists() || !old.is_dir() {
        return None;
    }
    // Quelques essais : le service ou l'interface de l'ancienne version peuvent
    // encore tenir un fichier ouvert pendant quelques secondes.
    for _ in 0..10 {
        if std::fs::rename(&old, &new).is_ok() {
            return Some(new);
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    None
}

/// Reprend `%LOCALAPPDATA%\CubicDefender` (réglages de l'interface, historique réseau…).
pub fn migrate_user_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").and_then(|p| migrate_dir(Path::new(&p)))
}

/// Reprend `%ProgramData%\CubicDefender` (configuration, quarantaine, coffre, journal).
/// Nécessite les droits administrateur (le dossier est réservé à SYSTEM et aux administrateurs).
pub fn migrate_machine_data() -> Option<PathBuf> {
    std::env::var_os("ProgramData").and_then(|p| migrate_dir(Path::new(&p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_old_dir_once() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join(OLD_DIR).join("Quarantine")).unwrap();
        std::fs::write(t.path().join(OLD_DIR).join("config.json"), b"{}").unwrap();
        let got = migrate_dir(t.path()).unwrap();
        assert_eq!(got, t.path().join(NEW_DIR));
        assert!(got.join("config.json").exists() && got.join("Quarantine").is_dir());
        assert!(!t.path().join(OLD_DIR).exists());
        // Déjà fait : rien ne bouge.
        assert!(migrate_dir(t.path()).is_none());
    }

    #[test]
    fn never_overwrites_new_dir() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join(OLD_DIR)).unwrap();
        std::fs::create_dir_all(t.path().join(NEW_DIR)).unwrap();
        assert!(migrate_dir(t.path()).is_none());
        assert!(t.path().join(OLD_DIR).exists());
    }
}

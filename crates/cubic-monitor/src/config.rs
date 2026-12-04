//! Configuration du service : `%ProgramData%\CubicDefender\config.json`.
//! Si le fichier n'existe pas, on en écrit un avec les valeurs par défaut.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Dossiers surveillés en temps réel.
    pub watch_paths: Vec<PathBuf>,
    /// Mettre en quarantaine automatiquement (sinon : signaler seulement).
    pub auto_quarantine: bool,
    /// Délai (ms) sans modification avant d'analyser un fichier.
    pub settle_ms: u64,
    /// Taille maximale analysée (Mo).
    pub max_file_size_mb: u64,
    /// Dossier de règles YARA supplémentaires.
    pub extra_rules_dir: Option<PathBuf>,
    /// Adresse des mises à jour de règles (vide = adresse officielle).
    pub update_url: Option<String>,
    /// Intervalle entre deux recherches de mises à jour (heures, 0 = jamais).
    pub update_interval_hours: u64,
    /// Analyse comportementale (anti-rançongiciel).
    pub behavior: bool,
    /// Fichiers-pièges cachés dans les dossiers surveillés.
    pub canaries: bool,
    /// Arrêter automatiquement un processus qui se comporte comme un rançongiciel.
    pub kill_ransomware: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            watch_paths: default_watch_paths(),
            auto_quarantine: true,
            settle_ms: 500,
            max_file_size_mb: 100,
            extra_rules_dir: None,
            update_url: None,
            update_interval_hours: 6,
            behavior: true,
            canaries: true,
            kill_ransomware: true,
        }
    }
}

pub use cubic_engine::data_dir;

/// Par défaut : Téléchargements, Bureau, Documents et Temp de chaque
/// utilisateur, plus le Temp de Windows. Seuls les dossiers existants sont gardés.
pub fn default_watch_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let users = std::env::var_os("SystemDrive")
        .map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy())))
        .unwrap_or_else(|| PathBuf::from("C:\\Users"));
    if let Ok(entries) = fs::read_dir(&users) {
        for e in entries.flatten() {
            let home = e.path();
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !home.is_dir() || ["public", "default", "default user", "all users"].contains(&name.as_str()) {
                continue;
            }
            for sub in ["Downloads", "Desktop", "Documents", "AppData\\Local\\Temp"] {
                let p = home.join(sub);
                if p.is_dir() {
                    out.push(p);
                }
            }
        }
    }
    if let Some(win) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(win).join("Temp");
        if p.is_dir() {
            out.push(p);
        }
    }
    out
}

impl Config {
    /// Charge la config ; crée le fichier avec les valeurs par défaut s'il manque.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let cfg = Self::default();
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(path, serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?)?;
                Ok(cfg)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reloads_config() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sous").join("config.json");
        let a = Config::load_or_create(&p).unwrap();
        assert!(p.exists());
        let b = Config::load_or_create(&p).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn partial_config_uses_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.json");
        fs::write(&p, r#"{ "auto_quarantine": false }"#).unwrap();
        let c = Config::load_or_create(&p).unwrap();
        assert!(!c.auto_quarantine);
        assert_eq!(c.settle_ms, 500);
    }
}

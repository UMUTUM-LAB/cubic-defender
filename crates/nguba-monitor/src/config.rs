//! Configuration du service : `%ProgramData%\Nguba\config.json`.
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
    /// Bases de signatures communautaires (YARA Forge, filtrée par licence).
    pub community_rules: bool,
    /// Analyse comportementale (anti-rançongiciel).
    pub behavior: bool,
    /// Fichiers-pièges cachés dans les dossiers surveillés.
    pub canaries: bool,
    /// Arrêter automatiquement un processus qui se comporte comme un rançongiciel.
    pub kill_ransomware: bool,
    /// Cache des verdicts : les fichiers sains inchangés ne sont pas relus
    /// pendant les analyses planifiées (jamais pour le temps réel).
    pub verdict_cache: bool,
    /// Analyse planifiée.
    pub schedule: Schedule,
    /// Analyser automatiquement les clés USB et disques branchés.
    pub usb_autoscan: bool,
    /// Confidentialité : trafic par programme et alertes de fuite.
    pub privacy: nguba_privacy::usage::UsageConfig,
    /// Protection avancée : garde anti-exploit, score de risque, coffre anti-rançongiciel.
    pub advanced: AdvancedConfig,
}

/// Protection avancée.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AdvancedConfig {
    /// Garde anti-exploit : surveiller les lancements de programmes.
    pub exploit_guard: bool,
    /// Arrêter les lancements de gravité critique (document piégé, suppression des sauvegardes...).
    pub exploit_block: bool,
    /// Arrêter aussi les lancements de gravité haute.
    pub exploit_block_high: bool,
    /// Analyse des scripts exécutés (AMSI : PowerShell, VBScript, JScript, macros Office).
    pub script_watch: bool,
    /// Arrêter le processus qui exécute un script très dangereux (score ≥ 80 ou règle reconnue).
    pub script_block: bool,
    /// Score de risque des nouveaux exécutables (Téléchargements, Bureau, Temp...).
    pub risk_scoring: bool,
    /// Score à partir duquel on alerte (0-100).
    pub risk_alert_score: u32,
    /// Mettre en quarantaine un nouvel exécutable dont le score dépasse `risk_quarantine_score` (0 = jamais).
    pub risk_quarantine_score: u32,
    /// Coffre de sauvegarde des documents.
    pub vault: crate::vault::VaultConfig,
    /// Garde contre les attaques automatisées (agents d'IA, ARTEX) : rafales
    /// de reconnaissance, balayage de secrets, agents d'IA détournés...
    #[serde(default = "yes")]
    pub agent_guard: bool,
    /// Fichiers pièges (fausses clés, faux mots de passe) dans les profils.
    #[serde(default = "yes")]
    pub decoys: bool,
    /// Surveiller les essais de mots de passe en rafale (journal de sécurité).
    #[serde(default = "yes")]
    pub logon_watch: bool,
    /// Bloquer 24 h au pare-feu une adresse Internet qui essaie des mots de passe en rafale.
    #[serde(default = "yes")]
    pub auto_block_attackers: bool,
    /// Posture adaptative : durcir seul la protection pendant une attaque et retenir les coupables.
    #[serde(default = "yes")]
    pub adaptive: bool,
}

fn yes() -> bool {
    true
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            exploit_guard: true,
            exploit_block: true,
            exploit_block_high: false,
            script_watch: true,
            script_block: true,
            risk_scoring: true,
            risk_alert_score: 60,
            risk_quarantine_score: 0,
            vault: Default::default(),
            agent_guard: true,
            decoys: true,
            logon_watch: true,
            auto_block_attackers: true,
            adaptive: true,
        }
    }
}

/// Analyse planifiée (heure locale). Si l'ordinateur était éteint à l'heure
/// prévue, l'analyse est faite dès qu'il redémarre (rattrapage).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Schedule {
    pub enabled: bool,
    /// `quick` ou `full`.
    pub kind: String,
    /// `daily` ou `weekly`.
    pub frequency: String,
    /// Jour de la semaine pour `weekly` : 1 = lundi ... 7 = dimanche.
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
}

impl Default for Schedule {
    fn default() -> Self {
        Self { enabled: true, kind: "quick".into(), frequency: "daily".into(), weekday: 3, hour: 12, minute: 30 }
    }
}

impl Schedule {
    /// Vérifie et corrige les valeurs (renvoie une erreur lisible si invalide).
    pub fn validate(&self) -> Result<(), String> {
        if !["quick", "full"].contains(&self.kind.as_str()) {
            return Err(format!("type d'analyse inconnu : {}", self.kind));
        }
        if !["daily", "weekly"].contains(&self.frequency.as_str()) {
            return Err(format!("fréquence inconnue : {}", self.frequency));
        }
        if !(1..=7).contains(&self.weekday) || self.hour > 23 || self.minute > 59 {
            return Err("jour ou heure invalide".into());
        }
        Ok(())
    }

    /// Dernière échéance prévue avant `now` (secondes Unix).
    /// `local_secs` : secondes écoulées depuis minuit (heure locale) ;
    /// `local_weekday` : 1 = lundi ... 7 = dimanche (heure locale).
    pub fn last_slot(&self, now: u64, local_secs: u64, local_weekday: u8) -> u64 {
        let midnight = now.saturating_sub(local_secs);
        let at = self.hour as u64 * 3600 + self.minute as u64 * 60;
        let (back_days, period) = if self.frequency == "weekly" {
            ((local_weekday as u64 + 7 - self.weekday as u64) % 7, 7 * 86400)
        } else {
            (0, 86400)
        };
        let mut slot = (midnight + at).saturating_sub(back_days * 86400);
        if slot > now {
            slot = slot.saturating_sub(period);
        }
        slot
    }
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
            community_rules: true,
            behavior: true,
            canaries: true,
            kill_ransomware: true,
            verdict_cache: true,
            schedule: Schedule::default(),
            usb_autoscan: true,
            privacy: Default::default(),
            advanced: Default::default(),
        }
    }
}

pub use nguba_engine::data_dir;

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
    /// Enregistre la configuration (écriture atomique).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
        fs::rename(&tmp, path)
    }

    /// Lecture seule (sans créer le fichier) ; valeurs par défaut si absent ou illisible.
    pub fn load_or_default(path: &Path) -> Self {
        fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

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
    fn schedule_slots() {
        // Lundi 10:00 local (now = 1_000_000 s, 10 h depuis minuit).
        let now = 1_000_000;
        let s = Schedule { enabled: true, kind: "quick".into(), frequency: "daily".into(), weekday: 1, hour: 9, minute: 0 };
        assert_eq!(s.last_slot(now, 36000, 1), now - 3600);
        let s = Schedule { hour: 11, ..s };
        assert_eq!(s.last_slot(now, 36000, 1), now + 3600 - 86400);
        // Hebdomadaire, mercredi 9:00, on est lundi 10:00 -> mercredi précédent (5 jours avant).
        let s = Schedule { frequency: "weekly".into(), weekday: 3, hour: 9, ..s };
        assert_eq!(s.last_slot(now, 36000, 1), now - 36000 + 9 * 3600 - 5 * 86400);
        // Hebdomadaire, lundi 9:00 -> aujourd'hui.
        let s = Schedule { weekday: 1, ..s };
        assert_eq!(s.last_slot(now, 36000, 1), now - 3600);
        assert!(s.validate().is_ok());
        assert!(Schedule { hour: 24, ..s }.validate().is_err());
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

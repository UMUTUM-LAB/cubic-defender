//! **Posture adaptative** : Nguba durcit seul sa protection pendant une
//! attaque, puis se détend quand le calme revient, et **retient** ce qu'il
//! a appris.
//!
//! Chaque alerte (anti-exploit, fichier piège, rafale de connexions, agent
//! d'IA détourné, rançongiciel...) ajoute des points à un niveau de menace
//! qui décroît de moitié toutes les 20 minutes. Selon le niveau :
//!
//! | Niveau | Seuil | Réaction automatique |
//! |---|---|---|
//! | normal | < 20 | réglages de l'utilisateur |
//! | vigilance | ≥ 20 | arrêt aussi des lancements de gravité « haute » |
//! | alerte | ≥ 50 | + arrêt des programmes non signés qui ouvrent un piège, analyse rapide |
//! | siège | ≥ 90 | + proposition d'isoler l'ordinateur d'Internet (jamais automatique) |
//!
//! Les **indicateurs appris** (programme coupable, adresse d'attaque) sont
//! gardés un an : si le même programme réapparaît, il est arrêté dès son
//! lancement, même sous un autre nom.

use serde::{Deserialize, Serialize};

pub const HALF_LIFE: f64 = 1200.0;
pub const VIGILANCE: f64 = 20.0;
pub const ALERTE: f64 = 50.0;
pub const SIEGE: f64 = 90.0;
/// Durée de vie d'un indicateur appris (un an).
pub const LEARNED_TTL: u64 = 365 * 86400;
const MAX_LEARNED: usize = 2000;
const MAX_HISTORY: usize = 200;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    Normal,
    Vigilance,
    Alerte,
    Siege,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Normal => "normal",
            Level::Vigilance => "vigilance",
            Level::Alerte => "alerte",
            Level::Siege => "siège",
        }
    }
    fn from_score(s: f64) -> Self {
        if s >= SIEGE {
            Level::Siege
        } else if s >= ALERTE {
            Level::Alerte
        } else if s >= VIGILANCE {
            Level::Vigilance
        } else {
            Level::Normal
        }
    }
}

/// Réactions automatiques en vigueur.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
pub struct Policy {
    /// Arrêter aussi les lancements de gravité « haute ».
    pub block_high: bool,
    /// Arrêter un programme non signé qui ouvre un fichier piège.
    pub kill_decoy_readers: bool,
    /// Lancer une analyse rapide.
    pub quick_scan: bool,
    /// Proposer l'isolement (l'utilisateur décide).
    pub suggest_isolation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Learned {
    /// `exe_sha256`, `exe_path`, `ip`, `domain`
    pub kind: String,
    pub value: String,
    pub reason: String,
    pub first: u64,
    pub last: u64,
    pub hits: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Change {
    pub time: u64,
    pub from: Level,
    pub to: Level,
    pub cause: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Posture {
    pub score: f64,
    pub updated: u64,
    pub level: Level,
    /// Plus haut niveau atteint depuis le retour au calme.
    pub peak: Level,
    pub history: Vec<Change>,
    pub learned: Vec<Learned>,
    /// Dernières causes (source, points, date).
    pub recent: Vec<(String, u32, u64)>,
    /// Dernier nettoyage des indicateurs retenus à tort (voir le service).
    #[serde(default)]
    pub revision: u32,
}

/// Points d'une alerte selon sa gravité (moyenne, haute, critique...).
pub fn points(severity: &str) -> u32 {
    match severity {
        "critique" | "critical" | "block" => 40,
        "haute" | "high" | "grave" => 20,
        "moyenne" | "medium" | "attention" | "alert" => 6,
        _ => 0,
    }
}

impl Posture {
    pub fn load(file: &std::path::Path) -> Self {
        std::fs::read(file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, file: &std::path::Path) -> std::io::Result<()> {
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).unwrap_or_default())?;
        std::fs::rename(tmp, file)
    }

    /// Score actuel, après décroissance.
    pub fn current(&self, now: u64) -> f64 {
        let dt = now.saturating_sub(self.updated) as f64;
        self.score * 0.5f64.powf(dt / HALF_LIFE)
    }

    /// Recalcule le niveau (décroissance). Renvoie le changement éventuel.
    pub fn tick(&mut self, now: u64) -> Option<Change> {
        self.score = self.current(now);
        self.updated = now;
        let lvl = Level::from_score(self.score);
        if lvl == self.level {
            return None;
        }
        let ch = Change { time: now, from: self.level, to: lvl, cause: if lvl < self.level { "retour au calme".into() } else { "menace en hausse".into() } };
        self.level = lvl;
        if lvl == Level::Normal {
            self.peak = Level::Normal;
        }
        self.push_history(ch.clone());
        Some(ch)
    }

    fn push_history(&mut self, ch: Change) {
        self.history.push(ch);
        if self.history.len() > MAX_HISTORY {
            let n = self.history.len() - MAX_HISTORY;
            self.history.drain(..n);
        }
    }

    /// Ajoute une alerte. Renvoie le changement de niveau éventuel.
    pub fn observe(&mut self, source: &str, pts: u32, now: u64) -> Option<Change> {
        if pts == 0 {
            return None;
        }
        self.score = (self.current(now) + pts as f64).min(200.0);
        self.updated = now;
        self.recent.push((source.to_string(), pts, now));
        if self.recent.len() > 30 {
            self.recent.remove(0);
        }
        let lvl = Level::from_score(self.score);
        if lvl == self.level {
            return None;
        }
        let ch = Change { time: now, from: self.level, to: lvl, cause: source.to_string() };
        self.level = lvl;
        self.peak = self.peak.max(lvl);
        self.push_history(ch.clone());
        Some(ch)
    }

    pub fn policy(&self) -> Policy {
        Policy {
            block_high: self.level >= Level::Vigilance,
            kill_decoy_readers: self.level >= Level::Alerte,
            quick_scan: self.level >= Level::Alerte,
            suggest_isolation: self.level >= Level::Siege,
        }
    }

    /// Retient un indicateur. Renvoie `true` s'il est nouveau.
    pub fn learn(&mut self, kind: &str, value: &str, reason: &str, now: u64) -> bool {
        let v = value.trim().to_lowercase();
        if v.is_empty() {
            return false;
        }
        if let Some(l) = self.learned.iter_mut().find(|l| l.kind == kind && l.value == v) {
            l.last = now;
            l.hits += 1;
            return false;
        }
        self.learned.push(Learned { kind: kind.into(), value: v, reason: reason.into(), first: now, last: now, hits: 1 });
        self.expire(now);
        if self.learned.len() > MAX_LEARNED {
            self.learned.sort_by_key(|l| std::cmp::Reverse(l.last));
            self.learned.truncate(MAX_LEARNED);
        }
        true
    }

    pub fn expire(&mut self, now: u64) {
        self.learned.retain(|l| now.saturating_sub(l.last) < LEARNED_TTL);
    }

    /// Indicateur appris correspondant (empreinte prioritaire sur le chemin).
    pub fn known(&self, kind: &str, value: &str) -> Option<&Learned> {
        let v = value.trim().to_lowercase();
        self.learned.iter().find(|l| l.kind == kind && l.value == v)
    }

    /// Oublie un indicateur (faux positif signalé par l'utilisateur).
    pub fn forget(&mut self, kind: &str, value: &str) -> bool {
        let v = value.trim().to_lowercase();
        let n = self.learned.len();
        self.learned.retain(|l| !(l.kind == kind && l.value == v));
        n != self.learned.len()
    }
}

/// Points et source d'un événement du journal du service (format JSON des
/// `MonitorEvent`), pour alimenter la posture sans dépendre de leur type.
pub fn event_points(ev: &serde_json::Value) -> Option<(String, u32)> {
    let kind = ev.get("event")?.as_str()?;
    let sev = ev.get("severity").and_then(|s| s.as_str()).unwrap_or("");
    let p = match kind {
        "threat" => 20,
        "behavior" => points(ev.get("level").and_then(|l| l.as_str()).unwrap_or("")),
        "exploit_behavior" | "logon_attack" | "ai_agent_alert" => points(sev),
        "decoy_touched" => 40,
        "script_threat" => {
            let s = ev.get("score").and_then(|s| s.as_u64()).unwrap_or(0);
            if s >= 80 { 20 } else if s >= 50 { 6 } else { 0 }
        }
        "risky_file" => 6,
        "exfiltration_suspected" if sev == "high" => 20,
        _ => 0,
    };
    let source = match kind {
        "exploit_behavior" => format!("{} ({})", ev.get("title").and_then(|t| t.as_str()).unwrap_or("lancement suspect"), ev.get("rule").and_then(|t| t.as_str()).unwrap_or("")),
        "decoy_touched" => "fichier piège ouvert".into(),
        "logon_attack" => ev.get("title").and_then(|t| t.as_str()).unwrap_or("essais de mots de passe").to_string(),
        "threat" => "programme malveillant détecté".into(),
        "behavior" => "comportement de rançongiciel".into(),
        "script_threat" => "script dangereux".into(),
        "risky_file" => "programme à risque".into(),
        "exfiltration_suspected" => "fuite de données probable".into(),
        _ => kind.to_string(),
    };
    (p > 0).then_some((source, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalates_and_decays() {
        let mut p = Posture::default();
        assert_eq!(p.policy(), Policy::default());
        let ch = p.observe("agent_recon_burst", 20, 1000).unwrap();
        assert_eq!(ch.to, Level::Vigilance);
        assert!(p.policy().block_high && !p.policy().kill_decoy_readers);
        p.observe("decoy", 40, 1010);
        assert_eq!(p.level, Level::Alerte);
        p.observe("decoy", 40, 1020);
        assert_eq!(p.level, Level::Siege);
        assert!(p.policy().suggest_isolation);
        // Une heure plus tard : 100 -> 12.5.
        let ch = p.tick(1020 + 3600).unwrap();
        assert_eq!(ch.to, Level::Normal);
        assert_eq!(p.peak, Level::Normal);
        assert_eq!(p.history.len(), 4);
    }

    #[test]
    fn learning_and_persistence() {
        let mut p = Posture::default();
        assert!(p.learn("exe_sha256", "ABCD", "fichier piège", 10));
        assert!(!p.learn("exe_sha256", "abcd", "fichier piège", 20));
        assert_eq!(p.known("exe_sha256", "abcd").unwrap().hits, 2);
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("posture.json");
        p.observe("x", 25, 30);
        p.save(&f).unwrap();
        let mut q = Posture::load(&f);
        assert_eq!(q.level, Level::Vigilance);
        assert!(q.known("exe_sha256", "ABCD").is_some());
        q.expire(20 + LEARNED_TTL + 1);
        assert!(q.learned.is_empty());
        assert!(p.forget("exe_sha256", "abcd"));
    }

    #[test]
    fn event_points_from_json() {
        let ev: serde_json::Value = serde_json::from_str(r#"{"event":"exploit_behavior","severity":"critique","title":"Faux programme Windows","rule":"masquerading"}"#).unwrap();
        assert_eq!(event_points(&ev).unwrap().1, 40);
        let ev: serde_json::Value = serde_json::from_str(r#"{"event":"scan_finished"}"#).unwrap();
        assert!(event_points(&ev).is_none());
    }
}

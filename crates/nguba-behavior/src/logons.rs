//! Tentatives de connexion en rafale : force brute et « pulvérisation » de
//! mots de passe (password spraying).
//!
//! Les agents ARTEX essaient les mots de passe à vitesse de machine (une
//! campagne a compté 151 000 échecs, jusqu'à 2 900 par minute, d'après
//! Microsoft). Sur un PC, cela vise surtout le bureau à distance (RDP), le
//! partage de fichiers (SMB) et WinRM. Windows note chaque échec dans le
//! journal de sécurité (événement 4625) et chaque réussite (4624).
//!
//! Ce module reçoit ces événements (déjà extraits du journal par le service)
//! et rend des alertes expliquées.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logon {
    pub time: u64,
    pub success: bool,
    pub user: String,
    /// Adresse d'origine (vide ou « - » si locale).
    pub source: String,
    /// 2 interactif, 3 réseau, 10 bureau à distance...
    pub logon_type: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogonFinding {
    /// `brute_force`, `password_spray`, `success_after_failures`, `distributed`
    pub kind: String,
    /// moyenne, haute, critique
    pub severity: String,
    pub source: String,
    pub failures: usize,
    pub users: Vec<String>,
    pub per_minute: u32,
    pub title: String,
    pub explanation: String,
}

/// Fenêtre d'analyse.
pub const WINDOW: u64 = 600;

fn is_remote(src: &str) -> bool {
    let s = src.trim();
    !(s.is_empty() || s == "-" || s == "127.0.0.1" || s == "::1" || s.eq_ignore_ascii_case("localhost"))
}

fn channel(t: u32) -> &'static str {
    match t {
        10 => "le bureau à distance (RDP)",
        3 => "le réseau (partage de fichiers, WinRM, RDP)",
        8 => "une connexion en clair (IIS, Telnet)",
        _ => "l'ouverture de session",
    }
}

/// Analyse les connexions des dix dernières minutes (`now` inclus).
pub fn analyze(events: &[Logon], now: u64) -> Vec<LogonFinding> {
    let recent: Vec<&Logon> = events.iter().filter(|e| now.saturating_sub(e.time) <= WINDOW && is_remote(&e.source)).collect();
    let mut by_src: BTreeMap<&str, Vec<&Logon>> = BTreeMap::new();
    for e in &recent {
        by_src.entry(e.source.as_str()).or_default().push(e);
    }
    let mut out = Vec::new();
    let mut failing_sources = 0;
    let mut total_failures = 0;
    for (src, evs) in &by_src {
        let fails: Vec<&&Logon> = evs.iter().filter(|e| !e.success).collect();
        if fails.is_empty() {
            continue;
        }
        total_failures += fails.len();
        if fails.len() >= 3 {
            failing_sources += 1;
        }
        let users: BTreeSet<String> = fails.iter().map(|e| e.user.to_lowercase()).collect();
        let first = fails.iter().map(|e| e.time).min().unwrap_or(now);
        let last = fails.iter().map(|e| e.time).max().unwrap_or(now);
        let per_minute = ((fails.len() as u64 * 60) / (last - first).max(60)) as u32;
        let via = channel(fails[0].logon_type);
        let last_fail = last;
        let success_after = evs.iter().find(|e| e.success && e.time >= first && fails.len() >= 5 && e.time >= last_fail.saturating_sub(WINDOW));
        let ulist: Vec<String> = users.iter().take(8).cloned().collect();
        if let Some(ok) = success_after {
            out.push(LogonFinding {
                kind: "success_after_failures".into(),
                severity: "critique".into(),
                source: src.to_string(),
                failures: fails.len(),
                users: ulist.clone(),
                per_minute,
                title: format!("Connexion réussie après {} échecs depuis {src}", fails.len()),
                explanation: format!(
                    "L'adresse {src} a raté {} connexions puis a réussi à se connecter avec le compte « {} » via {via}. Un mot de passe a probablement été deviné. Changez immédiatement ce mot de passe, fermez la session ouverte et bloquez cette adresse.",
                    fails.len(),
                    ok.user
                ),
            });
            continue;
        }
        if users.len() >= 5 {
            out.push(LogonFinding {
                kind: "password_spray".into(),
                severity: "haute".into(),
                source: src.to_string(),
                failures: fails.len(),
                users: ulist,
                per_minute,
                title: format!("Pulvérisation de mots de passe depuis {src}"),
                explanation: format!(
                    "L'adresse {src} essaie des mots de passe sur {} comptes différents via {via} ({} échecs, environ {per_minute} par minute). C'est la « pulvérisation de mots de passe » qu'emploient les agents d'attaque automatisés comme ARTEX : peu d'essais par compte pour ne pas bloquer, beaucoup de comptes.",
                    users.len(),
                    fails.len()
                ),
            });
        } else if fails.len() >= 10 {
            let sev = if per_minute >= 30 || fails.len() >= 50 { "haute" } else { "moyenne" };
            out.push(LogonFinding {
                kind: "brute_force".into(),
                severity: sev.into(),
                source: src.to_string(),
                failures: fails.len(),
                users: ulist,
                per_minute,
                title: format!("Essais de mots de passe en rafale depuis {src}"),
                explanation: format!(
                    "L'adresse {src} a raté {} connexions en moins de 10 minutes via {via} (environ {per_minute} par minute){}. Quelqu'un essaie de deviner un mot de passe.",
                    fails.len(),
                    if per_minute >= 30 { ", une vitesse que seul un programme atteint" } else { "" }
                ),
            });
        }
    }
    if failing_sources >= 5 && total_failures >= 20 && out.is_empty() {
        out.push(LogonFinding {
            kind: "distributed".into(),
            severity: "haute".into(),
            source: format!("{failing_sources} adresses"),
            failures: total_failures,
            users: vec![],
            per_minute: (total_failures / 10) as u32,
            title: "Essais de mots de passe venant de nombreuses adresses".into(),
            explanation: format!("{total_failures} connexions ratées en 10 minutes, réparties sur {failing_sources} adresses différentes : attaque distribuée (réseau de machines ou proxys qui changent d'adresse, comme le font les agents ARTEX)."),
        });
    }
    out
}

/// Extrait une connexion d'un événement 4624/4625 du journal de sécurité
/// (champs nommés `TargetUserName`, `IpAddress`, `LogonType`).
pub fn from_fields(id: u32, time: u64, fields: &[(String, String)]) -> Option<Logon> {
    if id != 4624 && id != 4625 {
        return None;
    }
    let get = |n: &str| fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone()).unwrap_or_default();
    Some(Logon { time, success: id == 4624, user: get("TargetUserName"), source: get("IpAddress"), logon_type: get("LogonType").parse().unwrap_or(0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(t: u64, ok: bool, user: &str, src: &str) -> Logon {
        Logon { time: t, success: ok, user: user.into(), source: src.into(), logon_type: 10 }
    }

    #[test]
    fn spray_and_brute_force() {
        let mut ev = Vec::new();
        for (i, u) in ["admin", "administrateur", "eric", "user", "backup", "test"].iter().enumerate() {
            ev.push(l(100 + i as u64, false, u, "203.0.113.7"));
        }
        for i in 0..40 {
            ev.push(l(100 + i, false, "admin", "198.51.100.2"));
        }
        let f = analyze(&ev, 200);
        assert!(f.iter().any(|x| x.kind == "password_spray" && x.source == "203.0.113.7"));
        let bf = f.iter().find(|x| x.kind == "brute_force").unwrap();
        assert_eq!(bf.severity, "haute");
        assert!(bf.explanation.contains("bureau à distance"));
    }

    #[test]
    fn success_after_failures_is_critical() {
        let mut ev: Vec<Logon> = (0..8).map(|i| l(100 + i, false, "eric", "203.0.113.9")).collect();
        ev.push(l(120, true, "eric", "203.0.113.9"));
        let f = analyze(&ev, 130);
        assert_eq!(f[0].kind, "success_after_failures");
        assert_eq!(f[0].severity, "critique");
    }

    #[test]
    fn local_typos_are_ignored() {
        let ev: Vec<Logon> = (0..15).map(|i| l(100 + i, false, "eric", "-")).collect();
        assert!(analyze(&ev, 130).is_empty());
        let ev: Vec<Logon> = (0..3).map(|i| l(100 + i, false, "eric", "192.168.1.20")).collect();
        assert!(analyze(&ev, 130).is_empty());
        // Hors de la fenêtre.
        let ev: Vec<Logon> = (0..30).map(|i| l(i, false, "eric", "203.0.113.1")).collect();
        assert!(analyze(&ev, 5000).is_empty());
    }

    #[test]
    fn fields() {
        let f = vec![("TargetUserName".to_string(), "eric".to_string()), ("IpAddress".into(), "1.2.3.4".into()), ("LogonType".into(), "3".into())];
        let x = from_fields(4625, 9, &f).unwrap();
        assert!(!x.success && x.logon_type == 3 && x.source == "1.2.3.4");
        assert!(from_fields(4688, 9, &f).is_none());
    }
}

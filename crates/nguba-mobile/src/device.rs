//! Bilan de sécurité du téléphone : réglages relevés par l'application,
//! notés et expliqués ici.

use serde::{Deserialize, Serialize};

/// État relevé sur le téléphone. `None` : impossible à savoir.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub screen_lock: Option<bool>,
    pub encrypted: Option<bool>,
    pub adb: Option<bool>,
    pub adb_wifi: Option<bool>,
    pub developer: Option<bool>,
    pub rooted: Option<bool>,
    /// Âge du correctif de sécurité Android, en jours.
    pub patch_days: Option<i64>,
    /// Certificats d'autorité ajoutés à la main.
    pub user_cas: Option<u32>,
    pub play_protect: Option<bool>,
    /// Applications (hors système) avec un service d'accessibilité actif.
    pub accessibility: Vec<String>,
    /// Applications (hors système) administratrices de l'appareil.
    pub admins: Vec<String>,
    /// Applications autorisées à en installer d'autres.
    pub installers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Check {
    pub id: &'static str,
    /// `ok`, `attention`, `danger` ou `inconnu`.
    pub state: &'static str,
    pub title: String,
    pub advice: String,
    #[serde(skip)]
    points: i32,
}

#[derive(Debug, Serialize)]
pub struct Posture {
    /// 0 à 100.
    pub score: i32,
    /// De A (excellent) à E.
    pub grade: &'static str,
    pub checks: Vec<Check>,
}

pub fn assess(f: &Facts) -> Posture {
    let mut checks = Vec::new();
    // `bad` : l'état relevé est-il mauvais ?
    let mut add = |id, bad: Option<bool>, points: i32, good: &str, wrong: String, advice: &str| {
        let (state, title, p) = match bad {
            None => ("inconnu", format!("{good} : non vérifiable sur ce téléphone"), 0),
            Some(false) => ("ok", good.to_string(), 0),
            Some(true) => (if points >= 20 { "danger" } else { "attention" }, wrong, points),
        };
        let advice = if state == "danger" || state == "attention" { advice.to_string() } else { String::new() };
        checks.push(Check { id, state, title, advice, points: p });
    };
    let not = |b: Option<bool>| b.map(|x| !x);
    let list = |v: &[String]| v.join(", ");

    add("ecran", not(f.screen_lock), 30, "Écran verrouillé par un code", "Aucun code de verrouillage".into(), "Ajoutez un code, un schéma ou votre empreinte : sans lui, toute personne qui prend le téléphone voit tout.");
    add("root", f.rooted, 25, "Système d'origine, non débridé", "Téléphone débridé (root)".into(), "Une application malveillante peut prendre le contrôle complet. Réinstallez le système d'origine si ce n'est pas voulu.");
    let old = f.patch_days.map(|d| d > 180);
    let points = if f.patch_days.unwrap_or(0) > 540 { 25 } else { 12 };
    add("correctifs", old, points, "Correctifs de sécurité Android récents", format!("Correctifs de sécurité vieux de {} mois", f.patch_days.unwrap_or(0) / 30), "Cherchez une mise à jour du système. Si le fabricant n'en propose plus, évitez les applications hors magasin.");
    add("chiffrement", not(f.encrypted), 20, "Données chiffrées", "Données non chiffrées".into(), "Activez le chiffrement dans les réglages de sécurité du téléphone.");
    add("adb", f.adb, 15, "Débogage USB désactivé", "Débogage USB activé".into(), "Désactivez-le dans les options pour les développeurs : un ordinateur branché pourrait installer des applications.");
    add("adb_wifi", f.adb_wifi, 20, "Débogage sans fil désactivé", "Débogage sans fil activé".into(), "Désactivez-le : votre téléphone est pilotable depuis le réseau Wi-Fi.");
    add("developpeur", f.developer, 3, "Options pour les développeurs désactivées", "Options pour les développeurs activées".into(), "Désactivez-les si vous ne vous en servez pas.");
    add("certificats", f.user_cas.map(|n| n > 0), 20, "Aucun certificat ajouté", format!("{} certificat(s) d'autorité ajouté(s)", f.user_cas.unwrap_or(0)), "Un certificat ajouté peut permettre de lire vos connexions sécurisées. Retirez ceux que vous ne connaissez pas.");
    add("play_protect", not(f.play_protect), 10, "Google Play Protect activé", "Google Play Protect désactivé".into(), "Réactivez-le dans le Play Store : il complète Nguba.");
    add("accessibilite", Some(!f.accessibility.is_empty()), 15, "Aucune application ne contrôle l'écran", format!("Contrôle de l'écran accordé à : {}", list(&f.accessibility)), "Gardez ce droit seulement pour les applications d'aide que vous avez choisies.");
    add("administrateurs", Some(!f.admins.is_empty()), 10, "Aucune application administratrice", format!("Administration accordée à : {}", list(&f.admins)), "Retirez ce droit aux applications que vous ne connaissez pas.");
    add("sources", Some(!f.installers.is_empty()), 8, "Aucune application ne peut en installer d'autres", format!("Peuvent installer des applications : {}", list(&f.installers)), "Laissez ce droit aux seuls magasins d'applications.");

    checks.sort_by_key(|c| (std::cmp::Reverse(c.points), c.state == "ok"));
    let score = (100 - checks.iter().map(|c| c.points).sum::<i32>()).max(0);
    let grade = match score {
        90.. => "A",
        75.. => "B",
        55.. => "C",
        35.. => "D",
        _ => "E",
    };
    Posture { score, grade, checks }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades() {
        let good = Facts {
            screen_lock: Some(true), encrypted: Some(true), adb: Some(false), adb_wifi: Some(false), developer: Some(false),
            rooted: Some(false), patch_days: Some(40), user_cas: Some(0), play_protect: Some(true), ..Default::default()
        };
        let p = assess(&good);
        assert_eq!((p.score, p.grade), (100, "A"));
        assert!(p.checks.iter().all(|c| c.state == "ok" && c.advice.is_empty()));
        let p = assess(&Facts { screen_lock: Some(false), rooted: Some(true), patch_days: Some(900), ..good.clone() });
        assert_eq!((p.score, p.grade), (20, "E"));
        assert_eq!((p.checks[0].id, p.checks[0].state), ("ecran", "danger"));
        let p = assess(&Facts { encrypted: None, accessibility: vec!["X".into()], ..good });
        assert_eq!(p.score, 85);
        assert!(p.checks.iter().any(|c| c.state == "inconnu"));
    }
}

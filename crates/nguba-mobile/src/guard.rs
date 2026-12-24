//! Protection des comptes : applications qui ont de quoi lire les codes, les mots
//! de passe ou l'écran, et droit à retirer pour chacune.

use crate::behavior::Actor;
use serde::{Deserialize, Serialize};

/// Droits utiles à un voleur de comptes : clé, ce qu'il permet.
/// Même ordre qu'à l'écran, du plus grave au moins grave.
const RIGHTS: &[(&str, &str)] = &[
    ("accessibilite", "Lit tout l'écran et peut appuyer à votre place"),
    ("notifications", "Lit vos notifications, codes de banque compris"),
    ("sms_defaut", "Reçoit et envoie tous vos SMS"),
    ("sms", "Lit vos SMS, codes de banque compris"),
    ("superposition", "Peut afficher un faux écran par-dessus votre banque"),
    ("clavier", "Voit tout ce que vous tapez"),
    ("admin", "Peut gêner sa désinstallation et verrouiller le téléphone"),
];

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Holder {
    pub app: Actor,
    pub rights: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Right {
    pub id: &'static str,
    pub text: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub package: String,
    pub label: String,
    /// `danger`, `attention` ou `info`.
    pub level: &'static str,
    pub why: &'static str,
    pub rights: Vec<Right>,
}

pub fn assess(all: &[Holder]) -> Vec<Entry> {
    let mut out: Vec<Entry> = all.iter().filter(|h| !h.app.system).filter_map(entry).collect();
    out.sort_by_key(|e| (["danger", "attention", "info"].iter().position(|l| *l == e.level), std::cmp::Reverse(e.rights.len()), e.label.to_lowercase()));
    out
}

fn entry(h: &Holder) -> Option<Entry> {
    let has = |r: &str| h.rights.iter().any(|x| x == r);
    let rights: Vec<Right> = RIGHTS.iter().filter(|r| has(r.0)).map(|r| Right { id: r.0, text: r.1 }).collect();
    if rights.is_empty() {
        return None;
    }
    let reads = has("sms") || has("sms_defaut") || has("notifications");
    // Voir l'écran et montrer un faux écran, ou voir l'écran et lire les codes : l'outil complet d'un voleur.
    let kit = has("accessibilite") && (has("superposition") || reads) || has("superposition") && reads;
    let (level, why) = if h.app.trusted {
        ("info", "Vous lui faites confiance.")
    } else if h.app.bad() {
        ("danger", "Nguba la juge dangereuse ou suspecte. Retirez-lui ces droits, puis désinstallez-la.")
    } else if h.app.external && kit {
        ("danger", "Elle ne vient pas d'un magasin et réunit les droits qu'utilisent les voleurs de comptes.")
    } else if h.app.external {
        ("attention", "Elle ne vient pas d'un magasin. Retirez ce droit si vous n'en avez pas besoin.")
    } else if kit {
        ("attention", "Ces droits réunis permettent de voler un compte. Gardez-les seulement si vous savez pourquoi elle les a.")
    } else {
        ("info", "Normal si vous avez choisi cette application pour cela.")
    };
    Some(Entry { package: h.app.package.clone(), label: h.app.label.clone(), level, why, rights })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(label: &str, external: bool, level: &str, rights: &[&str]) -> Holder {
        Holder { app: Actor { label: label.into(), external, level: level.into(), ..Default::default() }, rights: rights.iter().map(|r| r.to_string()).collect() }
    }

    #[test]
    fn levels_and_order() {
        let r = assess(&[
            h("Gestionnaire", false, "sain", &["accessibilite"]),
            h("Truecaller", false, "sain", &["sms_defaut", "superposition"]),
            h("Lampe", true, "sain", &["superposition"]),
            h("Faux", true, "sain", &["accessibilite", "sms"]),
            h("Virus", false, "suspect", &["sms"]),
            h("Rien", true, "sain", &["camera"]),
        ]);
        let l: Vec<_> = r.iter().map(|e| (e.label.as_str(), e.level)).collect();
        assert_eq!(l, [("Faux", "danger"), ("Virus", "danger"), ("Truecaller", "attention"), ("Lampe", "attention"), ("Gestionnaire", "info")]);
        assert_eq!(r[0].rights[0].id, "accessibilite");
    }

    #[test]
    fn trusted_and_system_apps() {
        let mut a = h("A", true, "suspect", &["accessibilite", "sms"]);
        a.app.trusted = true;
        assert_eq!(assess(&[a])[0].level, "info");
        let mut s = h("S", false, "", &["sms"]);
        s.app.system = true;
        assert!(assess(&[s]).is_empty());
    }
}

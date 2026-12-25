//! Banque ouverte : reconnaît les applications de banque et de portefeuille, et
//! prévient quand une application douteuse peut recouvrir ou lire leur écran.

use crate::behavior::Verdict;
use crate::guard::Holder;
use serde::{Deserialize, Serialize};

/// Morceaux de nom qui suffisent à eux seuls.
const PARTS: &[&str] = &[
    "bank", "banque", "banco", "mobilemoney", "mobile money", "orangemoney", "orange money", "moneygram", "westernunion", "western union", "expressunion", "express union", "paypal", "cashapp", "revolut",
    "binance", "coinbase", "trustwallet", "trust wallet", "metamask", "bybit", "blockchain", "creditagricole", "crédit agricole", "societegenerale", "société générale", "caisse d'epargne", "caisse d'épargne",
    "afriland", "remitly", "worldremit",
];
/// Mots entiers : trop courts pour être cherchés à l'intérieur d'un autre.
const WORDS: &[&str] = &["momo", "uba", "bicec", "sgc", "cca", "boa", "bnp", "lcl", "n26", "nfc bank", "bgfi", "scb", "bdeac", "visa", "wallet"];
/// Identifiants que le nom ne trahit pas.
const PACKAGES: &[&str] = &["com.wave.personal", "com.orange.myorange.ocm", "com.orange.maxit", "com.transferwise.android", "com.djamo.app"];
const NOT: &[&str] = &["powerbank", "power bank", "databank", "wordbank", "word bank", "foodbank", "bankrupt", "blood bank"];

pub fn is_bank(package: &str, label: &str) -> bool {
    let all = format!("{package} {label}").to_lowercase();
    if NOT.iter().any(|n| all.contains(n)) {
        return false;
    }
    PACKAGES.iter().any(|p| package.starts_with(p)) || PARTS.iter().any(|p| all.contains(p)) || all.split(|c: char| !c.is_alphanumeric()).any(|w| WORDS.contains(&w))
}

/// Application capable de voler ce qui est tapé dans une autre.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Watcher {
    pub package: String,
    pub label: String,
    /// Lit l'écran (accessibilité), en plus ou à la place de l'affichage par-dessus.
    pub reads: bool,
    /// Demande l'affichage par-dessus, sans qu'Android dise s'il est accordé (jusqu'à Android 9).
    pub unsure: bool,
}

/// Seules les applications douteuses comptent : beaucoup d'applications honnêtes ont ces droits,
/// et une alerte à chaque ouverture de la banque ne serait plus lue.
pub fn watchers(all: &[Holder]) -> Vec<Watcher> {
    let has = |h: &Holder, r: &str| h.rights.iter().any(|x| x == r);
    all.iter()
        .filter(|h| !h.app.system && !h.app.trusted && (h.app.bad() || h.app.external))
        .filter(|h| has(h, "accessibilite") || has(h, "superposition") || has(h, "superposition_demandee"))
        .map(|h| {
            let reads = has(h, "accessibilite");
            Watcher { package: h.app.package.clone(), label: h.app.label.clone(), reads, unsure: !reads && !has(h, "superposition") }
        })
        .collect()
}

/// `bank` vient de s'ouvrir.
pub fn opened(bank: &str, watchers: &[Watcher]) -> Option<Verdict> {
    let w = watchers.iter().find(|w| w.reads).or(watchers.iter().find(|w| !w.unsure)).or(watchers.first())?;
    let more = match watchers.len() - 1 {
        0 => String::new(),
        1 => " (et une autre)".into(),
        n => format!(" (et {n} autres)"),
    };
    let (level, can) = match w {
        w if w.reads => ("danger", "peut lire l'écran et appuyer à votre place"),
        w if w.unsure => ("attention", "demande le droit d'afficher un écran par-dessus les autres"),
        _ => ("danger", "peut afficher un faux écran par-dessus"),
    };
    Some(Verdict {
        level,
        notify: true,
        title: format!("Attention avant d'utiliser {bank}"),
        detail: format!("« {} »{more} ne vient pas d'un magasin reconnu ou paraît suspecte, et {can}. Ne tapez aucun code avant de lui avoir retiré ce droit.", w.label),
        packages: watchers.iter().map(|w| w.package.clone()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::Actor;

    #[test]
    fn banks_are_recognised() {
        for (p, l) in [
            ("com.ecobank.mobileapp", "Ecobank Mobile"), ("com.x.y", "Orange Money Cameroun"), ("com.mtn.cm.momo", "MoMo"), ("com.uba.vericash", "UBA Mobile Banking"), ("a.b", "SGC Connect"),
            ("com.paypal.android.p2pmobile", "PayPal"), ("com.wave.personal", "Wave"), ("com.orange.maxit.cm", "Max it"), ("a.b", "Crédit Agricole"),
        ] {
            assert!(is_bank(p, l), "{l}");
        }
        for (p, l) in [("com.whatsapp", "WhatsApp"), ("a.b", "Power Bank Info"), ("com.tuba.radio", "Tuba"), ("com.game.boats", "Boats"), ("com.umutumlab.nguba", "Nguba"), ("com.android.chrome", "Chrome")] {
            assert!(!is_bank(p, l), "{l}");
        }
    }

    #[test]
    fn only_doubtful_apps_trigger_an_alert() {
        let h = |label: &str, external, level: &str, trusted, rights: &[&str]| Holder {
            app: Actor { label: label.into(), external, level: level.into(), trusted, ..Default::default() },
            rights: rights.iter().map(|r| r.to_string()).collect(),
        };
        let w = watchers(&[
            h("Truecaller", false, "sain", false, &["superposition", "sms_defaut"]),
            h("Amie", true, "sain", true, &["superposition"]),
            h("Lampe", true, "sain", false, &["superposition"]),
            h("Photo", true, "sain", false, &["camera"]),
        ]);
        assert_eq!(w.iter().map(|w| w.label.as_str()).collect::<Vec<_>>(), ["Lampe"]);
        assert!(opened("MoMo", &w).unwrap().detail.contains("« Lampe » ne vient pas"));
        assert!(opened("MoMo", &[]).is_none());
        let v = opened("MoMo", &watchers(&[h("Lampe", true, "sain", false, &["superposition_demandee"])])).unwrap();
        assert!(v.level == "attention" && v.detail.contains("demande le droit"));
        let w = watchers(&[h("Lampe", true, "", false, &["superposition"]), h("Faux", false, "suspect", false, &["accessibilite"])]);
        assert!(opened("MoMo", &w).unwrap().detail.starts_with("« Faux » (et une autre)"));
    }
}

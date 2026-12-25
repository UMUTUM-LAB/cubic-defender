//! SMS reçu : ordre secret du propriétaire, ou message suspect à signaler.
//! Le texte n'est ni gardé ni envoyé.

use crate::message::MessageReport;
use serde::Serialize;

#[derive(Debug, Serialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    Alarme,
    Position,
    Stop,
}

/// Longueur minimale du mot secret : un mot court serait deviné.
pub const SECRET_MIN: usize = 8;

fn clean(s: &str) -> String {
    s.trim().to_lowercase()
}

/// Mot secret acceptable : un seul mot, assez long, mêlant lettres et chiffres.
pub fn good_secret(s: &str) -> bool {
    let s = clean(s);
    s.chars().count() >= SECRET_MIN && !s.contains(char::is_whitespace) && s.contains(char::is_alphabetic) && s.contains(|c: char| c.is_ascii_digit())
}

/// Le message entier doit être « motsecret ordre » : une phrase qui le contient ne suffit pas.
pub fn order(text: &str, secret: &str) -> Option<Order> {
    if !good_secret(secret) || text.len() > 200 {
        return None;
    }
    let t = clean(text);
    let mut w = t.split_whitespace();
    let word = w.next()?;
    let order = w.next()?;
    if w.next().is_some() || !same(word, &clean(secret)) {
        return None;
    }
    match order {
        "alarme" | "alarm" => Some(Order::Alarme),
        "position" | "location" | "locate" => Some(Order::Position),
        "stop" => Some(Order::Stop),
        _ => None,
    }
}

/// Comparaison qui ne s'arrête pas à la première lettre fausse.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (a, b)| x | (a ^ b)) == 0
}

/// Un seul petit signe ne dérange pas l'utilisateur ; il en faut deux, ou un vrai danger.
pub fn alert(r: &MessageReport) -> bool {
    r.level == "danger" || r.reasons.iter().filter(|x| x.level == "attention").count() >= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{indicators::Indicators, message::check, sites::Sites};

    #[test]
    fn orders() {
        let s = "Baobab2047";
        assert_eq!(order("baobab2047 alarme", s), Some(Order::Alarme));
        assert_eq!(order("  Baobab2047  POSITION \n", s), Some(Order::Position));
        assert_eq!(order("BAOBAB2047 stop", s), Some(Order::Stop));
        assert_eq!((order("baobab2047 alarm", s), order("baobab2047 location", s)), (Some(Order::Alarme), Some(Order::Position)));
        for t in ["", "baobab2047", "alarme", "baobab204 alarme", "baobab20477 alarme", "baobab2047 alarme maintenant", "le mot est baobab2047 alarme", "baobab2047 autre"] {
            assert_eq!(order(t, s), None, "{t}");
        }
        // Sans mot secret valable, aucun ordre n'est accepté.
        for s in ["", "court1", "sanschiffre", "12345678", "deux mots 1"] {
            assert!(!good_secret(s), "{s}");
            assert_eq!(order(&format!("{s} alarme"), s), None);
        }
    }

    #[test]
    fn only_real_scams_raise_an_alert() {
        let (s, k) = (Sites::embedded(), Indicators::embedded());
        let a = |t: &str| alert(&check(t, &s, &k));
        for t in [
            "Vous avez recu 5000 FCFA de JEAN PAUL (237677000000). Frais: 0 FCFA. Nouveau solde: 12500 FCFA. ID: 123456.",
            "Votre code de confirmation Orange Money est 482913. Ne communiquez jamais votre code secret a personne.",
            "MTN MoMo: Ne donnez jamais votre code PIN, meme a un agent MTN. Info au 8787.",
            "Cher client, votre forfait expire demain. Composez #150# pour le renouveler.",
            "Votre colis est disponible au point relais. Horaires 8h-18h.",
            "Ecobank: retrait de 20 000 FCFA le 24/12. Solde disponible: 310 000 FCFA.",
            "G-482913 is your Google verification code. Don't share your code with anyone.",
            "Promo Orange ! 1 Go offert ce week-end. Composez *111# pour en profiter.",
            "MTN MoMo: You have received 5000 XAF from JOHN PAUL. Your new balance is 12500 XAF. Transaction ID 123456.",
            "Your MTN MoMo PIN is secret. Never share your PIN or password with anyone, not even MTN staff.",
            "Your package has been delivered. Thank you for shopping with us.",
            "Congratulations on your new baby! See you on Sunday.",
            "Reminder: your appointment is tomorrow at 10am. Reply YES to confirm.",
            "Maman je suis bien arrivee, je t'appelle ce soir",
            "Rappel : votre rendez-vous est demain a 10h. https://www.doctolib.fr",
        ] {
            assert!(!a(t), "fausse alerte : {t} {:?}", check(t, &s, &k).reasons);
        }
        for t in [
            "Bonjour, je vous ai envoye un code par erreur, envoyez moi le code svp",
            "Felicitations vous avez gagné 500000 FCFA ! Composez *126*1*677000000*5000# pour recevoir",
            "Votre compte Orange Money est suspendu. Confirmez votre code secret sur http://orange-money-verif.xyz",
            "Colis en attente, payer les frais de livraison : https://bit.ly/3xYz",
            "Facture : https://mon-espace-orange.info/login",
            "Hello, I sent a code to your phone by mistake, please send me the code",
            "Congratulations! You have won 500000 XAF. Click https://bit.ly/3xYz to claim your prize",
            "Your MTN account will be blocked within 24 hours. Confirm your PIN at http://mtn-verify.xyz",
            "Your parcel is held. Pay the delivery fee: https://bit.ly/3xYz",
            "Invest 10000 and earn 50000 daily, guaranteed! Dial *126*1*677000000*5000#",
        ] {
            assert!(a(t), "arnaque manquée : {t} {:?}", check(t, &s, &k).reasons);
        }
    }
}

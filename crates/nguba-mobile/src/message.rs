//! Vérification d'un lien ou d'un message reçu (SMS, WhatsApp, courriel).
//! Rien n'est ouvert ni envoyé : seul le texte est lu, sur le téléphone.

use crate::{indicators::Indicators, sites::Sites};
use serde::Serialize;

#[derive(Debug, Serialize, PartialEq)]
pub struct Reason {
    /// `danger`, `attention` ou `info`.
    pub level: &'static str,
    pub text: String,
}

#[derive(Debug, Serialize)]
pub struct MessageReport {
    /// `danger`, `attention` ou `info` : jamais « sûr ».
    pub level: &'static str,
    pub title: &'static str,
    pub advice: &'static str,
    /// Serveurs cités.
    pub hosts: Vec<String>,
    pub reasons: Vec<Reason>,
}

/// Marques les plus imitées, et domaines qui leur appartiennent vraiment.
const BRANDS: &[(&str, &str, &[&str])] = &[
    ("orange", "Orange", &["orange.com", "orange.fr", "orange.cm", "orange.ci", "orange.sn", "orange.ml", "orange.bf", "orangemoney.com", "orange-business.com", "orange.net", "orange.es", "orange.be", "orange.pl", "orange.ro", "orange.mg", "orange.cd", "orange.tn", "orange.ma", "orange.jo"]),
    ("mtn", "MTN", &["mtn.com", "mtn.cm", "mtn.ci", "mtn.ng", "mtn.bj", "mtn.co.za", "mtn.com.gh", "mtn.co.ug", "mtn.co.rw", "mtncameroon.net"]),
    ("momo", "Mobile Money", &["momodeveloper.mtn.com"]),
    ("ecobank", "Ecobank", &["ecobank.com"]),
    ("afriland", "Afriland First Bank", &["afrilandfirstbank.com"]),
    ("westernunion", "Western Union", &["westernunion.com"]),
    ("moneygram", "MoneyGram", &["moneygram.com"]),
    ("whatsapp", "WhatsApp", &["whatsapp.com", "whatsapp.net"]),
    ("facebook", "Facebook", &["facebook.com", "facebook.net"]),
    ("instagram", "Instagram", &["instagram.com"]),
    ("telegram", "Telegram", &["telegram.org", "telegram.me", "telegram.com"]),
    ("tiktok", "TikTok", &["tiktok.com"]),
    ("google", "Google", &["google.com", "google.cm", "google.fr", "google.ci", "google.sn", "googleapis.com", "googleusercontent.com", "googleblog.com"]),
    ("gmail", "Gmail", &["gmail.com"]),
    ("apple", "Apple", &["apple.com"]),
    ("icloud", "iCloud", &["icloud.com"]),
    ("microsoft", "Microsoft", &["microsoft.com", "microsoftonline.com"]),
    ("amazon", "Amazon", &["amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazonaws.com"]),
    ("netflix", "Netflix", &["netflix.com", "netflix.net"]),
    ("paypal", "PayPal", &["paypal.com", "paypal.me", "paypalobjects.com"]),
    ("dhl", "DHL", &["dhl.com", "dhl.fr", "dhl.de"]),
    ("chronopost", "Chronopost", &["chronopost.fr"]),
    ("colissimo", "Colissimo", &["colissimo.fr", "laposte.fr"]),
    ("laposte", "La Poste", &["laposte.fr", "laposte.net"]),
    ("ameli", "l'Assurance maladie", &["ameli.fr"]),
    ("binance", "Binance", &["binance.com"]),
];

/// Adresses raccourcies : la vraie destination est cachée.
const SHORT: &[&str] = &["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "goo.gl", "ow.ly", "shorturl.at", "urlz.fr", "tiny.cc", "lnkd.in", "s.id", "rebrand.ly", "t.ly", "v.gd"];

/// Terminaisons courantes, pour reconnaître une adresse écrite sans « http ».
const ENDINGS: &[&str] = &["com", "net", "org", "info", "fr", "cm", "ci", "sn", "ga", "cd", "cg", "bj", "tg", "ml", "bf", "ne", "gn", "ng", "gh", "ma", "tn", "dz", "io", "co", "me", "app", "dev", "xyz", "top", "online", "site", "shop", "store", "club", "live", "link", "click", "icu", "vip", "cc", "ru", "cn", "uk", "eu", "be", "ch", "ca", "us", "biz", "tk", "cf", "gq", "ly", "gl", "gd", "at", "pro", "win", "buzz", "cfd", "sbs", "life", "world", "id", "in", "to", "gy"];

struct Link {
    host: String,
    path: String,
    plain: bool,
    /// Adresse du genre « vrai-site.com@piege.xyz ».
    disguised: bool,
}

fn links(text: &str) -> Vec<Link> {
    let mut out: Vec<Link> = Vec::new();
    for w in text.split(|c: char| c.is_whitespace() || "<>\"'«»()[]{},;|".contains(c)) {
        let w = w.trim_end_matches(['.', '!', '?', ':', '*', '_']).trim_start_matches(['*', '_', ':']);
        let lower = w.to_lowercase();
        let (scheme, rest) = match lower.find("://") {
            // « Lien:https://… » : seul ce qui touche « :// » est le protocole.
            Some(i) if lower[..i].ends_with("https") => (Some("https"), &lower[i + 3..]),
            Some(i) if lower[..i].ends_with("http") => (Some("http"), &lower[i + 3..]),
            Some(_) => continue,
            None => (None, lower.as_str()),
        };
        let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let at = authority.rfind('@');
        // Sans « http », un « @ » est une adresse de courriel.
        if at.is_some() && scheme.is_none() {
            continue;
        }
        let host = &authority[at.map_or(0, |i| i + 1)..];
        let host = host.split(':').next().unwrap_or_default().trim_matches('.');
        let named = host.rsplit_once('.').is_some_and(|(a, e)| !a.is_empty() && !a.contains("..") && (scheme.is_some() || ENDINGS.contains(&e)));
        if !named || host.len() > 253 || out.iter().any(|l| l.host == host && l.path == path) {
            continue;
        }
        out.push(Link { host: host.into(), path: path.into(), plain: scheme == Some("http"), disguised: at.is_some() });
        if out.len() == 20 {
            break;
        }
    }
    out
}

fn is_or_under(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain).is_some_and(|r| r.is_empty() || r.ends_with('.'))
}

/// Lettres et chiffres qui se ressemblent (« 0range », « paypa1 »).
fn plain_letters(s: &str) -> String {
    s.chars().map(|c| match c { '0' => 'o', '1' => 'l', '3' => 'e', '5' => 's', '$' => 's', c => c }).collect()
}

/// Marque imitée par ce serveur.
fn imitated(host: &str) -> Option<&'static str> {
    if BRANDS.iter().any(|b| b.2.iter().any(|d| is_or_under(host, d))) {
        return None;
    }
    // Le dernier morceau (« .com ») n'est jamais une marque.
    let name = host.rsplit_once('.')?.0;
    let words: Vec<String> = name.split(['.', '-', '_']).flat_map(|w| [w.to_string(), plain_letters(w)]).collect();
    BRANDS.iter().find(|(key, _, _)| {
        words.iter().any(|w| w == key || key.len() >= 6 && key != &"orange" && w.contains(key) || w.strip_prefix(key).or_else(|| w.strip_suffix(key)).is_some_and(|r| MIX.contains(&r)))
    }).map(|b| b.1)
}

/// Mots collés à une marque dans les fausses adresses.
const MIX: &[&str] = &["money", "bank", "pay", "login", "secure", "support", "service", "services", "promo", "gift", "bonus", "cadeau", "client", "clients", "compte", "verify", "colis", "suivi", "track", "tracking", "cameroun", "cameroon", "africa", "mobile", "momo", "online", "info"];

/// Tournures d'arnaque : tous les mots d'un groupe séparés par « + » doivent être là.
const PHRASES: &[(&[&str], &str, &str)] = &[
    (&["envoyez+code", "envoie+code", "envoyer+code", "communiquez+code", "donnez+code", "donne+code", "code+par erreur", "share+code", "send+code", "transmettre+code"], "danger", "Il vous demande un code reçu. Ne le donnez à personne : il sert à voler votre compte."),
    (&["code secret", "code pin", "votre pin", "mot de passe", "your pin", "your password", "numéro de carte", "cvv"], "attention", "Il parle de code secret ou de mot de passe. Votre banque et votre opérateur ne le demandent jamais par message."),
    (&["renvoyez+erreur", "renvoyer+erreur", "retourner+erreur", "rembourser+erreur", "remboursez+erreur", "envoyé par erreur", "transfert par erreur", "sent by mistake"], "attention", "Le faux dépôt « envoyé par erreur » est une arnaque courante. Vérifiez votre solde vous-même avant de renvoyer quoi que ce soit."),
    (&["vous avez gagné", "avez été sélectionné", "félicitations+gagn", "félicitation+gagn", "you have won", "you won", "tirage+gagn", "loterie"], "attention", "Il annonce un gain. On ne gagne pas à un jeu auquel on n'a pas joué."),
    (&["compte+suspendu", "compte+bloqué", "compte+désactivé", "sera suspendu", "sera bloqué", "account+suspended", "account+locked", "dernier avertissement", "sous 24h", "dans les 24"], "attention", "Il vous presse ou vous menace pour que vous agissiez sans réfléchir."),
    (&["colis+frais", "colis+payer", "colis+livraison+confirm", "colis+attente", "colis+adresse", "parcel+fee", "package+fee"], "attention", "Il parle d'un colis à débloquer, un prétexte très utilisé."),
    (&["investi+gain", "investi+jour", "doublez votre", "revenu+par jour", "gagnez+par jour", "gagner+par jour", "crypto+profit", "crypto+gain"], "attention", "Il promet un gain rapide, la méthode des faux placements."),
];

pub fn check(text: &str, sites: &Sites, known: &Indicators) -> MessageReport {
    // Un message n'a jamais cette longueur : le reste ne serait pas lu par une personne.
    let text: String = text.chars().take(20_000).collect();
    let links = links(&text);
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |level, text: String| {
        if !reasons.iter().any(|r| r.text == text) {
            reasons.push(Reason { level, text });
        }
    };
    for l in &links {
        let h = &l.host;
        if sites.contains(h) {
            add("danger", format!("{h} est un site d'arnaque connu."));
        }
        if let Some(k) = known.domain(h) {
            add("danger", format!("{h} est un serveur {}.", k.du()));
        }
        if l.disguised {
            add("danger", format!("L'adresse est déguisée : elle mène en réalité à {h}."));
        }
        if let Some(b) = imitated(h) {
            add("attention", format!("{h} contient le nom de {b}, mais ce n'est pas une adresse connue de {b}."));
        }
        if h.split('.').any(|p| p.starts_with("xn--")) || !h.is_ascii() {
            add("attention", format!("{h} contient des lettres spéciales qui peuvent en imiter d'autres."));
        }
        if h.split('.').all(|p| p.parse::<u8>().is_ok()) {
            add("attention", format!("{h} est une adresse chiffrée, sans nom. Un vrai service a un nom."));
        }
        if l.path.split(['?', '#']).next().is_some_and(|p| p.ends_with(".apk")) {
            add("attention", "Le lien télécharge une application hors du Play Store.".into());
        }
        if SHORT.contains(&h.as_str()) {
            add("attention", format!("{h} raccourcit les adresses : on ne voit pas où mène le lien."));
        }
        if l.plain {
            add("info", format!("{h} n'est pas chiffré : n'y tapez aucun mot de passe."));
        }
    }
    let low = text.to_lowercase().replace('’', "'");
    for (groups, level, why) in PHRASES {
        if groups.iter().any(|g| g.split('+').all(|w| low.contains(w))) {
            // Un vrai service rappelle de NE PAS donner son code.
            let warning = low.contains("ne partagez") || low.contains("ne communiquez") || low.contains("ne donnez") || low.contains("do not share") || low.contains("never share");
            if !(warning && links.is_empty() && *level != "info" && why.contains("code")) {
                add(level, why.to_string());
            }
        }
    }
    if text.contains('*') && text.split_whitespace().any(|w| w.starts_with(['*', '#']) && w.trim_end_matches(['.', ',']).ends_with('#') && w.chars().filter(char::is_ascii_digit).count() >= 2) {
        add("attention", "Il contient un code à composer. Certains codes envoient de l'argent ou renvoient vos appels : ne le composez pas sans savoir à quoi il sert.".into());
    }
    let mut hosts: Vec<String> = links.into_iter().map(|l| l.host).collect();
    hosts.dedup();
    MessageReport::new(hosts, reasons)
}

impl MessageReport {
    fn new(hosts: Vec<String>, mut reasons: Vec<Reason>) -> Self {
        let count = |l: &str| reasons.iter().filter(|r| r.level == l).count();
        // Deux signes différents valent plus que chacun séparément.
        let level = if count("danger") > 0 || count("attention") >= 3 { "danger" } else if count("attention") > 0 { "attention" } else { "info" };
        reasons.sort_by_key(|r| ["danger", "attention", "info"].iter().position(|x| *x == r.level));
        let (title, advice) = match level {
            "danger" => ("Très probablement une arnaque", "N'ouvrez pas le lien, ne répondez pas et supprimez le message. Si vous avez déjà donné un code, prévenez tout de suite votre banque ou votre opérateur."),
            "attention" => ("Méfiez-vous", "En cas de doute, contactez l'expéditeur par un numéro ou un site que vous connaissez déjà, jamais par le lien du message."),
            _ => ("Rien de suspect trouvé", "Cela ne prouve pas que le message est sûr : une arnaque récente peut ne pas être connue."),
        };
        Self { level, title, advice, hosts, reasons }
    }

    /// Même avis, avec une raison de plus.
    pub(crate) fn with(mut self, reason: Reason) -> Self {
        self.reasons.push(reason);
        Self::new(self.hosts, self.reasons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(t: &str) -> &'static str {
        run(t).level
    }
    fn run(t: &str) -> MessageReport {
        thread_local!(static L: (Sites, Indicators) = (Sites::embedded(), Indicators::embedded()));
        L.with(|l| check(t, &l.0, &l.1))
    }

    #[test]
    fn known_sites_and_spy_servers() {
        let r = run("Votre facture : https://mon-espace-orange.info/login merci.");
        assert_eq!((r.level, r.hosts.as_slice()), ("danger", &["mon-espace-orange.info".to_string()][..]));
        assert_eq!(level("cp.spystealth.com"), "danger");
    }

    #[test]
    fn ordinary_messages_are_left_alone() {
        for t in [
            "Bonjour, on se voit à 18h ?",
            "Regarde https://www.youtube.com/watch?v=abc et https://fr.wikipedia.org/wiki/Orange_(fruit)",
            "Votre code WhatsApp est 123-456. Ne partagez pas ce code.",
            "MTN : consultez https://www.mtn.cm/momo pour nos offres",
            "Mon adresse : jean.dupont@orange.fr",
            "Le colis est bien arrivé, merci !",
            "Je t'envoie le fichier v2.0.final demain",
            "https://example.com",
            "Recette de tarte aux pommes : https://www.pineapple-recipes.com",
        ] {
            assert_eq!(level(t), "info", "{t} {:?}", run(t).reasons);
        }
    }

    #[test]
    fn scams_are_recognised() {
        assert_eq!(level("Orange Money : gagnez vite sur http://orange-money-promo.xyz"), "attention");
        assert_eq!(level("Je t'ai envoyé un code par erreur, envoie-moi le code stp"), "danger");
        assert_eq!(level("Vous avez reçu 50000 FCFA envoyé par erreur, merci de renvoyer"), "attention");
        assert_eq!(level("https://www.paypal.com@evil.example/login"), "danger");
        assert_eq!(level("Voir http://192.0.2.7/x"), "attention");
        assert_eq!(level("Installe https://exemple.org/WhatsApp-Gold.apk?x=1"), "attention");
        assert_eq!(level("Composez *126*1*677000000*5000# pour recevoir votre bonus"), "attention");
        assert_eq!(level("Félicitations vous avez gagné ! Compte bloqué sous 24h, votre code secret : bit.ly/x"), "danger");
        assert!(run("https://bit.ly/3xYz").reasons[0].text.contains("raccourcit"));
    }

    #[test]
    fn imitations() {
        for h in ["0range-money.xyz", "whatsapp-gold.info", "secure.paypal.com.login.xyz", "mtnmomo.online", "dhl-suivi.top", "my-whatsappweb.net", "paypa1.com"] {
            assert!(imitated(h).is_some(), "{h}");
        }
        for h in ["www.orange.cm", "web.whatsapp.com", "arrangement.fr", "orangerie.fr", "momondo.com", "pineapple.com", "camelia.org", "hamtnet.org", "e.org"] {
            assert_eq!(imitated(h), None, "{h}");
        }
    }

    #[test]
    fn strange_text_does_not_break() {
        for t in ["", "://", "http://", "https://@", "http://..", "é://é.é", "http://a@b@c", "*#", "http://[::1]/", "https://xn--", "İ.com http://İ.com/İ"] {
            let _ = run(t);
        }
    }
}

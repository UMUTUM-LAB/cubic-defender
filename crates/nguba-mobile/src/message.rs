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

/// Noms surveillés à l'ouverture d'un site : banques, opérateurs, transferts et grands services.
const WATCHED: &[(&str, &str)] = &[
    ("orange", "Orange"), ("mtn", "MTN"), ("mtnmomo", "MTN Mobile Money"), ("camtel", "Camtel"), ("nexttel", "Nexttel"), ("airtel", "Airtel"), ("moov", "Moov"),
    ("ecobank", "Ecobank"), ("afriland", "Afriland First Bank"), ("afrilandfirst", "Afriland First Bank"), ("bicec", "BICEC"), ("uba", "UBA"), ("bgfi", "BGFIBank"),
    ("societegenerale", "Société Générale"), ("scbcameroun", "SCB Cameroun"), ("attijariwafa", "Attijariwafa bank"), ("cca", "CCA-Bank"), ("expressunion", "Express Union"), ("campost", "Campost"),
    ("creditagricole", "Crédit Agricole"), ("bnpparibas", "BNP Paribas"), ("labanquepostale", "La Banque Postale"), ("caissedepargne", "Caisse d'Épargne"), ("boursorama", "Boursorama"),
    ("westernunion", "Western Union"), ("moneygram", "MoneyGram"), ("paypal", "PayPal"), ("binance", "Binance"), ("whatsapp", "WhatsApp"), ("facebook", "Facebook"), ("telegram", "Telegram"),
    ("instagram", "Instagram"), ("tiktok", "TikTok"), ("google", "Google"), ("gmail", "Gmail"), ("apple", "Apple"), ("icloud", "iCloud"), ("microsoft", "Microsoft"), ("amazon", "Amazon"),
    ("netflix", "Netflix"), ("dhl", "DHL"), ("chronopost", "Chronopost"), ("colissimo", "Colissimo"), ("laposte", "La Poste"), ("ameli", "l'Assurance maladie"),
];

/// Suites normales d'un nom de marque : « orangemoney », « mtn-mobile ».
const TAIL: &[&str] = &["money", "bank", "banque", "pay", "momo", "mobile", "cameroun", "cameroon", "cm"];

/// Mots des pièges. Ceux que les vraies marques emploient (« support », « mobile »…) n'y sont pas.
const BAIT: &[&str] = &["login", "secure", "secur", "securite", "promo", "gift", "bonus", "cadeau", "cadeaux", "compte", "verify", "verif", "verification", "suivi", "colis", "gain", "gains", "gagner", "win", "free", "gratuit", "confirm", "confirmation", "update", "code", "connexion", "activation", "recharge", "remboursement", "signin", "livraison", "tombola"];

/// Vrais sites qui ressemblent à des pièges (relevés parmi le million de sites les plus visités).
const REAL: &[&str] = &["googlecode.com", "netflix-code.com", "orange-money.com"];

/// Marque imitée par le nom de ce site, assez nettement pour bloquer avant l'ouverture :
/// une marque et un mot de piège (« orange-money-cadeau »), ou des lettres déguisées (« paypa1 »).
pub fn fake(host: &str) -> Option<&'static str> {
    if BRANDS.iter().any(|b| b.2.iter().any(|d| is_or_under(host, d))) || REAL.iter().any(|d| is_or_under(host, d)) {
        return None;
    }
    let l: Vec<&str> = host.split('.').collect();
    // « site.co.cm » : le nom choisi par le propriétaire est avant « co ».
    let back = if l.len() > 2 && l[l.len() - 1].len() == 2 && ["co", "com", "org", "net", "gov", "gouv", "ac", "edu"].contains(&l[l.len() - 2]) { 3 } else { 2 };
    let name = l.get(l.len().checked_sub(back)?)?;
    let words: Vec<&str> = name.split(['-', '_']).filter(|w| !w.is_empty()).collect();
    let is = |w: &str, k: &str| w.strip_prefix(k).is_some_and(|r| r.is_empty() || TAIL.contains(&r));
    WATCHED.iter().find(|(k, _)| {
        words.iter().enumerate().any(|(i, w)| {
            let p = plain_letters(w);
            let disguised = p != **w && is(&p, k);
            let bait_beside = (is(w, k) || is(&p, k)) && words.iter().enumerate().any(|(j, x)| j != i && BAIT.contains(x));
            // Collé, un nom court se trouve par hasard dans d'autres mots.
            let glued = k.len() >= 5 && BAIT.iter().any(|b| w.strip_suffix(b).is_some_and(|r| is(r, k)) || w.strip_prefix(b).is_some_and(|r| is(r, k)));
            disguised && k.len() >= 5 || bait_beside || glued
        })
    }).map(|w| w.1)
}

/// Tournures d'arnaque : tous les mots d'un groupe séparés par « + » doivent être là.
const PHRASES: &[(&[&str], &str, &str)] = &[
    (&["envoyez+code", "envoie+code", "envoyer+code", "communiquez+code", "donnez+code", "donne+code", "code+par erreur", "share+code", "send+code", "transmettre+code"], "danger", "Il vous demande un code reçu. Ne le donnez à personne : il sert à voler votre compte."),
    (&["code secret", "code pin", "votre pin", "mot de passe", "your pin", "your password", "pin code", "secret code", "card number", "numéro de carte", "cvv"], "attention", "Il parle de code secret ou de mot de passe. Votre banque et votre opérateur ne le demandent jamais par message."),
    (&["renvoyez+erreur", "renvoyer+erreur", "retourner+erreur", "rembourser+erreur", "remboursez+erreur", "envoyé par erreur", "transfert par erreur", "sent by mistake", "sent+money+mistake", "sent+to you by error", "refund+mistake", "send it back+mistake", "sent in error"], "attention", "Le faux dépôt « envoyé par erreur » est une arnaque courante. Vérifiez votre solde vous-même avant de renvoyer quoi que ce soit."),
    (&["vous avez gagné", "avez été sélectionné", "félicitations+gagn", "félicitation+gagn", "you have won", "you won", "tirage+gagn", "loterie", "congratulations+won", "lottery", "winner+prize", "claim your prize", "claim your reward", "been selected+prize"], "attention", "Il annonce un gain. On ne gagne pas à un jeu auquel on n'a pas joué."),
    (&["compte+suspendu", "compte+bloqué", "compte+désactivé", "sera suspendu", "sera bloqué", "account+suspended", "account+locked", "account+blocked", "account+restricted", "account+deactivated", "will be blocked", "final notice", "final warning", "within 24 hours", "act now", "dernier avertissement", "sous 24h", "dans les 24"], "attention", "Il vous presse ou vous menace pour que vous agissiez sans réfléchir."),
    (&["colis+frais", "colis+payer", "colis+livraison+confirm", "colis+attente", "colis+adresse", "parcel+fee", "package+fee", "parcel+pay", "package+pay", "parcel+held", "package+held", "parcel+confirm+address", "package+confirm+address", "delivery+unpaid", "customs fee"], "attention", "Il parle d'un colis à débloquer, un prétexte très utilisé."),
    (&["investi+gain", "investi+jour", "doublez votre", "revenu+par jour", "gagnez+par jour", "gagner+par jour", "crypto+profit", "crypto+gain", "double your money", "invest+daily", "invest+guaranteed", "earn+per day", "earn+daily", "earn+a day"], "attention", "Il promet un gain rapide, la méthode des faux placements."),
];

/// Minuscules sans accents : beaucoup de SMS sont écrits sans accents.
fn fold(s: &str) -> String {
    s.to_lowercase().chars().map(|c| match c {
        '’' => '\'', 'à' | 'â' | 'ä' => 'a', 'é' | 'è' | 'ê' | 'ë' => 'e', 'î' | 'ï' => 'i', 'ô' | 'ö' => 'o', 'ù' | 'û' | 'ü' => 'u', 'ç' => 'c', c => c,
    }).collect()
}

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
        if let Some(b) = fake(h) {
            add("danger", format!("{h} imite {b} : ce n'est pas une adresse connue de {b}."));
        } else if let Some(b) = imitated(h) {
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
    let low = fold(&text);
    // Un vrai service rappelle de NE PAS donner son code.
    let warning = ["ne partagez", "ne communiquez", "ne donnez", "ne divulguez", "ne transmettez", "ne l'envoyez", "ne le donnez", "ne le partagez", "ne le communiquez", "do not share", "don't share", "never share", "do not give", "never give"].iter().any(|w| low.contains(w));
    for (groups, level, why) in PHRASES {
        let found = groups.iter().any(|g| g.split('+').all(|w| low.contains(&fold(w))));
        if found && !(warning && links.is_empty() && why.contains("code")) {
            add(level, why.to_string());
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
        assert_eq!(level("Orange Money : gagnez vite sur http://orange-money-promo.xyz"), "danger");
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
    fn fakes_blocked_before_opening() {
        for h in ["orange-money-cadeau.com", "www.mtn-promo.xyz", "orangemoneygain.info", "paypa1.com", "0range-money.com", "ecobank-verification.co.cm", "login-whatsapp.top", "suivi-dhl.site", "bicec-connexion.net"] {
            assert!(fake(h).is_some(), "{h}");
        }
        for h in ["orange.cm", "www.orange-money.com", "orangemoney.cm", "mtn-mobile.cm", "ecobank.com", "apple-dns.net", "googlevideo.com", "amazon-adsystem.com", "orange-county.gov", "cuba-win.com", "example.com", "com", "", ".", "a..b", "free.fr", "wave-code.org"] {
            assert_eq!(fake(h), None, "{h}");
        }
    }

    /// Fausses alertes sur les sites les plus visités : `TOP1M=top-1m.csv cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn popular_sites_are_not_called_fake() {
        let l = std::fs::read_to_string(std::env::var("TOP1M").unwrap()).unwrap();
        let f: Vec<&str> = l.lines().filter_map(|l| l.trim().split_once(',')).map(|x| x.1).filter(|h| fake(h).is_some()).collect();
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn strange_text_does_not_break() {
        for t in ["", "://", "http://", "https://@", "http://..", "é://é.é", "http://a@b@c", "*#", "http://[::1]/", "https://xn--", "İ.com http://İ.com/İ"] {
            let _ = run(t);
        }
    }
}

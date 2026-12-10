//! Analyse des noms de domaine demandés par l'ordinateur (cache DNS de
//! Windows) : noms générés par algorithme (DGA), tunnels DNS, services de
//! DNS dynamique. Aucun nom n'est envoyé en ligne : tout est calculé ici.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Ce qu'on retient d'un nom de domaine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DomainInfo {
    pub name: String,
    /// Domaine « enregistré » (ex. `exemple.co.uk`).
    pub parent: String,
    /// Probabilité (0-100) que le nom soit fabriqué par un programme.
    pub dga: u8,
    /// Hébergé chez un fournisseur de DNS dynamique.
    pub dyndns: bool,
    /// Libellé anormalement long (données cachées dans le nom).
    pub long_label: bool,
}

/// Suffixes de deuxième niveau courants (pour trouver le domaine enregistré).
const SECOND_LEVEL: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp", "co.za", "com.br", "com.cn", "com.tw",
    "com.mx", "com.tr", "co.in", "co.kr", "com.sg", "com.hk", "com.ng", "co.ke", "com.gh", "co.cm", "gouv.fr", "asso.fr", "gouv.ci", "gov.cm",
];

/// Fournisseurs de DNS dynamique : légitimes, mais très utilisés par les
/// logiciels malveillants pour changer d'adresse sans changer de nom.
const DYNDNS: &[&str] = &[
    "duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "no-ip.info", "noip.me", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "serveftp.com",
    "servebeer.com", "myftp.biz", "myftp.org", "redirectme.net", "dynu.net", "dynu.com", "freedns.afraid.org", "mooo.com", "chickenkiller.com",
    "dyndns.org", "dyndns.biz", "dynalias.com", "homeip.net", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net",
    "portmap.io", "portmap.host", "dnsabc.com", "3utilities.com", "bounceme.net", "gotdns.ch", "ddnsking.com", "kozow.com", "ooguy.com",
];

/// Domaines très courants dont les sous-domaines aléatoires sont normaux
/// (réseaux de diffusion, nuages publics, télémétrie).
const NOISY_PARENTS: &[&str] = &[
    "amazonaws.com", "cloudfront.net", "akamaiedge.net", "akamai.net", "akadns.net", "edgekey.net", "edgesuite.net", "azureedge.net",
    "azure.com", "windows.net", "trafficmanager.net", "msedge.net", "microsoft.com", "office.com", "office.net", "live.com", "skype.com",
    "googleapis.com", "googlevideo.com", "gvt1.com", "gvt2.com", "1e100.net", "googleusercontent.com", "google.com", "doubleclick.net",
    "fbcdn.net", "facebook.com", "whatsapp.net", "cdninstagram.com", "apple.com", "icloud.com", "cloudflare.com", "cloudflare.net",
    "fastly.net", "llnwd.net", "steamcontent.com", "steamserver.net", "spotify.com", "scdn.co", "nflxvideo.net", "mozilla.org",
    "mozilla.net", "digicert.com", "sophosxl.net", "mcafee.com", "avast.com", "kaspersky.com", "trendmicro.com", "eset.com", "arpa",
];

pub fn parent(name: &str) -> String {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last2 = labels[labels.len() - 2..].join(".");
    if SECOND_LEVEL.contains(&last2.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        last2
    }
}

fn ends_with_domain(name: &str, suffix: &str) -> bool {
    name == suffix || name.ends_with(&format!(".{suffix}"))
}

pub fn is_dyndns(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    DYNDNS.iter().any(|d| ends_with_domain(&n, d) && n != *d)
}

pub fn is_noisy(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    NOISY_PARENTS.iter().any(|d| ends_with_domain(&n, d))
}

/// Entropie de Shannon (bits par caractère).
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Paires de lettres fréquentes en anglais et en français : un nom humain en
/// contient beaucoup, un nom tiré au hasard très peu.
const COMMON_BIGRAMS: &[&str] = &[
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng",
    "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec", "pr", "no", "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut",
    "ss", "so", "rs", "un", "lo", "wa", "ge", "ie", "wh", "ee", "wi", "em", "ad", "ol", "rt", "po", "we", "na", "ul", "ni", "ts", "mo", "ow", "pa",
    "im", "mi", "ai", "sh", "ir", "su", "id", "os", "iv", "ia", "am", "fi", "ci", "vi", "pl", "ig", "tu", "ev", "ld", "ry", "mp", "fe", "bl", "ab",
    "gh", "ty", "op", "wo", "sa", "ay", "ex", "ke", "fr", "oo", "av", "ag", "if", "ap", "gr", "od", "bo", "sp", "rd", "do", "uc", "bu", "ei", "ov",
    "by", "rm", "ep", "tt", "oc", "fa", "ef", "cu", "rn", "sc", "gi", "da", "yo", "cr", "cl", "du", "ga", "qu", "ue", "ff", "ba", "ey", "ls", "va",
    "um", "pp", "ua", "up", "lu", "go", "ht", "ru", "ug", "ds", "lt", "pi", "rc", "rr", "eg", "au", "ck", "ew", "mu", "br", "bi", "pt", "ak", "pu",
];

/// Probabilité (0-100) qu'un libellé soit généré par un algorithme.
pub fn dga_score(name: &str) -> u8 {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if is_noisy(&n) || n.ends_with(".local") || n.ends_with(".lan") || n.ends_with(".home") || !n.contains('.') {
        return 0;
    }
    let p = parent(&n);
    // On juge le libellé principal (le nom acheté, sans l'extension).
    let label = p.split('.').next().unwrap_or("");
    let letters: String = label.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if letters.len() < 8 {
        return 0;
    }
    let len = letters.len() as f64;
    let digits = letters.chars().filter(|c| c.is_ascii_digit()).count() as f64;
    let vowels = letters.chars().filter(|c| "aeiouy".contains(*c)).count() as f64;
    let alpha: Vec<char> = letters.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    let pairs = alpha.windows(2).count().max(1) as f64;
    let common = alpha.windows(2).filter(|w| COMMON_BIGRAMS.contains(&format!("{}{}", w[0], w[1]).as_str())).count() as f64;
    let mut max_cons = 0;
    let mut run = 0;
    for c in &alpha {
        if "aeiouy".contains(*c) {
            run = 0;
        } else {
            run += 1;
            max_cons = max_cons.max(run);
        }
    }
    let mut score = 0.0;
    let e = entropy(&letters);
    score += ((e - 2.8) * 30.0).clamp(0.0, 30.0);
    score += ((0.45 - common / pairs) * 90.0).clamp(0.0, 30.0);
    let vr = vowels / len;
    if vr < 0.25 {
        score += 15.0;
    }
    if max_cons >= 5 {
        score += 10.0;
    }
    let dr = digits / len;
    if dr > 0.15 && dr < 0.9 {
        score += 15.0;
    }
    if len >= 16.0 {
        score += 10.0;
    }
    score.clamp(0.0, 100.0) as u8
}

pub fn analyze(name: &str) -> DomainInfo {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let long_label = !is_noisy(&n) && n.split('.').any(|l| l.len() >= 40);
    DomainInfo { parent: parent(&n), dga: dga_score(&n), dyndns: is_dyndns(&n), long_label, name: n }
}

/// Suivi des sous-domaines distincts par domaine parent : beaucoup de
/// sous-domaines longs et uniques = données cachées dans des requêtes DNS
/// (tunnel DNS).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelWatch {
    /// parent -> (sous-domaines vus, date du premier)
    pub parents: BTreeMap<String, (BTreeSet<String>, u64)>,
}

/// Nombre de sous-domaines longs et distincts sur 10 minutes au-delà duquel
/// on soupçonne un tunnel.
pub const TUNNEL_THRESHOLD: usize = 25;

impl TunnelWatch {
    /// Retient `name` ; renvoie le parent et le nombre de sous-domaines s'il
    /// dépasse le seuil.
    pub fn observe(&mut self, name: &str, now: u64) -> Option<(String, usize)> {
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        if is_noisy(&n) {
            return None;
        }
        let p = parent(&n);
        let sub = n.strip_suffix(&p).unwrap_or("").trim_end_matches('.');
        if sub.len() < 20 {
            return None;
        }
        self.parents.retain(|_, (_, t)| now.saturating_sub(*t) < 600);
        let e = self.parents.entry(p.clone()).or_insert_with(|| (BTreeSet::new(), now));
        if e.0.len() < 500 {
            e.0.insert(sub.to_string());
        }
        let n = e.0.len();
        (n >= TUNNEL_THRESHOLD).then_some((p, n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents() {
        assert_eq!(parent("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(parent("a.b.exemple.com."), "exemple.com");
        assert_eq!(parent("localhost"), "localhost");
    }

    #[test]
    fn human_names_are_not_dga() {
        for n in ["www.wikipedia.org", "mail.orange.fr", "www.lemonde.fr", "github.com", "login.microsoftonline.com", "www.jumia.com.ng", "www.amazon.fr",
            "www.thetimesnewspaper.co.uk", "cameroon-tribune.cm", "stackoverflow.com", "documentation.ubuntu.com", "www.bankofafrica.net"] {
            assert!(dga_score(n) < 50, "{n} : {}", dga_score(n));
        }
    }

    #[test]
    fn random_names_are_dga() {
        for n in ["xkqzjvbwpt.com", "q8f7d6s5a4z3x2.net", "kjhgfdsqwrtzx.info", "a1b2c3d4e5f6g7h8.ru", "zxcvbnmqwrtplk.biz", "vtqzhxwpldkr.top"] {
            assert!(dga_score(n) >= 50, "{n} : {}", dga_score(n));
        }
        assert_eq!(dga_score("d3k4f9s0q2z8.cloudfront.net"), 0, "sous-domaines aléatoires normaux des CDN");
    }

    #[test]
    fn dyndns() {
        assert!(is_dyndns("monpc.duckdns.org"));
        assert!(!is_dyndns("duckdns.org"));
        assert!(!is_dyndns("www.google.com"));
    }

    #[test]
    fn tunnel() {
        let mut t = TunnelWatch::default();
        let mut hit = None;
        for i in 0..30 {
            hit = t.observe(&format!("{:x}aa0011223344556677{i}.exfil.example.com", i * 7919), 100 + i);
        }
        assert_eq!(hit.unwrap().0, "example.com");
        let mut t = TunnelWatch::default();
        assert!(t.observe("www.example.com", 1).is_none());
    }
}

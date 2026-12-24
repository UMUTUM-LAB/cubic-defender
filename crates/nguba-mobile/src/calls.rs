//! Filtrage des appels : décide si un appel venu d'un numéro absent des
//! contacts doit être refusé. Android ne demande jamais pour un contact.

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Rules {
    /// Refuser tous les numéros absents des contacts.
    pub unknown: bool,
    /// Refuser les numéros masqués.
    pub hidden: bool,
    /// Refuser les numéros d'un autre pays.
    pub foreign: bool,
    pub blocked: Vec<String>,
    pub prefixes: Vec<String>,
    /// Toujours acceptés, avant toute autre règle.
    pub allowed: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Call {
    /// Vide : numéro masqué.
    pub number: String,
    /// Pays de la carte SIM (« cm »), vide s'il est inconnu.
    pub country: String,
    pub rules: Rules,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Verdict {
    pub block: bool,
    pub why: &'static str,
}

/// Indicatifs utiles pour comparer « 677… » et « +237 677… ».
const CODES: &[(&str, &str)] = &[
    ("cm", "237"), ("ga", "241"), ("cg", "242"), ("cd", "243"), ("cf", "236"), ("td", "235"), ("gq", "240"), ("ng", "234"), ("sn", "221"), ("ci", "225"), ("ml", "223"),
    ("bf", "226"), ("ne", "227"), ("tg", "228"), ("bj", "229"), ("gn", "224"), ("gh", "233"), ("mr", "222"), ("ma", "212"), ("dz", "213"), ("tn", "216"), ("eg", "20"),
    ("rw", "250"), ("bi", "257"), ("ke", "254"), ("ug", "256"), ("tz", "255"), ("et", "251"), ("za", "27"), ("mg", "261"), ("ao", "244"), ("mz", "258"), ("zm", "260"),
    ("fr", "33"), ("be", "32"), ("ch", "41"), ("de", "49"), ("it", "39"), ("es", "34"), ("pt", "351"), ("gb", "44"), ("us", "1"), ("ca", "1"), ("tr", "90"), ("ae", "971"), ("cn", "86"), ("in", "91"),
];

fn code(country: &str) -> Option<&'static str> {
    CODES.iter().find(|c| c.0.eq_ignore_ascii_case(country)).map(|c| c.1)
}

/// Numéro comparable : chiffres seuls, avec l'indicatif du pays quand il est connu.
pub fn normalize(number: &str, country: &str) -> String {
    let plus = number.trim_start().starts_with('+');
    let d: String = number.chars().filter(char::is_ascii_digit).collect();
    if plus {
        return d;
    }
    if let Some(r) = d.strip_prefix("00") {
        return r.into();
    }
    // Numéro court (service, urgence) : il n'a pas d'indicatif.
    match code(country) {
        Some(c) if d.len() >= 7 => {
            if d.starts_with(c) && d.len() >= c.len() + 8 {
                return d;
            }
            // En Italie, le zéro fait partie du numéro.
            let n = if c == "39" { &d[..] } else { d.strip_prefix('0').unwrap_or(&d) };
            format!("{c}{n}")
        }
        _ => d,
    }
}

pub fn decide(c: &Call) -> Verdict {
    let block = |why| Verdict { block: true, why };
    let pass = Verdict { block: false, why: "" };
    let r = &c.rules;
    let n = normalize(&c.number, &c.country);
    if n.is_empty() {
        return if r.hidden || r.unknown { block("Numéro masqué") } else { pass };
    }
    let same = |l: &[String]| l.iter().any(|x| normalize(x, &c.country) == n);
    if same(&r.allowed) {
        return pass;
    }
    if same(&r.blocked) {
        return block("Dans votre liste noire");
    }
    if r.prefixes.iter().any(|p| {
        let (p, country) = (p.trim(), code(&c.country));
        let d: String = p.chars().filter(char::is_ascii_digit).collect();
        if d.is_empty() {
            false
        } else if p.starts_with('+') {
            n.starts_with(&d)
        } else if let Some(d) = d.strip_prefix("00") {
            !d.is_empty() && n.starts_with(d)
        } else {
            // Sans « + », c'est un début de numéro du pays.
            country.map_or(n.starts_with(&d), |c| n.strip_prefix(c).is_some_and(|m| m.starts_with(d.strip_prefix('0').unwrap_or(&d))))
        }
    }) {
        return block("Début de numéro bloqué");
    }
    // Secours, opérateur, banque : un numéro court n'est refusé que s'il est dans la liste noire.
    if n.len() < 7 {
        return pass;
    }
    if r.unknown {
        return block("Absent de vos contacts");
    }
    if r.foreign && code(&c.country).is_some_and(|k| !n.starts_with(k)) {
        return block("Numéro d'un autre pays");
    }
    pass
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(number: &str, rules: Rules) -> bool {
        decide(&Call { number: number.into(), country: "cm".into(), rules }).block
    }
    fn l(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn same_number_in_every_writing() {
        for n in ["677001122", "+237 677 00 11 22", "00237677001122", "237677001122", "677-00-11-22"] {
            assert_eq!(normalize(n, "cm"), "237677001122", "{n}");
            assert!(d(n, Rules { blocked: l(&["+237677001122"]), ..Default::default() }));
        }
        assert_eq!(normalize("06 12 34 56 78", "fr"), "33612345678");
        assert_eq!(normalize("117", "cm"), "117");
        assert_eq!(normalize("677001122", ""), "677001122");
    }

    #[test]
    fn nothing_is_blocked_without_a_rule() {
        for n in ["677001122", "+33612345678", "", "117"] {
            assert!(!d(n, Rules::default()), "{n}");
        }
    }

    #[test]
    fn each_rule() {
        let unknown = || Rules { unknown: true, allowed: l(&["699000000"]), ..Default::default() };
        assert!(d("677001122", unknown()) && d("", unknown()));
        assert!(!d("+237699000000", unknown()) && !d("117", unknown()));
        let foreign = || Rules { foreign: true, ..Default::default() };
        assert!(d("+2348031234567", foreign()) && !d("677001122", foreign()) && !d("", foreign()));
        assert!(d("", Rules { hidden: true, ..Default::default() }));
        let p = || Rules { prefixes: l(&["+234", "0081", "65"]), ..Default::default() };
        assert!(d("+2348031234567", p()) && d("+81312345678", p()) && d("650112233", p()));
        assert!(!d("677001122", p()) && !d("+33650112233", p()));
        assert!(!d("677001122", Rules { prefixes: l(&["", "+", "00", " "]), ..Default::default() }));
        // La liste blanche l'emporte sur la liste noire.
        assert!(!d("677001122", Rules { blocked: l(&["677001122"]), allowed: l(&["677001122"]), ..Default::default() }));
    }
}

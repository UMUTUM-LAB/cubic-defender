//! Estimation du système d'un appareil, sans paquets forgés :
//! TTL de la réponse au ping (64 = Linux/Unix/macOS/Android, 128 = Windows,
//! 255 = équipement réseau) + services observés.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct OsGuess {
    /// Ex. « Windows », « Linux / Unix », « Imprimante ».
    pub family: String,
    /// `faible`, `moyenne` ou `élevée`.
    pub confidence: &'static str,
    pub reasons: Vec<String>,
}

/// TTL initial probable (le TTL reçu a perdu 1 par routeur traversé).
pub fn initial_ttl(ttl: u8) -> u8 {
    match ttl {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

/// `tcp` : ports TCP ouverts ; `hints` : textes des services (produit, extra...).
pub fn guess(ttl: Option<u8>, tcp: &[u16], udp_open: &[u16], hints: &[String]) -> Option<OsGuess> {
    let mut score: std::collections::BTreeMap<&str, (i32, Vec<String>)> = Default::default();
    let mut add = |fam: &'static str, pts: i32, why: String| {
        let e = score.entry(fam).or_default();
        e.0 += pts;
        e.1.push(why);
    };
    if let Some(t) = ttl {
        match initial_ttl(t) {
            64 => add("Linux / Unix / macOS / Android", 3, format!("TTL {t} (valeur initiale 64)")),
            128 => add("Windows", 3, format!("TTL {t} (valeur initiale 128)")),
            _ => add("Équipement réseau (routeur, switch…)", 3, format!("TTL {t} (valeur initiale 255)")),
        }
    }
    let has = |p: u16| tcp.contains(&p);
    if has(135) || has(445) || has(3389) || has(5985) {
        add("Windows", 3, "services Windows (RPC, partage, bureau à distance)".into());
    }
    if udp_open.contains(&137) && !has(22) {
        add("Windows", 1, "NetBIOS".into());
    }
    if has(62078) {
        add("iPhone / iPad (iOS)", 6, "service Apple de synchronisation (62078)".into());
    }
    if has(548) || (has(5000) && has(7000)) {
        add("macOS", 4, "services Apple (AFP / AirPlay)".into());
    }
    if has(9100) || has(631) || has(515) {
        add("Imprimante", 5, "ports d'impression".into());
    }
    if has(554) {
        add("Caméra / enregistreur vidéo", 4, "flux vidéo RTSP".into());
    }
    if has(5555) {
        add("Android", 4, "débogage Android (ADB)".into());
    }
    for h in hints {
        let l = h.to_ascii_lowercase();
        if l.contains("windows") || l.contains("microsoft") {
            add("Windows", 2, h.clone());
        } else if ["ubuntu", "debian", "centos", "red hat", "fedora", "raspbian", "linux"].iter().any(|k| l.contains(k)) {
            add("Linux / Unix / macOS / Android", 3, h.clone());
        } else if l.contains("freebsd") {
            add("Linux / Unix / macOS / Android", 2, h.clone());
        } else if ["routeros", "mikrotik", "cisco", "fortinet", "ubiquiti", "openwrt"].iter().any(|k| l.contains(k)) {
            add("Équipement réseau (routeur, switch…)", 4, h.clone());
        }
    }
    let (fam, (pts, reasons)) = score.into_iter().max_by_key(|(_, (p, _))| *p)?;
    let confidence = match pts {
        0..=3 => "faible",
        4..=5 => "moyenne",
        _ => "élevée",
    };
    // Un TTL 64 avec un indice Linux précis : on affine le libellé.
    let family = if fam.starts_with("Linux") && reasons.iter().any(|r| r.to_ascii_lowercase().contains("ubuntu") || r.to_ascii_lowercase().contains("debian")) {
        "Linux".to_string()
    } else {
        fam.to_string()
    };
    Some(OsGuess { family, confidence, reasons })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guesses() {
        let g = guess(Some(128), &[135, 445], &[], &[]).unwrap();
        assert_eq!((g.family.as_str(), g.confidence), ("Windows", "élevée"));
        let g = guess(Some(63), &[22], &[], &["système : Ubuntu".into()]).unwrap();
        assert_eq!(g.family, "Linux");
        let g = guess(Some(64), &[62078], &[], &[]).unwrap();
        assert_eq!(g.family, "iPhone / iPad (iOS)");
        let g = guess(Some(254), &[], &[], &[]).unwrap();
        assert_eq!(g.confidence, "faible");
        assert!(guess(None, &[], &[], &[]).is_none());
        assert_eq!(initial_ttl(117), 128);
    }
}

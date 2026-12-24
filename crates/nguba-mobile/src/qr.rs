//! Lecture d'un QR code dans une image en niveaux de gris, et avis sur son contenu.

use crate::message::{self, MessageReport, Reason};
use crate::{indicators::Indicators, sites::Sites};
use serde::Serialize;

/// Texte du premier QR code lisible. `stride` : octets par ligne.
pub fn read(luma: &[u8], width: usize, height: usize, stride: usize) -> Option<String> {
    let need = stride.checked_mul(height.checked_sub(1)?)?.checked_add(width)?;
    if width == 0 || width > stride || width > 8192 || height > 8192 || luma.len() < need {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * stride + x]);
    img.detect_grids().into_iter().find_map(|g| g.decode().ok().map(|(_, t)| t))
}

#[derive(Debug, Serialize)]
pub struct QrReport {
    pub text: String,
    /// `site`, `wifi`, `appel` ou `texte`.
    pub kind: &'static str,
    /// Adresse à ouvrir si l'utilisateur le décide.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open: Option<String>,
    #[serde(flatten)]
    pub report: MessageReport,
}

/// Valeur d'un champ `T:…;` d'un QR code Wi-Fi (`\` protège le caractère suivant).
fn field(text: &str, key: &str) -> Option<String> {
    let mut parts = vec![String::new()];
    let mut it = text.get(5..)?.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => parts.last_mut()?.extend(it.next()),
            ';' => parts.push(String::new()),
            c => parts.last_mut()?.push(c),
        }
    }
    parts.iter().find_map(|p| p.strip_prefix(key).and_then(|p| p.strip_prefix(':')).map(String::from))
}

pub fn check(text: &str, sites: &Sites, known: &Indicators) -> QrReport {
    let text: String = text.chars().take(5000).collect();
    let low = text.trim().to_lowercase();
    let mut report = message::check(&text, sites, known);
    let mut kind = "texte";
    let mut open = None;
    let mut why: Option<(&'static str, String)> = None;
    if low.starts_with("wifi:") {
        kind = "wifi";
        let name = field(text.trim(), "S").unwrap_or_default();
        // Un nom de réseau n'est pas un lien.
        report = message::check("", sites, known);
        why = Some(match field(text.trim(), "T").unwrap_or_default().to_lowercase().as_str() {
            "" | "nopass" => ("attention", format!("Il relie le téléphone au Wi-Fi « {name} », sans mot de passe : une personne proche peut voir quels sites vous visitez.")),
            "wep" => ("attention", format!("Il relie le téléphone au Wi-Fi « {name} », très mal protégé (WEP).")),
            _ => ("info", format!("Il relie le téléphone au Wi-Fi « {name} ». Acceptez seulement si vous savez à qui est ce réseau.")),
        });
    } else if low.starts_with("tel:") {
        kind = "appel";
        why = Some(if low.contains(['*', '#']) || low.contains("%23") {
            ("danger", "Il compose un code à votre place. Un tel code peut envoyer de l'argent ou renvoyer vos appels.".into())
        } else {
            ("info", "Il compose un numéro. Vérifiez qu'il n'est pas surtaxé.".into())
        });
    } else if low.starts_with("sms") || low.starts_with("mms") {
        kind = "appel";
        why = Some(("attention", "Il prépare un SMS à envoyer, peut-être surtaxé ou destiné à voler un compte.".into()));
    } else if low.starts_with("https://") || low.starts_with("http://") {
        kind = "site";
        open = Some(text.trim().to_string());
    } else if ["bitcoin:", "ethereum:", "tron:", "litecoin:"].iter().any(|p| low.starts_with(p)) {
        why = Some(("attention", "Il prépare un paiement en cryptomonnaie, impossible à annuler.".into()));
    } else if low.starts_with("intent:") || low.starts_with("market:") {
        why = Some(("attention", "Il ouvre directement une application ou le Play Store.".into()));
    }
    if let Some((level, text)) = why {
        report = report.with(Reason { level, text });
    }
    // Conseils adaptés : il n'y a ni expéditeur ni message à supprimer.
    let (title, advice) = match report.level {
        "danger" => ("QR code dangereux", "Ne l'ouvrez pas. S'il est collé dans un lieu public ou sur une facture, prévenez le responsable : les escrocs recouvrent les vrais codes."),
        "attention" => ("Méfiez-vous de ce QR code", "Demandez à qui vous l'a donné ce qu'il doit ouvrir, et vérifiez qu'il n'est pas collé par-dessus un autre."),
        _ => ("Rien de suspect trouvé", "Cela ne prouve pas que le code est sûr. Lisez l'adresse avant d'ouvrir."),
    };
    (report.title, report.advice) = (title, advice);
    if report.level == "danger" {
        open = None;
    }
    QrReport { text, kind, open, report }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// QR code « https://example.com/nguba » (version 2), fabriqué avec un autre outil.
    const MODULES: &str = include_str!("../tests/qr-exemple.txt");

    fn image(scale: usize, border: usize) -> (Vec<u8>, usize) {
        let rows: Vec<&str> = MODULES.lines().collect();
        let n = (rows.len() + 2 * border) * scale;
        let mut v = vec![230u8; n * n];
        for (y, r) in rows.iter().enumerate() {
            for (x, _) in r.bytes().enumerate().filter(|(_, c)| *c == b'1') {
                for dy in 0..scale {
                    let a = ((y + border) * scale + dy) * n + (x + border) * scale;
                    v[a..a + scale].fill(20);
                }
            }
        }
        (v, n)
    }

    #[test]
    fn reads_a_code() {
        let (v, n) = image(6, 4);
        assert_eq!(read(&v, n, n, n).as_deref(), Some("https://example.com/nguba"));
        assert_eq!(read(&vec![200; 10_000], 100, 100, 100), None);
        assert_eq!(read(&[0; 10], 100, 100, 100), None);
        assert_eq!(read(&[], 0, 0, 0), None);
    }

    #[test]
    fn contents() {
        let (s, i) = (Sites::embedded(), Indicators::embedded());
        let c = |t: &str| check(t, &s, &i);
        let r = c("https://example.com/menu");
        assert_eq!((r.kind, r.report.level, r.open.as_deref()), ("site", "info", Some("https://example.com/menu")));
        let r = c("https://mon-espace-orange.info/x");
        assert_eq!((r.report.level, r.open), ("danger", None));
        let r = c(r"WIFI:T:WPA;S:Caf\;e.com;P:x;;");
        assert_eq!((r.kind, r.report.level), ("wifi", "info"));
        assert!(r.report.reasons[0].text.contains("Caf;e.com") && !r.report.reasons[0].text.contains("P:x"));
        assert_eq!(c("WIFI:S:Gratuit;;").report.level, "attention");
        assert_eq!(c("tel:*126*1*677%23").report.level, "danger");
        assert_eq!(c("tel:+237600000000").report.level, "info");
        assert_eq!(c("SMSTO:8000:OUI").report.level, "attention");
        assert_eq!(c("Table 12").report.level, "info");
        let _ = (c("wifi:"), c("WIFI:\\"), c("é"));
    }
}

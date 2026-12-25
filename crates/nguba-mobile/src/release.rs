//! Avis de nouvelle version : petit fichier signé par NGUBA, publié avec les
//! signatures. Rien n'est installé tout seul : l'utilisateur ouvre la page.

use nguba_engine::bundle;
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Release {
    pub version: String,
    /// Page de téléchargement.
    pub url: String,
    /// Nouveautés, en une ou deux phrases.
    #[serde(default)]
    pub notes: String,
}

/// Seule adresse acceptée, même dans un avis bien signé.
const HOME: &str = "https://github.com/UMUTUM-LAB/";

fn number(v: &str) -> Option<[u32; 3]> {
    let mut p = v.split('.').map(|x| x.parse().ok());
    let n = [p.next()??, p.next()??, p.next()??];
    p.next().is_none().then_some(n)
}

/// L'avis, s'il annonce une version plus récente que `current`.
pub fn newer(bytes: &[u8], sig: &str, current: &str) -> io::Result<Option<Release>> {
    bundle::verify_detached_with(bytes, sig, bundle::PUBLIC_KEY_HEX)?;
    parse(bytes, current)
}

fn parse(bytes: &[u8], current: &str) -> io::Result<Option<Release>> {
    let r: Release = serde_json::from_slice(bytes)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "avis de version illisible");
    let (new, own) = (number(&r.version).ok_or_else(bad)?, number(current).ok_or_else(bad)?);
    if !r.url.starts_with(HOME) {
        return Err(bad());
    }
    Ok((new > own).then_some(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_versions_from_our_page() {
        let f = |v: &str, u: &str| parse(format!(r#"{{"version":"{v}","url":"{u}"}}"#).as_bytes(), "0.30.0");
        let page = "https://github.com/UMUTUM-LAB/cubic-defender-updates";
        assert_eq!(f("0.30.1", page).unwrap().unwrap().version, "0.30.1");
        assert!(f("1.0.0", page).unwrap().is_some());
        assert!(f("0.30.0", page).unwrap().is_none());
        assert!(f("0.9.9", page).unwrap().is_none());
        assert!(f("0.31.0", "https://github.com/autre/x").is_err());
        assert!(f("0.31", page).is_err());
        assert!(newer(b"{}", &"00".repeat(64), "0.30.0").is_err());
    }
}

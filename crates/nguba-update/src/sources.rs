//! Mise à jour des bases communautaires (YARA Forge) : vérification légère de
//! la dernière version, téléchargement seulement si elle a changé, filtrage
//! par licence, compilation et essai anti-fausses alertes, puis installation.

use nguba_engine::sources::{self, SourceInfo};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Plus de 32 Mo : refusé (le paquet « core » pèse environ 2 Mo).
const MAX_ZIP: u64 = 32 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum SourceOutcome {
    UpToDate { id: String, tag: String },
    Installed { id: String, tag: String, kept: usize, total: usize },
    Disabled { id: String },
}

impl std::fmt::Display for SourceOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceOutcome::UpToDate { id, tag } => write!(f, "{id} : à jour (version {tag})."),
            SourceOutcome::Installed { id, tag, kept, total } => write!(f, "{id} : version {tag} installée, {kept} règles gardées sur {total} (licence, qualité, essai sur des programmes sains)."),
            SourceOutcome::Disabled { id } => write!(f, "{id} : désactivée."),
        }
    }
}

fn agent(redirects: u32) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .timeout(Duration::from_secs(300))
        .redirects(redirects)
        .build()
}

/// Numéro de la dernière version publiée, lu dans la redirection de l'adresse
/// « latest » (quelques centaines d'octets, sans télécharger le paquet).
pub fn latest_tag(info: &SourceInfo) -> Result<String, String> {
    let resp = match agent(0).get(info.latest_url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("{} injoignable : {e}", info.name)),
    };
    let loc = resp.header("location").ok_or_else(|| format!("{} : pas de redirection vers la dernière version (code {})", info.name, resp.status()))?;
    tag_from_location(loc).ok_or_else(|| format!("{} : adresse de version inattendue ({loc})", info.name))
}

fn tag_from_location(loc: &str) -> Option<String> {
    let t = match loc.rsplit_once("/tag/") {
        Some((_, t)) => t.trim_end_matches('/'),
        None => loc.split_once("/releases/download/")?.1.split('/').next()?,
    };
    (!t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))).then(|| t.to_string())
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    let resp = agent(5).get(url).call().map_err(|e| format!("téléchargement de {url} impossible : {e}"))?;
    let mut buf = Vec::new();
    resp.into_reader().take(MAX_ZIP + 1).read_to_end(&mut buf).map_err(|e| format!("lecture de {url} : {e}"))?;
    if buf.len() as u64 > MAX_ZIP {
        return Err(format!("{url} : fichier trop gros"));
    }
    Ok(buf)
}

/// Extrait un fichier d'une archive ZIP (méthodes « stocké » et « deflate »).
pub fn unzip_member(zip: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let u16le = |o: usize| zip.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32le = |o: usize| zip.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    // Fin du répertoire central.
    let eocd = (0..zip.len().saturating_sub(21)).rev().take(70_000).find(|&i| zip[i..].starts_with(b"PK\x05\x06")).ok_or("archive ZIP invalide")?;
    let count = u16le(eocd + 10).ok_or("archive ZIP invalide")?;
    let mut p = u32le(eocd + 16).ok_or("archive ZIP invalide")?;
    for _ in 0..count {
        if !zip.get(p..).is_some_and(|s| s.starts_with(b"PK\x01\x02")) {
            return Err("répertoire ZIP invalide".into());
        }
        let method = u16le(p + 10).ok_or("ZIP tronqué")?;
        let csize = u32le(p + 20).ok_or("ZIP tronqué")?;
        let usize_ = u32le(p + 24).ok_or("ZIP tronqué")?;
        let (nl, el, cl) = (u16le(p + 28).ok_or("ZIP tronqué")?, u16le(p + 30).ok_or("ZIP tronqué")?, u16le(p + 32).ok_or("ZIP tronqué")?);
        let local = u32le(p + 42).ok_or("ZIP tronqué")?;
        let fname = zip.get(p + 46..p + 46 + nl).ok_or("ZIP tronqué")?;
        if fname == name.as_bytes() {
            if usize_ as u64 > 256 * 1024 * 1024 {
                return Err("fichier trop gros dans l'archive".into());
            }
            let lnl = u16le(local + 26).ok_or("ZIP tronqué")?;
            let lel = u16le(local + 28).ok_or("ZIP tronqué")?;
            let start = local + 30 + lnl + lel;
            let data = zip.get(start..start + csize).ok_or("ZIP tronqué")?;
            return match method {
                0 => Ok(data.to_vec()),
                8 => {
                    let mut out = Vec::with_capacity(usize_);
                    flate2::read::DeflateDecoder::new(data).take(usize_ as u64 + 1).read_to_end(&mut out).map_err(|e| format!("décompression : {e}"))?;
                    Ok(out)
                }
                m => Err(format!("méthode de compression ZIP {m} non prise en charge")),
            };
        }
        p += 46 + nl + el + cl;
    }
    Err(format!("{name} absent de l'archive"))
}

/// Met à jour une base. `force` : retélécharge même si la version n'a pas changé.
pub fn update_one(info: &SourceInfo, data_dir: &Path, force: bool, clean_samples: &[PathBuf]) -> Result<SourceOutcome, String> {
    let prev = sources::load_state(data_dir, info.id);
    let now = now_secs();
    let fail = |e: String| {
        if let Some(mut st) = prev.clone() {
            st.checked_at = now;
            st.last_error = Some(e.clone());
            let _ = std::fs::write(sources::state_path(data_dir, info.id), serde_json::to_vec_pretty(&st).unwrap_or_default());
        }
        e
    };
    let tag = latest_tag(info).map_err(fail)?;
    let installed = sources::rules_path(data_dir, info.id).is_file();
    if let Some(p) = &prev {
        if p.tag == tag && p.filtered_by == env!("CARGO_PKG_VERSION") && installed && !force {
            let mut st = p.clone();
            st.checked_at = now;
            st.last_error = None;
            let _ = std::fs::write(sources::state_path(data_dir, info.id), serde_json::to_vec_pretty(&st).unwrap_or_default());
            return Ok(SourceOutcome::UpToDate { id: info.id.into(), tag });
        }
    }
    let zip = download(&info.download_url.replace("{tag}", &tag)).map_err(fail)?;
    let text = unzip_member(&zip, info.member).map_err(fail)?;
    let text = String::from_utf8_lossy(&text);
    let (rules, mut st) = sources::filter_forge(&text, clean_samples);
    if st.kept == 0 {
        return Err(fail(format!("{} : aucune règle utilisable dans la version {tag}", info.name)));
    }
    st.id = info.id.into();
    st.tag = tag.clone();
    st.filtered_by = env!("CARGO_PKG_VERSION").into();
    st.fetched_at = now;
    st.checked_at = now;
    st.download_bytes = zip.len() as u64;
    st.sha256 = nguba_engine::sha256_hex(rules.as_bytes());
    // Dernière vérification : l'ensemble (règles signées + base) doit compiler.
    let mut b = nguba_engine::bundle::best(data_dir);
    b.files.push(nguba_engine::bundle::RuleFile { path: format!("sources/{}.yar", info.id), source: rules.clone() });
    nguba_engine::Engine::from_bundle(&b, None).map_err(|e| fail(format!("{} : règles refusées par le moteur : {e}", info.name)))?;
    sources::install(data_dir, info.id, &rules, &st).map_err(|e| fail(format!("enregistrement de {} : {e}", info.name)))?;
    Ok(SourceOutcome::Installed { id: info.id.into(), tag, kept: st.kept, total: st.rules_total })
}

/// Met à jour toutes les bases communautaires (ou les retire si `enabled` est faux).
pub fn update_all(data_dir: &Path, enabled: bool, force: bool) -> Vec<Result<SourceOutcome, String>> {
    if !enabled {
        return sources::COMMUNITY
            .iter()
            .filter(|s| sources::rules_path(data_dir, s.id).exists())
            .map(|s| {
                sources::remove(data_dir, s.id);
                Ok(SourceOutcome::Disabled { id: s.id.into() })
            })
            .collect();
    }
    let samples = sources::clean_samples();
    sources::COMMUNITY.iter().map(|s| update_one(s, data_dir, force, &samples)).collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_parsing() {
        assert_eq!(tag_from_location("https://github.com/YARAHQ/yara-forge/releases/tag/20261206").as_deref(), Some("20261206"));
        assert_eq!(tag_from_location("https://github.com/x/y/releases/tag/v1.2-rc"), Some("v1.2-rc".into()));
        assert_eq!(tag_from_location("https://github.com/x/y/releases"), None);
        assert_eq!(tag_from_location("https://x/tag/../../etc"), None);
        assert_eq!(tag_from_location("https://github.com/YARAHQ/yara-forge/releases/download/20261206/yara-forge-rules-core.zip").as_deref(), Some("20261206"));
    }

    #[test]
    fn unzip_deflate_member() {
        // Petite archive ZIP fabriquée ici : un fichier compressé (deflate).
        use std::io::Write;
        let content = b"rule a { condition: true }\n".repeat(50);
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&content).unwrap();
        let comp = enc.finish().unwrap();
        let name = b"packages/core/yara-rules-core.yar";
        let crc = 0u32; // non vérifié par le lecteur
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name);
        z.extend_from_slice(&comp);
        let cd = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        z.extend_from_slice(&(content.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(name);
        let cdl = z.len() - cd;
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        z.extend_from_slice(&(cdl as u32).to_le_bytes());
        z.extend_from_slice(&(cd as u32).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(unzip_member(&z, "packages/core/yara-rules-core.yar").unwrap(), content);
        assert!(unzip_member(&z, "autre.yar").is_err());
    }

    /// Le vrai paquet téléchargé : `FORGE_ZIP=.../core.zip cargo test -p nguba-update real_zip -- --ignored`
    #[test]
    #[ignore]
    fn real_zip() {
        let Ok(p) = std::env::var("FORGE_ZIP") else { return };
        let z = std::fs::read(p).unwrap();
        let t = unzip_member(&z, nguba_engine::sources::YARA_FORGE.member).unwrap();
        assert!(t.len() > 1_000_000);
    }
}

#[cfg(test)]
mod online {
    /// `cargo test -p nguba-update online -- --ignored --nocapture` (réseau requis)
    #[test]
    #[ignore]
    fn online_update() {
        let d = tempfile::tempdir().unwrap();
        let tag = super::latest_tag(&nguba_engine::sources::YARA_FORGE).unwrap();
        println!("dernière version : {tag}");
        let out = super::update_one(&nguba_engine::sources::YARA_FORGE, d.path(), false, &[]).unwrap();
        println!("{out}");
        let again = super::update_one(&nguba_engine::sources::YARA_FORGE, d.path(), false, &[]).unwrap();
        assert!(matches!(again, super::SourceOutcome::UpToDate { .. }));
        let e = nguba_engine::Engine::load(d.path(), None).unwrap();
        println!("moteur : {} règles", e.rule_count());
        assert!(e.rule_count() > 4000);
    }
}

//! Renseignement en sources ouvertes (OSINT) de CUBIC DEFENDER.
//!
//! Tout est **local et passif** : on géolocalise les adresses avec lesquelles
//! cet ordinateur communique déjà (connexions actives, captures) et on les
//! compare à des listes publiques d'adresses malveillantes. Aucun scan
//! d'Internet : les seules requêtes réseau sont le téléchargement des listes.
//!
//! - [`geo`] : pays d'une IP (base DB-IP intégrée, hors ligne).
//! - [`asn`] : opérateur d'une IP (base BGP publique téléchargée).
//! - [`blocklist`] : listes de blocage (abuse.ch Feodo Tracker, listes personnelles).
//! - [`map`] : agrégation pour la carte mondiale des menaces.

pub mod asn;
pub mod blocklist;
pub mod geo;
pub mod map;
pub mod vulns;

use blocklist::Blocklist;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Une source téléchargeable.
pub struct Source {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub file: &'static str,
    pub license: &'static str,
    pub kind: SourceKind,
    /// Ce que signifie une correspondance (listes de blocage).
    pub meaning: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Blocklist,
    Asn,
    /// Catalogue KEV de la CISA (CVE activement exploitées).
    Kev,
}

/// Sources publiques, à licence compatible avec Apache 2.0.
pub const SOURCES: &[Source] = &[
    Source {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        file: "feodo.txt",
        license: "CC0",
        kind: SourceKind::Blocklist,
        meaning: "serveur de commande d'un botnet (Emotet, QakBot, Dridex...)",
    },
    Source {
        id: "kev",
        name: "CISA KEV (vulnérabilités activement exploitées)",
        url: vulns::KEV_URL,
        file: vulns::KEV_FILE,
        license: "CC0",
        kind: SourceKind::Kev,
        meaning: "",
    },
    Source {
        id: "asn4",
        name: "Opérateurs IPv4 (BGP, ip-location-db)",
        url: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn-ipv4.csv",
        file: "origin-asn-ipv4.csv",
        license: "PDDL",
        kind: SourceKind::Asn,
        meaning: "",
    },
    Source {
        id: "asn6",
        name: "Opérateurs IPv6 (BGP, ip-location-db)",
        url: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn-ipv6.csv",
        file: "origin-asn-ipv6.csv",
        license: "PDDL",
        kind: SourceKind::Asn,
        meaning: "",
    },
];

/// Dossier des listes personnelles : chaque fichier `.txt` est une liste de blocage.
pub const CUSTOM_DIR: &str = "listes-personnelles";
const META_FILE: &str = "sources.json";
const SETTINGS_FILE: &str = "settings.json";
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;

/// `%LOCALAPPDATA%\CubicDefender\osint`.
pub fn default_dir() -> PathBuf {
    cubic_net::user_dir().join("osint")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceMeta {
    pub updated: u64,
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// Pays de « chez soi » choisi par l'utilisateur (sinon réglage régional de Windows).
    pub home: Option<String>,
}

impl Settings {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(SETTINGS_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(SETTINGS_FILE), serde_json::to_vec_pretty(self).unwrap()).map_err(|e| e.to_string())
    }
}

/// Pays défini dans les réglages régionaux de Windows (code ISO à deux lettres).
pub fn windows_country() -> Option<String> {
    #[cfg(windows)]
    {
        let mut buf = [0u16; 16];
        // SAFETY: tampon local de 16 caractères, taille passée à l'API.
        let n = unsafe { windows_sys::Win32::Globalization::GetUserDefaultGeoName(buf.as_mut_ptr(), buf.len() as i32) };
        if n > 1 {
            let s = String::from_utf16_lossy(&buf[..(n - 1) as usize]);
            if s.len() == 2 && s.chars().all(|c| c.is_ascii_uppercase()) {
                return Some(s);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Tout ce qu'on sait d'une adresse.
#[derive(Debug, Clone, Serialize)]
pub struct IpInfo {
    pub ip: IpAddr,
    pub public: bool,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    /// Listes de blocage qui contiennent cette adresse.
    pub blocklists: Vec<ListHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListHit {
    pub list: String,
    pub meaning: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListStatus {
    pub id: String,
    pub name: String,
    pub license: String,
    pub entries: usize,
    /// Date de mise à jour (secondes Unix), 0 si jamais téléchargée.
    pub updated: u64,
    pub custom: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub dir: String,
    pub geo_edition: String,
    pub geo_attribution: &'static str,
    pub asn_entries: usize,
    pub lists: Vec<ListStatus>,
    /// Pays de « chez soi » retenu, et d'où il vient (`réglages`, `windows`).
    pub home: Option<String>,
    pub home_from: Option<&'static str>,
    /// Dernière mise à jour réussie des listes de blocage (0 = jamais).
    pub last_update: u64,
}

/// Bases chargées en mémoire.
pub struct Osint {
    pub dir: PathBuf,
    pub asn: Option<asn::AsnDb>,
    pub lists: Vec<Blocklist>,
    status: Status,
}

impl Osint {
    pub fn load(dir: &Path) -> Self {
        let geo = geo::db();
        let meta: BTreeMap<String, SourceMeta> =
            std::fs::read(dir.join(META_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let asn_files: Vec<PathBuf> = SOURCES.iter().filter(|s| s.kind == SourceKind::Asn).map(|s| dir.join(s.file)).collect();
        let asn = asn::AsnDb::load(&asn_files.iter().map(PathBuf::as_path).collect::<Vec<_>>());
        let mut lists = Vec::new();
        let mut statuses = Vec::new();
        for s in SOURCES.iter().filter(|s| s.kind == SourceKind::Blocklist) {
            let b = std::fs::read_to_string(dir.join(s.file)).map(|t| Blocklist::parse(s.name, s.meaning, &t)).unwrap_or_default();
            statuses.push(ListStatus {
                id: s.id.into(),
                name: s.name.into(),
                license: s.license.into(),
                entries: b.len(),
                updated: meta.get(s.id).map(|m| m.updated).unwrap_or(0),
                custom: false,
            });
            if !b.is_empty() {
                lists.push(b);
            }
        }
        if let Ok(rd) = std::fs::read_dir(dir.join(CUSTOM_DIR)) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "txt")).collect();
            files.sort();
            for f in files {
                let name = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let Ok(t) = std::fs::read_to_string(&f) else { continue };
                let b = Blocklist::parse(&name, "adresse de votre liste personnelle", &t);
                let updated = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
                statuses.push(ListStatus { id: format!("custom:{name}"), name, license: "personnelle".into(), entries: b.len(), updated, custom: true });
                if !b.is_empty() {
                    lists.push(b);
                }
            }
        }
        let settings = Settings::load(dir);
        let (home, home_from) = match settings.home {
            Some(h) => (Some(h), Some("réglages")),
            None => match windows_country() {
                Some(h) => (Some(h), Some("windows")),
                None => (None, None),
            },
        };
        let last_update = SOURCES.iter().filter(|s| s.kind == SourceKind::Blocklist).map(|s| meta.get(s.id).map(|m| m.updated).unwrap_or(0)).min().unwrap_or(0);
        let status = Status {
            dir: dir.display().to_string(),
            geo_edition: geo.edition.clone(),
            geo_attribution: geo::ATTRIBUTION,
            asn_entries: asn.as_ref().map(|a| a.len()).unwrap_or(0),
            lists: statuses,
            home,
            home_from,
            last_update,
        };
        Self { dir: dir.to_path_buf(), asn, lists, status }
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    pub fn lookup(&self, ip: IpAddr) -> IpInfo {
        let public = cubic_net::connections::is_public(ip);
        let as_info = if public { self.asn.as_ref().and_then(|a| a.lookup(ip)) } else { None };
        IpInfo {
            ip,
            public,
            country: if public { geo::db().country(ip) } else { None },
            asn: as_info.as_ref().map(|a| a.asn),
            org: as_info.map(|a| a.org),
            blocklists: self
                .lists
                .iter()
                .filter(|l| l.contains(ip))
                .map(|l| ListHit { list: l.name.clone(), meaning: l.meaning.clone() })
                .collect(),
        }
    }
}

/// Résultat de la mise à jour d'une source.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateItem {
    pub id: String,
    pub name: String,
    pub ok: bool,
    pub entries: usize,
    pub bytes: u64,
    pub error: Option<String>,
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .timeout(Duration::from_secs(600))
        .user_agent(concat!("CubicDefender/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = agent.get(url).call().map_err(|e| format!("téléchargement impossible : {e}"))?;
    let mut body = Vec::new();
    resp.into_reader().take(MAX_DOWNLOAD + 1).read_to_end(&mut body).map_err(|e| format!("téléchargement interrompu : {e}"))?;
    if body.len() as u64 > MAX_DOWNLOAD {
        return Err("fichier trop volumineux".into());
    }
    Ok(body)
}

/// Vérifie le contenu téléchargé ; retourne le nombre d'entrées.
fn validate(s: &Source, body: &[u8]) -> Result<usize, String> {
    let text = std::str::from_utf8(body).map_err(|_| "contenu non textuel".to_string())?;
    match s.kind {
        SourceKind::Blocklist => {
            // La liste « recommandée » peut être courte, voire vide : on vérifie l'en-tête.
            if !text.contains("abuse.ch") && !text.contains("Feodo") {
                return Err("contenu inattendu (ce n'est pas la liste Feodo Tracker)".into());
            }
            Ok(Blocklist::parse(s.name, s.meaning, text).len())
        }
        SourceKind::Kev => {
            let j: serde_json::Value = serde_json::from_str(text).map_err(|_| "contenu inattendu (ce n'est pas le catalogue KEV)".to_string())?;
            let n = j["vulnerabilities"].as_array().map(Vec::len).unwrap_or(0);
            if n < 100 {
                return Err(format!("contenu inattendu ({n} vulnérabilités seulement)"));
            }
            Ok(n)
        }
        SourceKind::Asn => {
            let n = asn::AsnDb::default().add_csv(text);
            if n < 10_000 {
                return Err(format!("contenu inattendu ({n} lignes valides seulement)"));
            }
            Ok(n)
        }
    }
}

/// Télécharge les sources dans `dir` (un fichier invalide ne remplace jamais le précédent).
/// `full = false` : seulement les listes de blocage (quelques Ko, adapté à une
/// mise à jour automatique quotidienne sur une connexion limitée) ; `true` :
/// aussi les bases d'opérateurs (~40 Mo).
pub fn update(dir: &Path, full: bool, progress: impl Fn(&str)) -> Vec<UpdateItem> {
    let _ = std::fs::create_dir_all(dir.join(CUSTOM_DIR));
    let meta_path = dir.join(META_FILE);
    let mut meta: BTreeMap<String, SourceMeta> =
        std::fs::read(&meta_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut out = Vec::new();
    for s in SOURCES.iter().filter(|s| full || s.kind == SourceKind::Blocklist) {
        progress(s.name);
        let r = download(s.url).and_then(|body| {
            let entries = validate(s, &body)?;
            let tmp = dir.join(format!("{}.tmp", s.file));
            std::fs::write(&tmp, &body).map_err(|e| format!("écriture impossible : {e}"))?;
            std::fs::rename(&tmp, dir.join(s.file)).map_err(|e| format!("écriture impossible : {e}"))?;
            Ok((entries, body.len() as u64))
        });
        match r {
            Ok((entries, bytes)) => {
                meta.insert(s.id.into(), SourceMeta { updated: now_secs(), entries, bytes });
                out.push(UpdateItem { id: s.id.into(), name: s.name.into(), ok: true, entries, bytes, error: None });
            }
            Err(e) => out.push(UpdateItem { id: s.id.into(), name: s.name.into(), ok: false, entries: 0, bytes: 0, error: Some(e) }),
        }
    }
    let _ = std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap());
    out
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Mise à jour + trace dans le journal d'audit réseau (même journal que les scans).
pub fn update_audited(dir: &Path, audit: &Path, full: bool, progress: impl Fn(&str)) -> Vec<UpdateItem> {
    let items = update(dir, full, progress);
    let summary: Vec<serde_json::Value> =
        items.iter().map(|i| serde_json::json!({ "source": i.id, "ok": i.ok, "entries": i.entries, "error": i.error })).collect();
    cubic_net::audit::record(audit, "osint_update", "sources publiques", serde_json::json!({ "sources": summary }));
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_with_custom_list_and_settings() {
        let dir = std::env::temp_dir().join(format!("cubic-osint-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(CUSTOM_DIR)).unwrap();
        std::fs::write(dir.join(CUSTOM_DIR).join("labo.txt"), "# test\n193.51.24.1\n").unwrap();
        Settings { home: Some("CM".into()) }.save(&dir).unwrap();
        let o = Osint::load(&dir);
        assert_eq!(o.status().home.as_deref(), Some("CM"));
        assert_eq!(o.status().home_from, Some("réglages"));
        let i = o.lookup("193.51.24.1".parse().unwrap());
        assert_eq!(i.country.as_deref(), Some("FR"));
        assert_eq!(i.blocklists.len(), 1);
        assert_eq!(i.blocklists[0].list, "labo");
        let local = o.lookup("192.168.1.10".parse().unwrap());
        assert!(!local.public && local.country.is_none());
        assert!(o.status().lists.iter().any(|l| l.id == "feodo" && l.entries == 0 && l.updated == 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_rejects_wrong_content() {
        let feodo = &SOURCES[0];
        assert!(validate(feodo, b"<html>erreur</html>").is_err());
        assert_eq!(validate(feodo, b"# abuse.ch Feodo Tracker\n203.0.113.7\n").unwrap(), 1);
        assert!(validate(&SOURCES[1], b"1.0.0.0,1.0.0.255,13335,x\n").is_err());
    }
}

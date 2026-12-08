//! Vulnérabilités connues (CVE) des logiciels repérés par le scan de ports.
//!
//! Source : base NVD du NIST (API 2.0, données publiques) et catalogue KEV de
//! la CISA (vulnérabilités activement exploitées, CC0).
//!
//! Confidentialité : on demande à la NVD **toutes** les CVE d'un produit
//! (ex. OpenSSH), sans version ni adresse ; la comparaison avec la version
//! trouvée se fait sur cet ordinateur. La NVD ne sait donc ni quelle version
//! vous utilisez, ni où elle tourne.
//!
//! « This product uses the NVD API but is not endorsed or certified by the NVD. »

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const NVD_NOTICE: &str = "This product uses the NVD API but is not endorsed or certified by the NVD.";
const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const KEV_URL: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
pub const KEV_FILE: &str = "kev.json";
/// Une base produit téléchargée reste valable une semaine.
const CACHE_TTL: u64 = 7 * 86400;

/// Produit tel que reconnu par nos sondes -> (fournisseur, produit) CPE.
/// Plusieurs entrées quand la NVD a changé de nom au fil du temps.
pub fn cpe_for(product: &str) -> &'static [(&'static str, &'static str)] {
    match product.to_ascii_lowercase().as_str() {
        "openssh" => &[("openbsd", "openssh")],
        "dropbear" => &[("dropbear_ssh_project", "dropbear_ssh")],
        "apache" => &[("apache", "http_server")],
        "nginx" => &[("f5", "nginx"), ("nginx", "nginx")],
        "lighttpd" => &[("lighttpd", "lighttpd")],
        "microsoft iis" => &[("microsoft", "internet_information_services")],
        "vsftpd" => &[("beasts", "vsftpd")],
        "proftpd" => &[("proftpd", "proftpd")],
        "pure-ftpd" => &[("pureftpd", "pure-ftpd")],
        "filezilla server" => &[("filezilla-project", "filezilla_server")],
        "postfix" => &[("postfix", "postfix")],
        "exim" => &[("exim", "exim")],
        "sendmail" => &[("sendmail", "sendmail")],
        "opensmtpd" => &[("openbsd", "opensmtpd")],
        "mysql" => &[("oracle", "mysql")],
        "mariadb" => &[("mariadb", "mariadb")],
        "redis" => &[("redis", "redis")],
        "postgresql" => &[("postgresql", "postgresql")],
        "simplehttp" => &[("python", "python")],
        _ => &[],
    }
}

/// Règle de version d'une CVE (une entrée `cpeMatch` vulnérable).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Range {
    /// Version exacte (`*` = voir les bornes).
    pub v: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub u: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub si: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub se: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ee: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRecord {
    pub id: String,
    pub score: Option<f32>,
    pub severity: Option<String>,
    pub published: String,
    pub summary: String,
    pub ranges: Vec<Range>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProductDb {
    pub fetched: u64,
    pub cves: Vec<CveRecord>,
}

/// Compare deux versions : parties numériques comme des nombres, le reste
/// comme du texte (`2.4.9` < `2.4.10`, `7.4` < `7.4p1`).
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    fn parts(s: &str) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut num = false;
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() {
                if !cur.is_empty() {
                    out.push((num, std::mem::take(&mut cur)));
                }
                continue;
            }
            let d = c.is_ascii_digit();
            if !cur.is_empty() && d != num {
                out.push((num, std::mem::take(&mut cur)));
            }
            num = d;
            cur.push(c.to_ascii_lowercase());
        }
        if !cur.is_empty() {
            out.push((num, cur));
        }
        out
    }
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let o = match (pa.get(i), pb.get(i)) {
            (Some((true, x)), Some((true, y))) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then(x.cmp(y))
            }
            (Some((_, x)), Some((_, y))) => x.cmp(y),
            // « 7.4 » < « 7.4p1 » mais « 7.4 » == « 7.4.0 ».
            (None, Some((n, y))) => if *n && y.trim_start_matches('0').is_empty() { Ordering::Equal } else { Ordering::Less },
            (Some((n, x)), None) => if *n && x.trim_start_matches('0').is_empty() { Ordering::Equal } else { Ordering::Greater },
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

impl Range {
    pub fn matches(&self, version: &str) -> bool {
        if self.v != "*" && self.v != "-" {
            let full = if self.u.is_empty() || self.u == "*" || self.u == "-" { self.v.clone() } else { format!("{}{}", self.v, self.u) };
            // Une règle « 7.4 » sans mise à jour vise aussi 7.4p1 ; une règle « 7.4 p1 » seulement 7.4p1.
            return cmp_version(version, &full) == Ordering::Equal
                || (self.u.is_empty() || self.u == "*") && cmp_version(base(version), &self.v) == Ordering::Equal;
        }
        if self.v == "-" {
            return false;
        }
        let v = version;
        let ok_start = match (&self.si, &self.se) {
            (Some(s), _) => cmp_version(v, s) != Ordering::Less,
            (_, Some(s)) => cmp_version(v, s) == Ordering::Greater,
            _ => true,
        };
        let ok_end = match (&self.ei, &self.ee) {
            // « jusqu'à 7.2 inclus » couvre aussi les révisions portables 7.2p1, 7.2p2…
            (Some(e), _) => cmp_version(v, e) != Ordering::Greater || (base(e) == e.as_str() && cmp_version(base(v), e) == Ordering::Equal),
            (_, Some(e)) => cmp_version(v, e) == Ordering::Less,
            _ => true,
        };
        // Sans aucune borne, « toutes les versions » : trop vague pour l'affirmer.
        let bounded = self.si.is_some() || self.se.is_some() || self.ei.is_some() || self.ee.is_some();
        bounded && ok_start && ok_end
    }
}

/// « 9.6p1 » -> « 9.6 », « 2.4.58 » -> « 2.4.58 ».
fn base(v: &str) -> &str {
    let end = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    v[..end].trim_end_matches('.')
}

/// Extrait d'une réponse NVD 2.0 les CVE qui visent `vendor:product`.
pub fn parse_nvd(json: &serde_json::Value, vendor: &str, product: &str) -> Vec<CveRecord> {
    let prefix = format!("cpe:2.3:a:{vendor}:{product}:");
    let mut out = Vec::new();
    for v in json["vulnerabilities"].as_array().into_iter().flatten() {
        let c = &v["cve"];
        let Some(id) = c["id"].as_str() else { continue };
        if c["vulnStatus"].as_str() == Some("Rejected") {
            continue;
        }
        let mut ranges = Vec::new();
        for conf in c["configurations"].as_array().into_iter().flatten() {
            for node in conf["nodes"].as_array().into_iter().flatten() {
                if node["negate"].as_bool() == Some(true) {
                    continue;
                }
                for m in node["cpeMatch"].as_array().into_iter().flatten() {
                    let Some(crit) = m["criteria"].as_str() else { continue };
                    if m["vulnerable"].as_bool() != Some(true) || !crit.starts_with(&prefix) {
                        continue;
                    }
                    let f: Vec<&str> = crit.split(':').collect();
                    let s = |k: &str| m[k].as_str().map(str::to_string);
                    let r = Range {
                        v: f.get(5).unwrap_or(&"*").to_string(),
                        u: f.get(6).filter(|u| **u != "*").unwrap_or(&"").to_string(),
                        si: s("versionStartIncluding"),
                        se: s("versionStartExcluding"),
                        ei: s("versionEndIncluding"),
                        ee: s("versionEndExcluding"),
                    };
                    if !ranges.contains(&r) {
                        ranges.push(r);
                    }
                }
            }
        }
        if ranges.is_empty() {
            continue;
        }
        let metric = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
            .iter()
            .find_map(|k| c["metrics"][*k].as_array().and_then(|a| a.first()));
        let score = metric.and_then(|m| m["cvssData"]["baseScore"].as_f64()).map(|x| x as f32);
        let severity = metric
            .and_then(|m| m["cvssData"]["baseSeverity"].as_str().or(m["baseSeverity"].as_str()))
            .map(str::to_string);
        let summary = c["descriptions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["lang"] == "en")
            .and_then(|d| d["value"].as_str())
            .unwrap_or("")
            .chars()
            .take(400)
            .collect();
        out.push(CveRecord {
            id: id.into(),
            score,
            severity,
            published: c["published"].as_str().unwrap_or("").chars().take(10).collect(),
            summary,
            ranges,
        });
    }
    out
}

fn cache_path(dir: &Path, vendor: &str, product: &str) -> PathBuf {
    dir.join("nvd").join(format!("{vendor}__{product}.json"))
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(90))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("CubicDefender/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Base des CVE d'un produit : cache local, sinon téléchargement NVD (par pages de 2000).
pub fn product_db(dir: &Path, vendor: &str, product: &str, force: bool) -> Result<ProductDb, String> {
    let path = cache_path(dir, vendor, product);
    let cached: Option<ProductDb> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(c) = &cached {
        if !force && crate::now_secs().saturating_sub(c.fetched) < CACHE_TTL {
            return Ok(c.clone());
        }
    }
    let fetched = (|| {
        let a = agent();
        let mut cves = Vec::new();
        let mut start = 0u64;
        loop {
            let resp = a
                .get(NVD_URL)
                .query("virtualMatchString", &format!("cpe:2.3:a:{vendor}:{product}"))
                .query("resultsPerPage", "2000")
                .query("startIndex", &start.to_string())
                .call()
                .map_err(|e| format!("NVD injoignable : {e}"))?;
            let mut body = Vec::new();
            resp.into_reader().take(256 << 20).read_to_end(&mut body).map_err(|e| format!("NVD : réponse interrompue : {e}"))?;
            let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("NVD : réponse illisible : {e}"))?;
            cves.extend(parse_nvd(&json, vendor, product));
            let total = json["totalResults"].as_u64().unwrap_or(0);
            let page = json["resultsPerPage"].as_u64().unwrap_or(0);
            start += page;
            if page == 0 || start >= total || start > 20_000 {
                break;
            }
            // Sans clé d'API, la NVD accepte 5 requêtes par 30 secondes.
            std::thread::sleep(Duration::from_secs(6));
        }
        Ok::<_, String>(ProductDb { fetched: crate::now_secs(), cves })
    })();
    match fetched {
        Ok(db) => {
            let _ = std::fs::create_dir_all(path.parent().unwrap());
            let _ = std::fs::write(&path, serde_json::to_vec(&db).unwrap());
            Ok(db)
        }
        // Hors ligne : la dernière base connue vaut mieux que rien.
        Err(e) => cached.ok_or(e),
    }
}

/// Catalogue KEV : CVE activement exploitées (et utilisées par des rançongiciels).
pub fn load_kev(dir: &Path) -> HashMap<String, bool> {
    let Ok(b) = std::fs::read(dir.join(KEV_FILE)) else { return HashMap::new() };
    let Ok(j) = serde_json::from_slice::<serde_json::Value>(&b) else { return HashMap::new() };
    j["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| Some((v["cveID"].as_str()?.to_string(), v["knownRansomwareCampaignUse"].as_str() == Some("Known"))))
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Vuln {
    pub id: String,
    pub score: Option<f32>,
    /// `critique`, `élevée`, `moyenne`, `faible`.
    pub severity: String,
    pub published: String,
    pub summary: String,
    /// Exploitée activement (catalogue KEV de la CISA).
    pub exploited: bool,
    pub ransomware: bool,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProductVulns {
    pub product: String,
    pub version: String,
    pub cpe: Option<String>,
    pub vulns: Vec<Vuln>,
    /// Pire verdict : `critique`, `élevée`, `moyenne`, `faible`, `aucune`, `inconnu`.
    pub verdict: String,
    pub error: Option<String>,
}

fn fr_severity(score: Option<f32>, sev: Option<&str>) -> &'static str {
    match (score, sev.map(str::to_ascii_uppercase).as_deref()) {
        (Some(s), _) if s >= 9.0 => "critique",
        (Some(s), _) if s >= 7.0 => "élevée",
        (Some(s), _) if s >= 4.0 => "moyenne",
        (Some(_), _) => "faible",
        (None, Some("CRITICAL")) => "critique",
        (None, Some("HIGH")) => "élevée",
        (None, Some("MEDIUM")) => "moyenne",
        _ => "faible",
    }
}

/// Vulnérabilités d'une version d'un produit (les plus graves d'abord).
pub fn check(dir: &Path, product: &str, version: &str, kev: &HashMap<String, bool>) -> ProductVulns {
    let mut r = ProductVulns { product: product.into(), version: version.into(), cpe: None, vulns: Vec::new(), verdict: "inconnu".into(), error: None };
    let cpes = cpe_for(product);
    let version = version.trim();
    if cpes.is_empty() || version.is_empty() || !version.starts_with(|c: char| c.is_ascii_digit()) {
        r.error = Some(if cpes.is_empty() { "produit non suivi dans la base NVD".into() } else { "version inconnue".into() });
        return r;
    }
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    for (vendor, prod) in cpes {
        r.cpe.get_or_insert(format!("cpe:2.3:a:{vendor}:{prod}:{version}"));
        match product_db(dir, vendor, prod, false) {
            Ok(db) => {
                for c in db.cves {
                    if c.ranges.iter().any(|x| x.matches(version)) && seen.insert(c.id.clone()) {
                        let ex = kev.get(&c.id);
                        r.vulns.push(Vuln {
                            url: format!("https://nvd.nist.gov/vuln/detail/{}", c.id),
                            severity: fr_severity(c.score, c.severity.as_deref()).into(),
                            exploited: ex.is_some(),
                            ransomware: ex.copied().unwrap_or(false),
                            id: c.id,
                            score: c.score,
                            published: c.published,
                            summary: c.summary,
                        });
                    }
                }
            }
            Err(e) => errors.push(e),
        }
        if cpes.len() > 1 {
            std::thread::sleep(Duration::from_millis(600));
        }
    }
    if errors.len() == cpes.len() {
        r.error = errors.into_iter().next();
        return r;
    }
    r.vulns.sort_by(|a, b| {
        b.exploited.cmp(&a.exploited).then(b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0))).then(b.id.cmp(&a.id))
    });
    let rank = |s: &str| match s { "critique" => 4, "élevée" => 3, "moyenne" => 2, _ => 1 };
    r.verdict = r.vulns.iter().map(|v| v.severity.as_str()).max_by_key(|s| rank(s)).unwrap_or("aucune").to_string();
    r
}

/// Vérifie une liste de (produit, version), sans doublon, et l'inscrit au journal d'audit.
pub fn check_all(dir: &Path, audit: &Path, items: &[(String, String)]) -> Vec<ProductVulns> {
    let kev = load_kev(dir);
    let mut done = HashSet::new();
    let mut out = Vec::new();
    for (p, v) in items {
        if done.insert((p.to_ascii_lowercase(), v.clone())) {
            out.push(check(dir, p, v, &kev));
        }
    }
    let summary: Vec<serde_json::Value> = out
        .iter()
        .map(|r| serde_json::json!({ "product": r.product, "version": r.version, "cves": r.vulns.len(), "verdict": r.verdict, "error": r.error }))
        .collect();
    cubic_net::audit::record(audit, "vuln_check", "logiciels repérés par le scan", serde_json::json!({ "products": summary }));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        use Ordering::*;
        assert_eq!(cmp_version("2.4.9", "2.4.10"), Less);
        assert_eq!(cmp_version("7.4", "7.4p1"), Less);
        assert_eq!(cmp_version("7.4", "7.4.0"), Equal);
        assert_eq!(cmp_version("9.6p1", "9.6p2"), Less);
        assert_eq!(cmp_version("1.25.3", "1.3"), Greater);
        assert_eq!(cmp_version("8.0.36", "8.0.36"), Equal);
    }

    fn fixture() -> serde_json::Value {
        serde_json::json!({
          "resultsPerPage": 4, "startIndex": 0, "totalResults": 4,
          "vulnerabilities": [
            { "cve": { "id": "CVE-2018-15473", "published": "2018-08-17T19:29:00.000", "vulnStatus": "Modified",
              "descriptions": [{ "lang": "en", "value": "OpenSSH through 7.7 is prone to a user enumeration vulnerability." }],
              "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 5.3, "baseSeverity": "MEDIUM" } }] },
              "configurations": [{ "nodes": [{ "operator": "OR", "negate": false, "cpeMatch": [
                { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "7.7" } ] }] }] } },
            { "cve": { "id": "CVE-2024-6387", "published": "2024-07-01T13:15:00.000",
              "descriptions": [{ "lang": "en", "value": "regreSSHion: race condition in sshd signal handler." }],
              "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 8.1, "baseSeverity": "HIGH" } }] },
              "configurations": [{ "nodes": [{ "operator": "OR", "negate": false, "cpeMatch": [
                { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.5", "versionEndExcluding": "9.8" },
                { "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:4.3:p1:*:*:*:*:*:*" } ] }] }] } },
            { "cve": { "id": "CVE-2099-0001", "published": "2099-01-01", "vulnStatus": "Rejected",
              "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "99" }] }] }] } },
            { "cve": { "id": "CVE-2023-0001", "published": "2023-01-01",
              "configurations": [{ "nodes": [{ "cpeMatch": [
                { "vulnerable": false, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" },
                { "vulnerable": true, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "versionEndExcluding": "6.0" } ] }] }] } }
          ]
        })
    }

    #[test]
    fn parse_and_match() {
        let cves = parse_nvd(&fixture(), "openbsd", "openssh");
        assert_eq!(cves.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["CVE-2018-15473", "CVE-2024-6387"]);
        let dir = std::env::temp_dir().join(format!("cubic-vulns-{}", std::process::id()));
        let path = cache_path(&dir, "openbsd", "openssh");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&ProductDb { fetched: crate::now_secs(), cves }).unwrap()).unwrap();
        let mut kev = HashMap::new();
        kev.insert("CVE-2024-6387".to_string(), false);
        let ids = |v: &str| check(&dir, "OpenSSH", v, &kev).vulns.into_iter().map(|x| x.id).collect::<Vec<_>>();
        assert_eq!(ids("7.4"), ["CVE-2018-15473"]);
        assert_eq!(ids("9.6p1"), ["CVE-2024-6387"]);
        assert!(ids("9.8p1").is_empty());
        assert_eq!(ids("4.3p1"), ["CVE-2024-6387", "CVE-2018-15473"]);
        let r = check(&dir, "OpenSSH", "9.6p1", &kev);
        assert_eq!(r.verdict, "élevée");
        assert!(r.vulns[0].exploited);
        assert_eq!(check(&dir, "OpenSSH", "9.9p1", &kev).verdict, "aucune");
        assert!(check(&dir, "Produit inconnu", "1.0", &kev).error.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod openssh_tests {
    use super::*;

    #[test]
    fn openssh_portable_versions() {
        let r = Range { v: "*".into(), u: String::new(), si: None, se: None, ei: Some("7.2p2".into()), ee: None };
        assert!(r.matches("7.2p2"));
        assert!(r.matches("7.2p1"));
        assert!(!r.matches("7.3p1"));
        let r = Range { v: "*".into(), u: String::new(), si: None, se: None, ei: Some("7.2".into()), ee: None };
        assert!(r.matches("7.2p2"));
        assert!(r.matches("7.2"));
        assert!(!r.matches("7.3"));
        let r = Range { v: "*".into(), u: String::new(), si: None, se: None, ei: None, ee: Some("7.3".into()) };
        assert!(r.matches("7.2p2"));
        assert!(!r.matches("7.3p1"));
    }
}

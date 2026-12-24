//! Bases de signatures communautaires (en plus des règles signées de NGUBA).
//!
//! Une seule base est intégrée aujourd'hui : le paquet « core » de YARA Forge
//! (<https://yarahq.github.io>), qui rassemble chaque semaine les règles YARA
//! de nombreux éditeurs et chercheurs (Florian Roth/Neo23x0 « signature-base »,
//! ESET, Mandiant, Volexity, Malpedia...) après un contrôle de qualité.
//!
//! NGUBA est sous licence Apache 2.0 et peut être vendu : chaque règle est donc
//! filtrée selon sa licence. Sont gardées les licences qui permettent un usage
//! commercial (DRL 1.1, MIT, BSD, Apache 2.0, CC BY 4.0, CC BY-SA 4.0, CC0) ;
//! sont écartées les règles sans licence, sous GPL ou à usage non commercial.
//! Le texte de chaque règle (auteur, référence, licence) est gardé tel quel, et
//! l'auteur est affiché avec chaque détection, comme l'exige la licence DRL.
//!
//! Les règles retenues sont ensuite compilées une à une (celles que le moteur
//! ne comprend pas sont écartées) puis essayées sur des programmes sains de
//! Windows : une règle qui y réagit est écartée (fausse alerte).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Description d'une base communautaire.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SourceInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub homepage: &'static str,
    /// Adresse « dernière version » (redirige vers le fichier de la version du jour).
    pub latest_url: &'static str,
    /// Adresse de téléchargement, `{tag}` remplacé par la version.
    pub download_url: &'static str,
    /// Fichier à extraire de l'archive.
    pub member: &'static str,
    pub license: &'static str,
    pub description: &'static str,
    /// Taille approximative du téléchargement.
    pub approx_download: &'static str,
}

pub const YARA_FORGE: SourceInfo = SourceInfo {
    id: "yaraforge-core",
    name: "YARA Forge (paquet « core »)",
    homepage: "https://yarahq.github.io",
    latest_url: "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
    download_url: "https://github.com/YARAHQ/yara-forge/releases/download/{tag}/yara-forge-rules-core.zip",
    member: "packages/core/yara-rules-core.yar",
    license: "Licence propre à chaque règle (filtrée : DRL 1.1, MIT, BSD, Apache 2.0, CC BY / BY-SA 4.0)",
    description: "Règles YARA d'une quarantaine d'éditeurs et de chercheurs (dont Florian Roth « signature-base », ESET, Mandiant, Volexity, Malpedia), contrôlées et mises à jour chaque semaine.",
    approx_download: "environ 2 Mo par semaine",
};

/// Bases communautaires intégrées.
pub const COMMUNITY: &[SourceInfo] = &[YARA_FORGE];

/// Base connue mais non intégrée, et pourquoi.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Excluded {
    pub name: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub reason: &'static str,
}

pub const EXCLUDED: &[Excluded] = &[
    Excluded {
        name: "abuse.ch MalwareBazaar, ThreatFox, URLhaus",
        url: "https://abuse.ch/terms-of-use/",
        license: "Gratuit pour un usage non commercial ; abonnement Spamhaus payant pour un usage commercial",
        reason: "NGUBA peut être vendu : ces bases demandent alors un abonnement payant et une clé personnelle. La liste abuse.ch Feodo Tracker, sous CC0, est, elle, intégrée (serveurs de botnets).",
    },
    Excluded {
        name: "ClamAV (signatures officielles)",
        url: "https://www.clamav.net",
        license: "GPL 2.0",
        reason: "Licence GPL : incompatible avec un produit Apache 2.0 vendu sous licence fermée.",
    },
    Excluded {
        name: "Yara-Rules/rules (dépôt communautaire historique)",
        url: "https://github.com/Yara-Rules/rules",
        license: "GPL 2.0",
        reason: "Licence GPL, et dépôt peu maintenu depuis 2021.",
    },
    Excluded {
        name: "Elastic protections-artifacts",
        url: "https://github.com/elastic/protections-artifacts",
        license: "Elastic License 2.0",
        reason: "Licence non libre qui interdit certains usages commerciaux (service géré).",
    },
    Excluded {
        name: "Règles sans licence, ou sous GPL, dans YARA Forge",
        url: "https://yarahq.github.io",
        license: "Aucune (tous droits réservés) ou GPL",
        reason: "Écartées une à une au téléchargement : sans licence, une règle ne peut pas être redistribuée légalement.",
    },
];

/// Licence d'une règle, simplifiée. `Ok` = autorisée (nom court), `Err` = écartée (raison).
pub fn classify_license(text: &str) -> Result<&'static str, &'static str> {
    let t = text.to_lowercase();
    let t = t.trim();
    if t.is_empty() || t.contains("no license set") || t == "n/a" {
        return Err("sans licence");
    }
    if t.contains("general public license") || t.contains("gpl") && !t.contains("lgpl") || t.contains("cuckoo") {
        return Err("GPL");
    }
    if t.contains("noncommercial") || t.contains("non-commercial") || t.contains("by-nc") || t.contains("elastic license") {
        return Err("non commerciale");
    }
    if t.contains("detection rule license") || t.contains("drl") {
        return Ok("DRL 1.1");
    }
    if t.contains("cc by-sa") || t.contains("attribution-sharealike") {
        return Ok("CC BY-SA 4.0");
    }
    if t.contains("cc0") || t.contains("public domain") {
        return Ok("CC0");
    }
    if t.contains("cc by") || t.contains("creative commons attribution") {
        return Ok("CC BY 4.0");
    }
    if t.contains("apache") {
        return Ok("Apache 2.0");
    }
    if t.contains("mit license") || t == "mit" || t.starts_with("mit ") {
        return Ok("MIT");
    }
    if t.contains("bsd") || t.contains("redistribution and use in source and binary forms") {
        return Ok("BSD");
    }
    Err("licence non reconnue")
}

/// Une règle extraite d'un paquet YARA Forge.
#[derive(Debug, Clone)]
pub struct ForgeRule {
    pub name: String,
    pub private: bool,
    pub repo: String,
    pub source: String,
    pub score: Option<u32>,
    /// Licence retenue (`Ok`) ou motif d'exclusion (`Err`).
    pub license: Result<&'static str, &'static str>,
    pub author: Option<String>,
}

/// Un dépôt d'origine dans le paquet.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoStat {
    pub name: String,
    pub url: String,
    pub license: String,
    pub rules: usize,
    pub kept: usize,
}

/// Paquet YARA Forge découpé.
#[derive(Debug, Clone, Default)]
pub struct ForgePackage {
    pub created: String,
    pub imports: Vec<String>,
    pub rules: Vec<ForgeRule>,
    pub repos: Vec<RepoStat>,
}

fn meta_value<'a>(rule: &'a str, key: &str) -> Option<&'a str> {
    rule.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
        Some(rest.trim_matches('"'))
    })
}

/// Découpe un paquet YARA Forge en règles, avec leur dépôt et leur licence.
pub fn parse_forge(text: &str) -> ForgePackage {
    let mut pkg = ForgePackage::default();
    for l in text.lines().take(40) {
        if let Some(d) = l.trim_start_matches([' ', '*']).strip_prefix("Creation Date:") {
            pkg.created = d.trim().to_string();
        }
    }
    for l in text.lines() {
        if l.starts_with("rule ") || l.starts_with("private rule ") {
            break;
        }
        if l.starts_with("import ") {
            pkg.imports.push(l.trim().to_string());
        }
    }
    let mut repo_idx: Option<usize> = None;
    let mut repo_license: Result<&'static str, &'static str> = Err("sans licence");
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        if l == " * YARA Rule Set" {
            // En-tête de dépôt : nom, adresse, puis texte de licence.
            let mut name = String::new();
            let mut url = String::new();
            let mut lic = String::new();
            let mut in_lic = false;
            i += 1;
            while i < lines.len() && !lines[i].starts_with(" */") {
                let t = lines[i].trim_start_matches([' ', '*']).trim();
                if let Some(v) = t.strip_prefix("Repository Name:") {
                    name = v.trim().to_string();
                } else if let Some(v) = t.strip_prefix("Repository:") {
                    url = v.trim().to_string();
                } else if t == "LICENSE" {
                    in_lic = true;
                } else if in_lic && !t.is_empty() && lic.len() < 400 {
                    lic.push_str(t);
                    lic.push(' ');
                }
                i += 1;
            }
            repo_license = classify_license(&lic);
            let shown = match repo_license {
                Ok(k) => k.to_string(),
                Err(e) => format!("écarté ({e})"),
            };
            pkg.repos.push(RepoStat { name, url, license: shown, rules: 0, kept: 0 });
            repo_idx = Some(pkg.repos.len() - 1);
            continue;
        }
        if l.starts_with("rule ") || l.starts_with("private rule ") {
            let start = i;
            while i < lines.len() && lines[i] != "}" {
                i += 1;
            }
            let source = lines[start..=i.min(lines.len() - 1)].join("\n");
            let private = l.starts_with("private ");
            let name = l.trim_start_matches("private ").trim_start_matches("rule ").split([' ', ':', '{']).next().unwrap_or("").to_string();
            // Licence de la règle si elle en donne une claire, sinon celle du dépôt.
            let license = match meta_value(&source, "license").or_else(|| meta_value(&source, "malpedia_license")) {
                Some(v) => match classify_license(v) {
                    Ok(k) => Ok(k),
                    Err("licence non reconnue") => repo_license,
                    Err(e) => Err(e),
                },
                None => repo_license,
            };
            let score = meta_value(&source, "score").and_then(|s| s.parse().ok());
            let author = meta_value(&source, "author").map(str::to_string);
            let repo = repo_idx.map(|r| pkg.repos[r].name.clone()).unwrap_or_default();
            if let Some(r) = repo_idx {
                pkg.repos[r].rules += 1;
            }
            pkg.rules.push(ForgeRule { name, private, repo, source, score, license, author });
        }
        i += 1;
    }
    pkg
}

/// État d'une base communautaire installée (fichier `<id>.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceState {
    pub id: String,
    /// Version publiée par la source (ex. `20261206`).
    pub tag: String,
    /// Date de fabrication du paquet par la source.
    pub created: String,
    /// Dernier téléchargement réussi.
    pub fetched_at: u64,
    /// Dernière vérification (réussie ou non).
    pub checked_at: u64,
    pub download_bytes: u64,
    pub rules_total: usize,
    pub kept: usize,
    pub dropped_license: usize,
    pub dropped_score: usize,
    pub dropped_compile: usize,
    pub dropped_false_positive: usize,
    /// Règles gardées par licence.
    pub licenses: BTreeMap<String, usize>,
    pub repos: Vec<RepoStat>,
    pub authors: usize,
    pub sha256: String,
    pub last_error: Option<String>,
    /// Version de NGUBA qui a filtré la base : après une mise à jour du
    /// logiciel, les fausses alertes doivent être recherchées de nouveau.
    #[serde(default)]
    pub filtered_by: String,
}

/// Score minimal gardé (barème YARA Forge / Neo23x0 : 75 et plus = malveillant ;
/// en dessous = simplement « suspect », trop de fausses alertes pour une quarantaine).
pub const MIN_SCORE: u32 = 75;

fn compiler_for(imports: &[String]) -> (yara_x::Compiler<'static>, String) {
    let mut c = yara_x::Compiler::new();
    // Base téléchargée sans signature NGUBA : jamais d'`include` (lecture d'un
    // autre fichier par le service SYSTEM).
    c.enable_includes(false);
    (c, imports.join("\n") + "\n")
}

/// Filtre un paquet : licence, score, compilation, puis essai sur `clean_samples`
/// (fichiers sains). Renvoie le texte des règles gardées et les chiffres.
pub fn filter_forge(text: &str, clean_samples: &[PathBuf]) -> (String, SourceState) {
    let pkg = parse_forge(text);
    let mut st = SourceState { created: pkg.created.clone(), rules_total: pkg.rules.iter().filter(|r| !r.private).count(), ..Default::default() };
    let mut candidates: Vec<&ForgeRule> = Vec::new();
    for r in &pkg.rules {
        if r.license.is_err() {
            if !r.private {
                st.dropped_license += 1;
            }
            continue;
        }
        if !r.private && r.score.is_some_and(|s| s < MIN_SCORE) {
            st.dropped_score += 1;
            continue;
        }
        candidates.push(r);
    }
    // Compilation règle par règle : celles que YARA-X refuse sont écartées.
    let (mut c, header) = compiler_for(&pkg.imports);
    let mut compiled: Vec<&ForgeRule> = Vec::new();
    for r in candidates {
        if c.add_source(format!("{header}{}", r.source).as_str()).is_ok() {
            compiled.push(r);
        } else if !r.private {
            st.dropped_compile += 1;
        }
    }
    let mut kept = compiled;
    // Essai sur des fichiers sains : toute règle qui y réagit est une fausse alerte.
    if !clean_samples.is_empty() {
        let rules = c.build();
        let mut scanner = yara_x::Scanner::new(&rules);
        let mut bad = std::collections::HashSet::new();
        for p in clean_samples {
            let Ok(meta) = std::fs::metadata(p) else { continue };
            if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
                continue;
            }
            let Ok(data) = std::fs::read(p) else { continue };
            if let Ok(res) = scanner.scan(&data) {
                for m in res.matching_rules() {
                    bad.insert(m.identifier().to_string());
                }
            }
        }
        if !bad.is_empty() {
            st.dropped_false_positive = bad.len();
            kept.retain(|r| !bad.contains(&r.name));
            // Les règles qui dépendaient d'une règle écartée doivent l'être aussi.
            let (mut c2, header) = compiler_for(&pkg.imports);
            let mut ok = Vec::new();
            for r in kept {
                if c2.add_source(format!("{header}{}", r.source).as_str()).is_ok() {
                    ok.push(r);
                } else if !r.private {
                    st.dropped_compile += 1;
                }
            }
            kept = ok;
        }
    }
    let mut authors = std::collections::HashSet::new();
    let mut out = String::new();
    out.push_str("/*\n * Base communautaire YARA Forge (https://yarahq.github.io), filtrée par NGUBA.\n");
    out.push_str(" * Chaque règle garde son auteur, sa référence et sa licence d'origine.\n");
    out.push_str(" * Gardées : licences permettant un usage commercial (DRL 1.1, MIT, BSD, Apache 2.0, CC BY / BY-SA 4.0).\n");
    out.push_str(&format!(" * Paquet du {} : {} règles gardées sur {}.\n */\n\n", pkg.created, kept.iter().filter(|r| !r.private).count(), st.rules_total));
    out.push_str(&pkg.imports.join("\n"));
    out.push_str("\n\n");
    let mut per_repo: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &kept {
        out.push_str(&r.source);
        out.push_str("\n\n");
        if !r.private {
            st.kept += 1;
            *st.licenses.entry(r.license.unwrap_or("?").to_string()).or_default() += 1;
            *per_repo.entry(r.repo.as_str()).or_default() += 1;
            if let Some(a) = &r.author {
                authors.insert(a.clone());
            }
        }
    }
    st.authors = authors.len();
    st.repos = pkg.repos.clone();
    for r in &mut st.repos {
        r.kept = per_repo.get(r.name.as_str()).copied().unwrap_or(0);
        if r.kept > 0 && r.license.starts_with("écarté") {
            r.license = "licence indiquée dans chaque règle".into();
        }
    }
    (out, st)
}

/// Dossier des bases communautaires : `<données>\rules\sources`.
pub fn sources_dir(data_dir: &Path) -> PathBuf {
    crate::bundle::rules_dir(data_dir).join("sources")
}

pub fn state_path(data_dir: &Path, id: &str) -> PathBuf {
    sources_dir(data_dir).join(format!("{id}.json"))
}

pub fn rules_path(data_dir: &Path, id: &str) -> PathBuf {
    sources_dir(data_dir).join(format!("{id}.yar"))
}

pub fn load_state(data_dir: &Path, id: &str) -> Option<SourceState> {
    serde_json::from_slice(&std::fs::read(state_path(data_dir, id)).ok()?).ok()
}

/// Fichiers de règles des bases communautaires installées (pour le moteur).
pub fn installed_files(data_dir: &Path) -> Vec<crate::bundle::RuleFile> {
    COMMUNITY
        .iter()
        .filter_map(|s| {
            let source = std::fs::read_to_string(rules_path(data_dir, s.id)).ok()?;
            Some(crate::bundle::RuleFile { path: format!("sources/{}.yar", s.id), source })
        })
        .collect()
}

/// Désactive une base (supprime ses règles, garde son état pour l'affichage).
pub fn remove(data_dir: &Path, id: &str) {
    let _ = std::fs::remove_file(rules_path(data_dir, id));
    let _ = std::fs::remove_file(state_path(data_dir, id));
}

/// Enregistre une base filtrée (remplacement atomique).
pub fn install(data_dir: &Path, id: &str, rules: &str, state: &SourceState) -> std::io::Result<()> {
    let dir = sources_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let (r, s) = (rules_path(data_dir, id), state_path(data_dir, id));
    let (rt, stt) = (r.with_extension("yar.tmp"), s.with_extension("json.tmp"));
    std::fs::write(&rt, rules)?;
    std::fs::write(&stt, serde_json::to_vec_pretty(state).map_err(std::io::Error::other)?)?;
    std::fs::rename(&rt, &r)?;
    std::fs::rename(&stt, &s)
}

/// Programmes sains de Windows pour repérer les fausses alertes.
pub fn clean_samples() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys = root.join("System32");
    let named = [
        "notepad.exe", "explorer.exe", "cmd.exe", "svchost.exe", "taskmgr.exe", "mmc.exe", "regedit.exe", "msiexec.exe", "rundll32.exe",
        "certutil.exe", "bitsadmin.exe", "mshta.exe", "wscript.exe", "cscript.exe", "powershell.exe", "schtasks.exe", "reg.exe", "net.exe",
        "netsh.exe", "sc.exe", "vssadmin.exe", "wmic.exe", "bcdedit.exe", "conhost.exe", "lsass.exe", "winlogon.exe", "services.exe",
        "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "shell32.dll", "ws2_32.dll", "wininet.dll",
        "crypt32.dll", "bcrypt.dll", "ole32.dll", "combase.dll", "msvcrt.dll", "ucrtbase.dll", "amsi.dll", "dbghelp.dll", "wintrust.dll",
    ];
    for n in named {
        let p = if n == "explorer.exe" { root.join(n) } else { sys.join(n) };
        if p.is_file() {
            out.push(p);
        }
    }
    let ps = sys.join(r"WindowsPowerShell\v1.0\powershell.exe");
    if ps.is_file() {
        out.push(ps);
    }
    // Quelques dizaines d'autres programmes du système, et nos propres programmes.
    if let Ok(rd) = std::fs::read_dir(&sys) {
        let mut extra: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")))
            .collect();
        extra.sort();
        out.extend(extra.into_iter().step_by(4).take(80));
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            out.extend(rd.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"))));
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKG: &str = r#"/*
 * YARA-Forge YARA Rule Package
 * Creation Date: 2026-12-06
 */

import "pe"


/*
 * YARA Rule Set
 * Repository Name: Signature Base
 * Repository: https://github.com/Neo23x0/signature-base
 *
 *
 * LICENSE
 *
 * # Detection Rule License (DRL) 1.1  Permission is hereby granted
 */
rule SIGNATURE_BASE_Good : FILE
{
	meta:
		author = "Florian Roth"
		score = 80
	strings:
		$a = "NGUBA-TEST-MALWARE-MARKER-1"
	condition:
		$a
}

rule SIGNATURE_BASE_Susp
{
	meta:
		author = "Florian Roth"
		score = 60
	strings:
		$a = "suspicious"
	condition:
		$a
}

rule SIGNATURE_BASE_FalsePositive
{
	meta:
		author = "Florian Roth"
		score = 75
	strings:
		$a = "clean program text"
	condition:
		$a
}

rule SIGNATURE_BASE_Broken
{
	meta:
		score = 75
	condition:
		unknown_identifier_xyz
}

/*
 * YARA Rule Set
 * Repository Name: NoLicense
 * Repository: https://github.com/x/y
 *
 * LICENSE
 *
 * NO LICENSE SET
 */
private rule NOLIC_Helper
{
	condition:
		uint16(0) == 0x5A4D
}

rule NOLIC_Rule
{
	meta:
		score = 80
	condition:
		NOLIC_Helper
}

rule NOLIC_But_Meta_MIT
{
	meta:
		author = "Someone"
		license = "MIT"
		score = 90
	strings:
		$a = "NGUBA-TEST-MALWARE-MARKER-2"
	condition:
		$a
}

/*
 * YARA Rule Set
 * Repository Name: Gpl
 * Repository: https://github.com/g/g
 *
 * LICENSE
 *
 * GNU GENERAL PUBLIC LICENSE Version 3
 */
rule GPL_Rule
{
	meta:
		score = 90
	condition:
		true
}
"#;

    #[test]
    fn licenses() {
        assert_eq!(classify_license("Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"), Ok("DRL 1.1"));
        assert_eq!(classify_license("CC BY-SA 4.0"), Ok("CC BY-SA 4.0"));
        assert_eq!(classify_license("BSD 2-Clause License Copyright (c) 2023, MANDIANT"), Ok("BSD"));
        assert_eq!(classify_license("GNU GENERAL PUBLIC LICENSE Version 3"), Err("GPL"));
        assert_eq!(classify_license("NO LICENSE SET"), Err("sans licence"));
        assert_eq!(classify_license("Cuckoo Sandbox is copyrighted by the Cuckoo Foundation"), Err("GPL"));
        assert!(classify_license("CC BY-NC 4.0").is_err());
        assert_eq!(classify_license("Copyright (c) ESET. All rights reserved. Redistribution and use in source and binary forms, with or without"), Ok("BSD"));
    }

    #[test]
    fn parses_package() {
        let p = parse_forge(PKG);
        assert_eq!(p.created, "2026-12-06");
        assert_eq!(p.imports, vec![r#"import "pe""#]);
        assert_eq!(p.repos.len(), 3);
        assert_eq!(p.rules.len(), 8);
        let good = p.rules.iter().find(|r| r.name == "SIGNATURE_BASE_Good").unwrap();
        assert_eq!(good.license, Ok("DRL 1.1"));
        assert_eq!(good.author.as_deref(), Some("Florian Roth"));
        assert_eq!(good.score, Some(80));
        assert!(p.rules.iter().find(|r| r.name == "NOLIC_Helper").unwrap().private);
        assert_eq!(p.rules.iter().find(|r| r.name == "NOLIC_But_Meta_MIT").unwrap().license, Ok("MIT"));
    }

    #[test]
    fn filters_license_score_compile_and_false_positives() {
        let dir = tempfile::tempdir().unwrap();
        let clean = dir.path().join("clean.exe");
        std::fs::write(&clean, b"MZ this is clean program text").unwrap();
        let (text, st) = filter_forge(PKG, &[clean]);
        assert_eq!(st.rules_total, 7);
        assert_eq!(st.dropped_license, 2, "NOLIC_Rule (sans licence) et GPL_Rule");
        assert_eq!(st.dropped_score, 1);
        assert_eq!(st.dropped_compile, 1);
        assert_eq!(st.dropped_false_positive, 1);
        assert_eq!(st.kept, 2);
        assert_eq!(st.licenses.get("DRL 1.1"), Some(&1));
        assert_eq!(st.licenses.get("MIT"), Some(&1));
        assert_eq!(st.authors, 2);
        assert!(text.contains("SIGNATURE_BASE_Good") && text.contains("NOLIC_But_Meta_MIT"));
        assert!(!text.contains("GPL_Rule") && !text.contains("SIGNATURE_BASE_FalsePositive"));
        // Le résultat compile et détecte.
        let mut c = yara_x::Compiler::new();
        c.add_source(text.as_str()).unwrap();
        let rules = c.build();
        let mut s = yara_x::Scanner::new(&rules);
        assert_eq!(s.scan(b"xx NGUBA-TEST-MALWARE-MARKER-1").unwrap().matching_rules().count(), 1);
    }
}

#[cfg(test)]
mod real_package {
    /// `FORGE_FILE=.../yara-rules-core.yar cargo test -p nguba-engine --release real_forge -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_forge() {
        let Ok(p) = std::env::var("FORGE_FILE") else { return };
        let text = std::fs::read_to_string(p).unwrap();
        let t = std::time::Instant::now();
        let (out, st) = super::filter_forge(&text, &[]);
        if let Ok(o) = std::env::var("FORGE_OUT") {
            std::fs::write(o, &out).unwrap();
        }
        println!("{:?} en {:?}, {} octets", (st.rules_total, st.kept, st.dropped_license, st.dropped_score, st.dropped_compile, st.authors), t.elapsed(), out.len());
        println!("{:?}", st.licenses);
        for r in &st.repos {
            println!("{:>5} / {:>5}  {}  [{}]", r.kept, r.rules, r.name, r.license);
        }
        let t = std::time::Instant::now();
        let mut c = yara_x::Compiler::new();
        c.add_source(out.as_str()).unwrap();
        let rules = c.build();
        println!("compilation complète {:?}, {} règles", t.elapsed(), rules.iter().count());
    }
}

//! Blocage d'un programme par le pare-feu Windows.
//!
//! On ajoute deux règles (sortante et entrante) « bloquer ce programme » via
//! `netsh advfirewall` (droits administrateur nécessaires). La liste est relue
//! directement dans le registre du pare-feu, ce qui ne dépend pas de la
//! langue de Windows.

use serde::Serialize;

pub const PREFIX: &str = "Nguba - Blocage - ";
/// Préfixe des règles créées par les versions 0.12 à 0.16 (ancien nom du produit).
pub const LEGACY_PREFIX: &str = "CubicDefender - Blocage - ";
#[cfg(windows)]
const RULES_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
#[cfg(windows)]
const POLICY_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Blocked {
    pub program: String,
    pub name: String,
    pub rule: String,
    /// Sens bloqués : `out`, `in`.
    pub directions: Vec<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// Pare-feu actif par profil (domaine, privé, public).
    pub profiles: Vec<(String, Option<bool>)>,
    pub blocked: Vec<Blocked>,
}

/// Nom de la règle pour un programme (stable, sans guillemets).
pub fn rule_name(program: &str) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in program.to_lowercase().bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    format!("{PREFIX}{} ({h:08x})", crate::file_name(program))
}

/// Analyse une règle du registre (« v2.30|Action=Block|Dir=Out|App=...|Name=...| »).
pub fn parse_rule(s: &str) -> Vec<(String, String)> {
    s.split('|').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Regroupe nos règles par programme.
pub fn collect(rules: impl IntoIterator<Item = String>) -> Vec<Blocked> {
    let mut out: Vec<Blocked> = Vec::new();
    for r in rules {
        let kv = parse_rule(&r);
        let get = |k: &str| kv.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
        let (Some(name), Some(app)) = (get("Name"), get("App")) else { continue };
        if !(name.starts_with(PREFIX) || name.starts_with(LEGACY_PREFIX)) || !get("Action").is_some_and(|a| a.eq_ignore_ascii_case("block")) {
            continue;
        }
        let dir = get("Dir").unwrap_or_default().to_lowercase();
        let active = get("Active").is_none_or(|a| a.eq_ignore_ascii_case("true"));
        match out.iter_mut().find(|b| b.program.eq_ignore_ascii_case(&app)) {
            Some(b) => {
                if !b.directions.contains(&dir) {
                    b.directions.push(dir);
                }
                b.active &= active;
            }
            None => out.push(Blocked { name: crate::file_name(&app), program: app, rule: name, directions: vec![dir], active }),
        }
    }
    for b in out.iter_mut() {
        b.directions.sort_by(|a, b| b.cmp(a)); // out puis in
    }
    out.sort_by_key(|b| b.name.to_lowercase());
    out
}

fn check_path(program: &str) -> Result<(), String> {
    let p = std::path::Path::new(program);
    if !p.is_absolute() || program.contains('"') {
        return Err(format!("chemin de programme invalide : {program}"));
    }
    if !p.is_file() {
        return Err(format!("programme introuvable : {program}"));
    }
    Ok(())
}

#[cfg(windows)]
fn netsh(args: &[String]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new("netsh");
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    for a in args {
        c.raw_arg(a);
    }
    let o = c.output().map_err(|e| format!("netsh introuvable : {e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() {
        Ok(text)
    } else {
        Err(if text.is_empty() { String::from_utf8_lossy(&o.stderr).trim().to_string() } else { text })
    }
}

#[cfg(windows)]
pub fn block(program: &str) -> Result<(), String> {
    check_path(program)?;
    let name = rule_name(program);
    let _ = unblock_rules(&name);
    for dir in ["out", "in"] {
        netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name=\"{name}\""),
            format!("dir={dir}"),
            "action=block".into(),
            format!("program=\"{program}\""),
            "enable=yes".into(),
            "profile=any".into(),
            "description=\"Bloqué par NGUBA\"".into(),
        ])
        .map_err(|e| format!("ajout de la règle impossible (droits administrateur ?) : {e}"))?;
    }
    Ok(())
}

#[cfg(windows)]
fn unblock_rules(name: &str) -> Result<String, String> {
    netsh(&["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(), format!("name=\"{name}\"")])
}

#[cfg(windows)]
pub fn unblock(program: &str) -> Result<(), String> {
    if program.contains('"') {
        return Err("chemin invalide".into());
    }
    // Retrouve la règle existante (nom calculé ou nom enregistré).
    let name = status().blocked.into_iter().find(|b| b.program.eq_ignore_ascii_case(program)).map(|b| b.rule).unwrap_or_else(|| rule_name(program));
    unblock_rules(&name).map(|_| ()).map_err(|e| format!("suppression de la règle impossible (droits administrateur ?) : {e}"))
}

/// Noms de toutes les règles du pare-feu (lus dans le registre, sans droits administrateur).
#[cfg(windows)]
pub fn rule_names() -> Vec<String> {
    use crate::reg::{Key, HKEY_LOCAL_MACHINE};
    Key::open(HKEY_LOCAL_MACHINE, RULES_KEY)
        .map(|k| k.values().into_iter().filter_map(|v| v.string()).filter_map(|r| parse_rule(&r).into_iter().find(|(k, _)| k.eq_ignore_ascii_case("Name")).map(|(_, v)| v)).collect())
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn status() -> Status {
    use crate::reg::{Key, HKEY_LOCAL_MACHINE};
    let rules = Key::open(HKEY_LOCAL_MACHINE, RULES_KEY).map(|k| k.values().into_iter().filter_map(|v| v.string()).collect::<Vec<_>>()).unwrap_or_default();
    let profiles = [("domaine", "DomainProfile"), ("privé", "StandardProfile"), ("public", "PublicProfile")]
        .iter()
        .map(|(label, key)| {
            let on = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{POLICY_KEY}\{key}")).and_then(|k| k.value("EnableFirewall")).and_then(|v| v.qword()).map(|v| v != 0);
            (label.to_string(), on)
        })
        .collect();
    Status { profiles, blocked: collect(rules) }
}

#[cfg(not(windows))]
pub fn block(program: &str) -> Result<(), String> {
    check_path(program)?;
    Err("pare-feu : Windows uniquement".into())
}

#[cfg(not(windows))]
pub fn unblock(_program: &str) -> Result<(), String> {
    Err("pare-feu : Windows uniquement".into())
}

#[cfg(not(windows))]
pub fn status() -> Status {
    Status { profiles: Vec::new(), blocked: Vec::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_groups_our_rules() {
        let app = r"C:\Tools\spy.exe";
        let name = rule_name(app);
        assert!(name.starts_with(PREFIX) && name.contains("spy.exe") && !name.contains('"'));
        assert_eq!(name[name.len() - 10..], rule_name(&app.to_uppercase())[name.len() - 10..]);
        let rules = vec![
            format!("v2.30|Action=Block|Active=TRUE|Dir=Out|App={app}|Name={name}|Desc=x|"),
            format!("v2.30|Action=Block|Active=TRUE|Dir=In|App={app}|Name={name}|"),
            "v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\\x.exe|Name=Autre règle|".to_string(),
            format!("v2.30|Action=Allow|Dir=Out|App=C:\\y.exe|Name={PREFIX}y|"),
        ];
        let b = collect(rules);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].program, app);
        assert_eq!(b[0].directions, vec!["out", "in"]);
        assert!(b[0].active);
        assert!(check_path("relative.exe").is_err());
    }
}

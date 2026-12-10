//! Riposte : bloquer un programme, bloquer une adresse, isoler l'ordinateur.
//!
//! Tout est **simulé d'abord** : [`plan`] décrit précisément ce qui sera fait
//! (effets, commandes du pare-feu Windows, comment annuler) sans rien changer.
//! [`apply`] exécute le plan ; il demande les droits administrateur (l'interface
//! passe par l'UAC) et chaque action est inscrite au journal d'audit réseau.
//! Tout est réversible : les règles portent un nom « CUBIC DEFENDER - … ».

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const ISOLATE_INTERNET_RULE: &str = "CUBIC DEFENDER - Isolement Internet";
pub const ISOLATE_TOTAL_RULE: &str = "CUBIC DEFENDER - Isolement total";

pub fn ip_rule(ip: &IpAddr) -> String {
    format!("CUBIC DEFENDER - Adresse {ip}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    BlockProgram { exe: String },
    UnblockProgram { exe: String },
    BlockIp { ip: String },
    UnblockIp { ip: String },
    /// Coupe Internet mais garde le réseau local (imprimante, NAS…).
    IsolateInternet,
    /// Coupe tout le réseau (sauf l'ordinateur lui-même).
    IsolateTotal,
    /// Fin de l'isolement.
    Release,
}

impl Action {
    /// Lecture depuis la ligne de commande : `block-ip 1.2.3.4`, `isolate internet`…
    pub fn parse(verb: &str, arg: Option<&str>) -> Result<Self, String> {
        let need = |what: &str| arg.map(str::to_string).ok_or_else(|| format!("{what} manquant"));
        Ok(match verb {
            "block-program" => Action::BlockProgram { exe: need("programme")? },
            "unblock-program" => Action::UnblockProgram { exe: need("programme")? },
            "block-ip" => Action::BlockIp { ip: need("adresse")? },
            "unblock-ip" => Action::UnblockIp { ip: need("adresse")? },
            "isolate" => match arg.unwrap_or("internet") {
                "internet" => Action::IsolateInternet,
                "total" => Action::IsolateTotal,
                x => return Err(format!("isolement inconnu : {x} (internet ou total)")),
            },
            "release" => Action::Release,
            x => return Err(format!("action inconnue : {x}")),
        })
    }

    /// Arguments équivalents pour la ligne de commande.
    pub fn cli_args(&self) -> Vec<String> {
        match self {
            Action::BlockProgram { exe } => vec!["block-program".into(), exe.clone()],
            Action::UnblockProgram { exe } => vec!["unblock-program".into(), exe.clone()],
            Action::BlockIp { ip } => vec!["block-ip".into(), ip.clone()],
            Action::UnblockIp { ip } => vec!["unblock-ip".into(), ip.clone()],
            Action::IsolateInternet => vec!["isolate".into(), "internet".into()],
            Action::IsolateTotal => vec!["isolate".into(), "total".into()],
            Action::Release => vec!["release".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Plan {
    pub action: Action,
    pub title: String,
    /// Conséquences concrètes, en clair.
    pub effects: Vec<String>,
    /// Commandes exactes (arguments de netsh), affichées telles quelles.
    pub commands: Vec<Vec<String>>,
    /// Comment revenir en arrière.
    pub undo: String,
    pub warning: Option<String>,
    pub needs_admin: bool,
}

impl Plan {
    pub fn command_lines(&self) -> Vec<String> {
        self.commands.iter().map(|c| format!("netsh {}", c.join(" "))).collect()
    }
}

/// Plages d'adresses IPv4 publiques (complément des plages privées, locales,
/// multicast et réservées), au format attendu par le pare-feu Windows.
pub fn public_v4_ranges() -> Vec<String> {
    // Plages non publiques, triées.
    let reserved: [(u32, u32); 9] = [
        (0x00000000, 0x00FFFFFF), // 0.0.0.0/8
        (0x0A000000, 0x0AFFFFFF), // 10/8
        (0x64400000, 0x647FFFFF), // 100.64/10
        (0x7F000000, 0x7FFFFFFF), // 127/8
        (0xA9FE0000, 0xA9FEFFFF), // 169.254/16
        (0xAC100000, 0xAC1FFFFF), // 172.16/12
        (0xC0A80000, 0xC0A8FFFF), // 192.168/16
        (0xE0000000, 0xEFFFFFFF), // 224/4 multicast
        (0xF0000000, 0xFFFFFFFF), // 240/4 + diffusion
    ];
    let ip = |v: u32| std::net::Ipv4Addr::from(v).to_string();
    let mut out = Vec::new();
    let mut next: u64 = 0;
    for (a, b) in reserved {
        if (a as u64) > next {
            out.push(format!("{}-{}", ip(next as u32), ip(a - 1)));
        }
        next = b as u64 + 1;
    }
    out
}

fn rule_cmd(name: &str, dir: &str, extra: &[String]) -> Vec<String> {
    let mut v = vec!["advfirewall".into(), "firewall".into(), "add".into(), "rule".into(), format!("name=\"{name}\""), format!("dir={dir}"), "action=block".into()];
    v.extend(extra.iter().cloned());
    v.extend(["enable=yes".into(), "profile=any".into(), "description=\"Riposte CUBIC DEFENDER (intelligence réseau)\"".into()]);
    v
}

fn delete_cmd(name: &str) -> Vec<String> {
    vec!["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(), format!("name=\"{name}\"")]
}

fn check_exe(exe: &str) -> Result<(), String> {
    if exe.contains(['"', '\n', '\r', '%', '^']) || !(exe.contains('\\') || exe.contains('/')) {
        return Err("chemin de programme invalide (chemin complet attendu)".into());
    }
    Ok(())
}

fn parse_ip(ip: &str) -> Result<IpAddr, String> {
    let a: IpAddr = ip.trim().parse().map_err(|_| format!("adresse invalide : {ip}"))?;
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        return Err("adresse non bloquable".into());
    }
    Ok(a)
}

/// Décrit l'action sans rien changer (simulation).
pub fn plan(action: &Action) -> Result<Plan, String> {
    Ok(match action {
        Action::BlockProgram { exe } => {
            check_exe(exe)?;
            let name = cubic_privacy::firewall::rule_name(exe);
            let prog = format!("program=\"{exe}\"");
            let short = exe.rsplit(['\\', '/']).next().unwrap_or(exe);
            Plan {
                action: action.clone(),
                title: format!("Bloquer {short}"),
                effects: vec![
                    format!("{short} ne pourra plus rien envoyer ni recevoir sur le réseau (Internet et réseau local)."),
                    "Le programme continue de tourner : pensez à l'analyser avec l'antivirus.".into(),
                    "Les autres programmes ne sont pas touchés.".into(),
                ],
                commands: vec![rule_cmd(&name, "out", std::slice::from_ref(&prog)), rule_cmd(&name, "in", &[prog])],
                undo: "Intelligence > Riposte > Programmes bloqués > Débloquer (ou Confidentialité > Pare-feu).".into(),
                warning: None,
                needs_admin: true,
            }
        }
        Action::UnblockProgram { exe } => {
            check_exe(exe)?;
            let short = exe.rsplit(['\\', '/']).next().unwrap_or(exe);
            Plan {
                action: action.clone(),
                title: format!("Débloquer {short}"),
                effects: vec![format!("{short} retrouve l'accès au réseau.")],
                commands: vec![delete_cmd(&cubic_privacy::firewall::rule_name(exe))],
                undo: "Bloquer à nouveau.".into(),
                warning: None,
                needs_admin: true,
            }
        }
        Action::BlockIp { ip } => {
            let a = parse_ip(ip)?;
            let name = ip_rule(&a);
            let r = format!("remoteip={a}");
            Plan {
                action: action.clone(),
                title: format!("Bloquer l'adresse {a}"),
                effects: vec![
                    format!("Plus aucun programme de cet ordinateur ne pourra joindre {a}, et {a} ne pourra plus le joindre."),
                    "Si le logiciel malveillant change de serveur, il faudra bloquer la nouvelle adresse ou le programme lui-même.".into(),
                ],
                commands: vec![rule_cmd(&name, "out", std::slice::from_ref(&r)), rule_cmd(&name, "in", &[r])],
                undo: format!("Intelligence > Riposte > Adresses bloquées > Débloquer (règle « {name} » du pare-feu Windows)."),
                warning: (!cubic_net::connections::is_public(a)).then(|| "Cette adresse est sur votre réseau local : vérifiez qu'il ne s'agit pas de votre box ou d'une imprimante.".to_string()),
                needs_admin: true,
            }
        }
        Action::UnblockIp { ip } => {
            let a = parse_ip(ip)?;
            Plan {
                action: action.clone(),
                title: format!("Débloquer l'adresse {a}"),
                effects: vec![format!("{a} redevient joignable.")],
                commands: vec![delete_cmd(&ip_rule(&a))],
                undo: "Bloquer à nouveau.".into(),
                warning: None,
                needs_admin: true,
            }
        }
        Action::IsolateInternet => {
            let r = format!("remoteip={},2000::/3", public_v4_ranges().join(","));
            Plan {
                action: action.clone(),
                title: "Couper Internet (garder le réseau local)".into(),
                effects: vec![
                    "Tous les programmes perdent l'accès à Internet, dans les deux sens : un logiciel malveillant ne peut plus recevoir d'ordres ni envoyer vos données.".into(),
                    "Le réseau local reste joignable (box, imprimante, NAS, autres ordinateurs).".into(),
                    "Les mises à jour, la messagerie et la navigation ne fonctionneront plus jusqu'à la fin de l'isolement.".into(),
                ],
                commands: vec![rule_cmd(ISOLATE_INTERNET_RULE, "out", std::slice::from_ref(&r)), rule_cmd(ISOLATE_INTERNET_RULE, "in", &[r])],
                undo: "Bouton « Fin de l'isolement » (Intelligence > Riposte).".into(),
                warning: Some("Le réseau local reste ouvert : si un autre appareil est infecté, préférez l'isolement total.".into()),
                needs_admin: true,
            }
        }
        Action::IsolateTotal => {
            let r = "remoteip=any".to_string();
            Plan {
                action: action.clone(),
                title: "Isoler complètement l'ordinateur".into(),
                effects: vec![
                    "Plus aucune communication réseau : ni Internet, ni réseau local, dans les deux sens.".into(),
                    "Les programmes de l'ordinateur continuent de fonctionner hors ligne ; CUBIC DEFENDER reste utilisable (analyse, quarantaine).".into(),
                ],
                commands: vec![rule_cmd(ISOLATE_TOTAL_RULE, "out", std::slice::from_ref(&r)), rule_cmd(ISOLATE_TOTAL_RULE, "in", &[r])],
                undo: "Bouton « Fin de l'isolement » (Intelligence > Riposte), sur cet ordinateur.".into(),
                warning: Some("Si vous contrôlez cet ordinateur à distance (bureau à distance), vous perdrez la main.".into()),
                needs_admin: true,
            }
        }
        Action::Release => Plan {
            action: action.clone(),
            title: "Fin de l'isolement".into(),
            effects: vec!["L'ordinateur retrouve le réseau. Les adresses et programmes bloqués un par un restent bloqués.".into()],
            commands: vec![delete_cmd(ISOLATE_INTERNET_RULE), delete_cmd(ISOLATE_TOTAL_RULE)],
            undo: "Isoler à nouveau.".into(),
            warning: None,
            needs_admin: true,
        },
    })
}

/// Exécute l'action (droits administrateur nécessaires) et l'inscrit au journal d'audit.
pub fn apply(action: &Action, audit: &std::path::Path) -> Result<String, String> {
    let p = plan(action)?;
    let res = run(&p);
    let target = match action {
        Action::BlockProgram { exe } | Action::UnblockProgram { exe } => exe.clone(),
        Action::BlockIp { ip } | Action::UnblockIp { ip } => ip.clone(),
        _ => "cet ordinateur".into(),
    };
    cubic_net::audit::record(
        audit,
        "intel_response",
        &target,
        serde_json::json!({ "action": action, "title": p.title, "ok": res.is_ok(), "error": res.as_ref().err() }),
    );
    res.map(|_| format!("{} : fait.", p.title))
}

#[cfg(windows)]
fn run(p: &Plan) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let release = matches!(p.action, Action::Release | Action::UnblockIp { .. } | Action::UnblockProgram { .. });
    if let Action::BlockProgram { exe } = &p.action {
        return cubic_privacy::firewall::block(exe);
    }
    if let Action::UnblockProgram { exe } = &p.action {
        return cubic_privacy::firewall::unblock(exe);
    }
    // On remplace une règle existante du même nom plutôt que de la doubler.
    if !release {
        if let Some(name) = p.commands.first().and_then(|c| c.iter().find_map(|a| a.strip_prefix("name="))) {
            let _ = std::process::Command::new("netsh").raw_arg(format!("advfirewall firewall delete rule name={name}")).creation_flags(CREATE_NO_WINDOW).output();
        }
    }
    let mut deleted = 0;
    for c in &p.commands {
        let o = std::process::Command::new("netsh").raw_arg(c.join(" ")).creation_flags(CREATE_NO_WINDOW).output().map_err(|e| format!("netsh : {e}"))?;
        let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if o.status.success() {
            deleted += 1;
        } else if !release {
            return Err(format!("le pare-feu a refusé (droits administrateur ?) : {text}"));
        }
    }
    if release && deleted == 0 {
        return Err("aucune règle à supprimer (déjà levé ?)".into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn run(_p: &Plan) -> Result<(), String> {
    Err("Disponible uniquement sous Windows.".into())
}

/// Ripostes actuellement en place (lu dans le pare-feu Windows, sans droits administrateur).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Active {
    /// `internet`, `total` ou `None`.
    pub isolation: Option<String>,
    pub blocked_ips: Vec<String>,
    pub blocked_programs: Vec<String>,
}

/// Lit l'état à partir des noms de règles du pare-feu (liste `name` de chaque règle).
pub fn active_from_rules<'a>(names: impl IntoIterator<Item = &'a str>, programs: Vec<String>) -> Active {
    let mut a = Active { blocked_programs: programs, ..Default::default() };
    for n in names {
        if n == ISOLATE_TOTAL_RULE {
            a.isolation = Some("total".into());
        } else if n == ISOLATE_INTERNET_RULE && a.isolation.is_none() {
            a.isolation = Some("internet".into());
        } else if let Some(ip) = n.strip_prefix("CUBIC DEFENDER - Adresse ") {
            if !a.blocked_ips.iter().any(|x| x == ip) {
                a.blocked_ips.push(ip.to_string());
            }
        }
    }
    a
}

#[cfg(windows)]
pub fn active() -> Active {
    use cubic_privacy::firewall;
    let names = firewall::rule_names();
    let programs = firewall::status().blocked.into_iter().map(|b| b.program).collect();
    active_from_rules(names.iter().map(String::as_str), programs)
}

#[cfg(not(windows))]
pub fn active() -> Active {
    Active::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ranges_exclude_private() {
        let r = public_v4_ranges();
        assert_eq!(r.first().unwrap(), "1.0.0.0-9.255.255.255");
        assert!(r.contains(&"11.0.0.0-100.63.255.255".to_string()));
        assert!(r.contains(&"192.169.0.0-223.255.255.255".to_string()));
        assert_eq!(r.last().unwrap(), "192.169.0.0-223.255.255.255");
        assert!(!r.iter().any(|x| x.starts_with("10.") || x.starts_with("192.168.")));
    }

    #[test]
    fn plans_are_descriptive() {
        let p = plan(&Action::BlockIp { ip: "203.0.113.7".into() }).unwrap();
        assert_eq!(p.commands.len(), 2);
        assert!(p.command_lines()[0].contains("remoteip=203.0.113.7"));
        assert!(p.warning.is_none());
        assert!(plan(&Action::BlockIp { ip: "127.0.0.1".into() }).is_err());
        assert!(plan(&Action::BlockIp { ip: "192.168.1.1".into() }).unwrap().warning.is_some());
        assert!(plan(&Action::BlockProgram { exe: "a\"b".into() }).is_err());
        let iso = plan(&Action::IsolateInternet).unwrap();
        assert!(iso.command_lines()[0].contains("2000::/3"));
        assert_eq!(Action::parse("isolate", Some("total")).unwrap(), Action::IsolateTotal);
        assert_eq!(Action::parse("block-ip", Some("1.2.3.4")).unwrap().cli_args(), vec!["block-ip", "1.2.3.4"]);
    }

    #[test]
    fn active_rules() {
        let a = active_from_rules(["CUBIC DEFENDER - Adresse 203.0.113.7", "CUBIC DEFENDER - Adresse 203.0.113.7", ISOLATE_INTERNET_RULE, "Autre"], vec![]);
        assert_eq!(a.isolation.as_deref(), Some("internet"));
        assert_eq!(a.blocked_ips, vec!["203.0.113.7"]);
    }
}

//! Programmes lancés automatiquement au démarrage de Windows ou à l'ouverture
//! de session.
//!
//! Sources : clés Run / RunOnce (utilisateur et machine, 32 et 64 bits),
//! dossiers « Démarrage », tâches planifiées hors Microsoft et services
//! tiers à démarrage automatique.
//!
//! La désactivation fait exactement comme le Gestionnaire des tâches (onglet
//! Démarrage) : une valeur dans `Explorer\StartupApproved`, sans rien
//! supprimer. Réactiver remet l'élément tel quel. Les tâches planifiées sont
//! désactivées avec `schtasks /change /disable`.

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Entry {
    /// Identifiant stable, passé à [`set_enabled`].
    pub id: String,
    /// `run`, `runonce`, `startup`, `task`, `service`.
    pub source: String,
    /// `user` (cet utilisateur) ou `machine` (tous les utilisateurs).
    pub scope: String,
    /// Où l'élément est déclaré (clé du registre, dossier, tâche, service).
    pub location: String,
    pub name: String,
    pub command: String,
    /// Exécutable lancé (si on sait le déterminer).
    pub image: Option<String>,
    pub enabled: bool,
    /// Peut être désactivé depuis CUBIC DEFENDER.
    pub can_toggle: bool,
    /// La modification demande les droits administrateur.
    pub needs_admin: bool,
    /// Pour les tâches : déclencheur (ouverture de session, démarrage, horaire...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
}

pub const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
pub const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

/// Valeur StartupApproved : premier octet pair = activé (02, 06), impair = désactivé (03, 07).
pub fn approved_enabled(data: Option<&[u8]>) -> bool {
    data.and_then(|d| d.first()).is_none_or(|b| b & 1 == 0)
}

pub fn approved_value(enabled: bool, now: u64) -> Vec<u8> {
    let mut v = vec![if enabled { 2 } else { 3 }, 0, 0, 0];
    v.extend(if enabled { 0 } else { crate::unix_to_filetime(now) }.to_le_bytes());
    v
}

/// Exécutable d'une ligne de commande ou d'un ImagePath de service.
pub fn command_image(cmd: &str, system_root: &str) -> Option<String> {
    let mut cmd = cmd.trim().to_string();
    if let Some(r) = cmd.strip_prefix(r"\??\") {
        cmd = r.to_string();
    }
    let lower = cmd.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        cmd = format!("{system_root}{}", &cmd[11..]);
    } else if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        cmd = format!(r"{system_root}\{cmd}");
    }
    let path = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else {
        let lower = cmd.to_ascii_lowercase();
        match [".exe", ".com", ".bat", ".cmd", ".scr", ".dll", ".vbs", ".js", ".ps1", ".lnk"].iter().filter_map(|e| lower.find(e).map(|i| i + e.len())).min() {
            Some(end) => cmd[..end].to_string(),
            None => cmd.split(' ').next()?.to_string(),
        }
    };
    let path = path.trim().to_string();
    (!path.is_empty()).then_some(path)
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn tag<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let i = s.find(&open)? + open.len();
    let j = s[i..].find(&format!("</{name}>"))?;
    Some(&s[i..i + j])
}

/// Analyse la sortie de `schtasks /query /xml` (toutes les tâches à la suite,
/// chacune précédée d'un commentaire `<!-- \Chemin\De\La\Tâche -->`).
pub fn parse_tasks_xml(xml: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<!--") {
        let after = &rest[i + 4..];
        let Some(j) = after.find("-->") else { break };
        let path = after[..j].trim().to_string();
        let body_all = &after[j + 3..];
        let end = body_all.find("</Task>").map(|e| e + 7).unwrap_or(body_all.len());
        let body = &body_all[..end];
        rest = &body_all[end..];
        if !path.starts_with('\\') || path.to_ascii_lowercase().starts_with(r"\microsoft\") {
            continue;
        }
        let Some(exec) = tag(body, "Exec") else { continue };
        let command = tag(exec, "Command").map(xml_unescape).unwrap_or_default();
        let args = tag(exec, "Arguments").map(xml_unescape).unwrap_or_default();
        let enabled = tag(body, "Settings").and_then(|s| tag(s, "Enabled")).is_none_or(|e| e.trim() != "false");
        let trig = tag(body, "Triggers").unwrap_or("");
        let trigger = if trig.contains("<LogonTrigger") {
            "ouverture de session"
        } else if trig.contains("<BootTrigger") {
            "démarrage de Windows"
        } else if trig.contains("<CalendarTrigger") || trig.contains("<TimeTrigger") {
            "horaire"
        } else if trig.contains("<IdleTrigger") {
            "inactivité"
        } else if trig.contains("<EventTrigger") {
            "événement"
        } else {
            "autre"
        };
        let full = if args.is_empty() { command.clone() } else { format!("{command} {args}") };
        out.push(Entry {
            id: format!("task|{path}"),
            source: "task".into(),
            scope: "machine".into(),
            location: path.clone(),
            name: crate::file_name(&path),
            image: command_image(&command, r"C:\Windows").or(Some(command.clone())).filter(|s| !s.is_empty()),
            command: full,
            enabled,
            can_toggle: true,
            needs_admin: true,
            trigger: Some(trigger.into()),
        });
    }
    out
}

/// Décode une sortie de commande Windows (UTF-16 ou 8 bits).
pub fn decode_output(b: &[u8]) -> String {
    let zeros = b.iter().filter(|&&c| c == 0).count();
    if b.len() >= 2 && zeros * 3 > b.len() {
        let start = if b.starts_with(&[0xFF, 0xFE]) { 2 } else { 0 };
        let u: Vec<u16> = b[start..].chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

#[cfg(windows)]
pub use win::{list, set_enabled};

#[cfg(not(windows))]
pub fn list() -> Vec<Entry> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn set_enabled(_id: &str, _enabled: bool) -> Result<(), String> {
    Err("Windows uniquement".into())
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::reg::{expand_env, Key, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    fn system_root() -> String {
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
    }

    fn root_of(scope: &str) -> HKEY {
        if scope == "user" {
            HKEY_CURRENT_USER
        } else {
            HKEY_LOCAL_MACHINE
        }
    }

    fn approved(scope: &str, sub: &str, name: &str) -> bool {
        let data = Key::open(root_of(scope), &format!(r"{APPROVED}\{sub}")).and_then(|k| k.value(name)).map(|v| v.data);
        approved_enabled(data.as_deref())
    }

    fn run_entries(out: &mut Vec<Entry>) {
        let sr = system_root();
        let keys: [(&str, &str, &str, Option<&str>); 5] = [
            ("user", "run", RUN, Some("Run")),
            ("user", "runonce", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", None),
            ("machine", "run", RUN, Some("Run")),
            ("machine", "run", RUN32, Some("Run32")),
            ("machine", "runonce", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", None),
        ];
        for (scope, source, path, sub) in keys {
            let Some(k) = Key::open(root_of(scope), path) else { continue };
            let hive = if scope == "user" { "HKCU" } else { "HKLM" };
            for v in k.values() {
                let Some(cmd) = v.string() else { continue };
                if v.name.is_empty() {
                    continue;
                }
                let cmd_x = expand_env(&cmd);
                out.push(Entry {
                    id: format!("{source}|{scope}|{}|{}", sub.unwrap_or("-"), v.name),
                    source: source.into(),
                    scope: scope.into(),
                    location: format!(r"{hive}\{path}"),
                    name: v.name.clone(),
                    image: command_image(&cmd_x, &sr),
                    command: cmd,
                    enabled: sub.is_none_or(|s| approved(scope, s, &v.name)),
                    can_toggle: sub.is_some(),
                    needs_admin: scope == "machine",
                    trigger: None,
                });
            }
        }
    }

    fn startup_folders(out: &mut Vec<Entry>) {
        let mut dirs = Vec::new();
        if let Ok(a) = std::env::var("APPDATA") {
            dirs.push(("user", format!(r"{a}\Microsoft\Windows\Start Menu\Programs\Startup")));
        }
        if let Ok(p) = std::env::var("ProgramData") {
            dirs.push(("machine", format!(r"{p}\Microsoft\Windows\Start Menu\Programs\StartUp")));
        }
        let sr = system_root();
        for (scope, dir) in dirs {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") || !e.path().is_file() {
                    continue;
                }
                let p = e.path();
                let (image, command) = if name.to_ascii_lowercase().ends_with(".lnk") {
                    let s = crate::lnk::read(&p).unwrap_or_default();
                    let t = s.target.map(|t| expand_env(&t));
                    let cmd = match (&t, &s.arguments) {
                        (Some(t), Some(a)) => format!("\"{t}\" {a}"),
                        (Some(t), None) => t.clone(),
                        _ => p.to_string_lossy().to_string(),
                    };
                    (t.or_else(|| Some(p.to_string_lossy().to_string())), cmd)
                } else {
                    let s = p.to_string_lossy().to_string();
                    (command_image(&s, &sr), s)
                };
                out.push(Entry {
                    id: format!("startup|{scope}|StartupFolder|{name}"),
                    source: "startup".into(),
                    scope: scope.into(),
                    location: dir.clone(),
                    name: name.clone(),
                    image,
                    command,
                    enabled: approved(scope, "StartupFolder", &name),
                    can_toggle: true,
                    needs_admin: scope == "machine",
                    trigger: None,
                });
            }
        }
    }

    fn tasks(out: &mut Vec<Entry>) {
        use std::os::windows::process::CommandExt;
        let Ok(o) = std::process::Command::new("schtasks").args(["/query", "/xml"]).creation_flags(0x0800_0000).output() else { return };
        out.extend(parse_tasks_xml(&decode_output(&o.stdout)).into_iter().map(|mut e| {
            e.image = e.image.map(|i| expand_env(&i));
            e
        }));
    }

    fn services(out: &mut Vec<Entry>) {
        const SVC: &str = r"SYSTEM\CurrentControlSet\Services";
        let sr = system_root();
        let windir = sr.to_lowercase();
        let Some(root) = Key::open(HKEY_LOCAL_MACHINE, SVC) else { return };
        for name in root.subkeys() {
            let Some(k) = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{SVC}\{name}")) else { continue };
            let start = k.value("Start").and_then(|v| v.qword()).unwrap_or(99);
            let ty = k.value("Type").and_then(|v| v.qword()).unwrap_or(0);
            if start != 2 || ty & 0x30 == 0 {
                continue;
            }
            let Some(cmd) = k.value("ImagePath").and_then(|v| v.string()) else { continue };
            let cmd_x = expand_env(&cmd);
            let image = command_image(&cmd_x, &sr);
            if image.as_ref().is_none_or(|i| i.to_lowercase().starts_with(&windir)) {
                continue; // services de Windows
            }
            let display = k.value("DisplayName").and_then(|v| v.string()).filter(|d| !d.starts_with('@')).unwrap_or_else(|| name.clone());
            out.push(Entry {
                id: format!("service|{name}"),
                source: "service".into(),
                scope: "machine".into(),
                location: name.clone(),
                name: display,
                image,
                command: cmd,
                enabled: true,
                can_toggle: false,
                needs_admin: true,
                trigger: Some("démarrage de Windows".into()),
            });
        }
    }

    pub fn list() -> Vec<Entry> {
        let mut out = Vec::new();
        run_entries(&mut out);
        startup_folders(&mut out);
        tasks(&mut out);
        services(&mut out);
        out
    }

    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
        let parts: Vec<&str> = id.splitn(4, '|').collect();
        match parts.as_slice() {
            [source @ ("run" | "startup"), scope @ ("user" | "machine"), sub @ ("Run" | "Run32" | "StartupFolder"), name] => {
                let _ = source;
                let k = Key::create(root_of(scope), &format!(r"{APPROVED}\{sub}"))?;
                k.set_binary(name, &approved_value(enabled, crate::now_secs()))
            }
            ["task", path] => {
                use std::os::windows::process::CommandExt;
                if path.contains('"') {
                    return Err("nom de tâche invalide".into());
                }
                let o = std::process::Command::new("schtasks")
                    .args(["/change", "/tn", path, if enabled { "/enable" } else { "/disable" }])
                    .creation_flags(0x0800_0000)
                    .output()
                    .map_err(|e| e.to_string())?;
                if o.status.success() {
                    Ok(())
                } else {
                    Err(format!("schtasks : {}", decode_output(&o.stderr).trim()))
                }
            }
            _ => Err(format!("élément de démarrage inconnu ou non modifiable : {id}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_approved_values() {
        assert!(approved_enabled(None));
        assert!(approved_enabled(Some(&[2, 0, 0, 0])));
        assert!(approved_enabled(Some(&[6, 0])));
        assert!(!approved_enabled(Some(&[3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])));
        assert!(!approved_enabled(Some(&[7])));
        let v = approved_value(false, 1_765_000_000);
        assert_eq!(v.len(), 12);
        assert!(!approved_enabled(Some(&v)));
        assert!(approved_enabled(Some(&approved_value(true, 0))));
    }

    #[test]
    fn images_from_commands() {
        let sr = r"C:\Windows";
        assert_eq!(command_image(r#""C:\Program Files\App\app.exe" --tray"#, sr).as_deref(), Some(r"C:\Program Files\App\app.exe"));
        assert_eq!(command_image(r"C:\Tools\x.exe /s", sr).as_deref(), Some(r"C:\Tools\x.exe"));
        assert_eq!(command_image(r"\SystemRoot\System32\drivers\x.sys", sr).as_deref(), Some(r"C:\Windows\System32\drivers\x.sys"));
        assert_eq!(command_image(r"system32\svchost.exe -k netsvcs", sr).as_deref(), Some(r"C:\Windows\system32\svchost.exe"));
        assert_eq!(command_image(r"\??\C:\Drivers\d.exe", sr).as_deref(), Some(r"C:\Drivers\d.exe"));
    }

    #[test]
    fn parses_schtasks_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \Microsoft\Windows\Defrag\ScheduledDefrag -->
  <Task version="1.6"><Actions><Exec><Command>%windir%\system32\defrag.exe</Command></Exec></Actions></Task>
  <!-- \GoogleUpdateTaskMachineUA -->
  <Task version="1.3"><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>C:\Program Files (x86)\Google\Update\GoogleUpdate.exe</Command><Arguments>/ua &amp; /installsource scheduler</Arguments></Exec></Actions></Task>
  <!-- \Folder\Cleanup -->
  <Task><Triggers><CalendarTrigger/></Triggers><Actions><ComHandler><ClassId>{x}</ClassId></ComHandler></Actions></Task>
</Tasks>"#;
        let t = parse_tasks_xml(xml);
        assert_eq!(t.len(), 1, "{t:?}");
        assert_eq!(t[0].location, r"\GoogleUpdateTaskMachineUA");
        assert_eq!(t[0].name, "GoogleUpdateTaskMachineUA");
        assert!(!t[0].enabled);
        assert_eq!(t[0].trigger.as_deref(), Some("ouverture de session"));
        assert_eq!(t[0].command, r"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe /ua & /installsource scheduler");
        assert_eq!(t[0].image.as_deref(), Some(r"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe"));
        let utf16: Vec<u8> = "<!-- \\A -->".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(decode_output(&utf16), "<!-- \\A -->");
    }
}

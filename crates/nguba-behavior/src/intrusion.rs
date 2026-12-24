//! Étapes d'une intrusion une fois l'attaquant entré : passer
//! administrateur, commander l'ordinateur depuis une autre machine du
//! réseau, voler les mots de passe avec un outil renommé, garder un accès.
//!
//! Ces étapes sont celles que suivent les outils d'attaque pilotés par des
//! agents d'IA comme Decepticon (BitterSecurity), qui reprennent les outils
//! publics des tests d'intrusion. On reconnaît d'abord la **trace laissée sur
//! la victime** (parent, forme de la commande) plutôt que le nom de l'outil,
//! que l'attaquant change facilement.
//!
//! Gravité : `critique` (arrêt) seulement pour des formes sans usage légitime
//! connu ; `haute` ou `moyenne` (alerte) quand un technicien peut faire la
//! même chose.

use crate::exploit::{Finding, ProcStart, Severity};
use crate::hidden::hidden;
use std::sync::OnceLock;

fn base(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).trim_matches('"').to_lowercase()
}

fn mk(rule: &'static str, severity: Severity, mitre: &'static str, title: &str, explanation: String) -> Finding {
    Finding { rule, title: title.into(), explanation, severity, mitre, culprit: None, culprit_pid: None }
}

/// Outils qui donnent les droits du système (débuts de noms).
fn elevation_tools() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| {
        vec![
            hidden!("godpotato"), hidden!("sigmapotato"), hidden!("juicypotato"), hidden!("roguepotato"), hidden!("sweetpotato"),
            hidden!("efspotato"), hidden!("badpotato"), hidden!("rottenpotato"), hidden!("printspoofer"),
        ]
    })
}

/// Outils qui cherchent comment devenir administrateur.
fn audit_tools() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| vec![hidden!("winpeas"), hidden!("sharpup"), hidden!("seatbelt.exe"), hidden!("privesccheck")])
}

/// Outils de vol de mots de passe (débuts de noms).
fn password_tools() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| vec![hidden!("nanodump"), hidden!("handlekatz"), hidden!("sharpdpapi"), hidden!("sharpchrome"), hidden!("lazagne"), hidden!("pypykatz")])
}

/// Commandes internes des outils de vol de mots de passe : elles restent les
/// mêmes quand le fichier est renommé.
fn password_commands() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| vec![hidden!("privilege::debug"), hidden!("kerberos::ptt"), hidden!("kerberos::golden"), hidden!("kerberos::list"), hidden!("dpapi::chrome"), hidden!("vault::cred")])
}

/// Programmes qui ne font que lire ou chercher du texte : citer une commande
/// d'attaque dans leurs arguments n'est pas l'exécuter.
const TEXT_TOOLS: &[&str] = &["findstr.exe", "find.exe", "grep.exe", "rg.exe", "ugrep.exe", "git.exe", "notepad.exe", "notepad++.exe", "code.exe"];

const SHELLS: &[&str] = &["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"];

/// Programmes de Windows qui s'élèvent sans demander, détournés pour contourner l'UAC.
const AUTO_ELEVATED: &[&str] = &["fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe"];

/// Dossiers temporaires ou de passage. `AppData\Roaming` n'y est pas : des
/// logiciels sérieux s'y installent et s'y lancent au démarrage.
fn in_transit_dir(s: &str) -> bool {
    ["\\appdata\\local\\temp\\", "%temp%", "%tmp%", "\\downloads\\", "\\users\\public\\", "\\windows\\temp\\", "\\$recycle.bin\\"].iter().any(|d| s.contains(d))
}

/// Nom tiré au sort par les outils d'exécution à distance : 8 lettres,
/// majuscules et minuscules mélangées (`kXbQzTpa`).
fn random_name(stem: &str) -> bool {
    let b = stem.as_bytes();
    b.len() == 8 && b.iter().all(u8::is_ascii_alphabetic) && b.windows(2).filter(|w| w[0].is_ascii_lowercase() != w[1].is_ascii_lowercase()).count() >= 3
}

/// `C:\Windows\kXbQzTpa.exe` : programme au nom tiré au sort posé à la racine de Windows.
fn random_exe_in_windows(image: &str) -> bool {
    let Some((dir, file)) = image.rsplit_once('\\') else { return false };
    let Some((stem, ext)) = file.rsplit_once('.') else { return false };
    dir.len() == 10 && dir.to_lowercase().ends_with(":\\windows") && ext.eq_ignore_ascii_case("exe") && random_name(stem)
}

/// `... > C:\Windows\Temp\kXbQzTpa.tmp 2>&1` : résultat d'une commande à distance.
fn random_output_file(cmdline: &str) -> bool {
    let l = cmdline.to_ascii_lowercase();
    const DIR: &str = "\\windows\\temp\\";
    l.match_indices(DIR).any(|(i, _)| {
        let rest = &cmdline[i + DIR.len()..];
        rest.split_once('.').is_some_and(|(stem, tail)| random_name(stem) && tail.to_ascii_lowercase().starts_with("tmp"))
    })
}

pub fn evaluate(p: &ProcStart) -> Vec<Finding> {
    let child = base(&p.image);
    let parent = base(&p.parent_image);
    let cmd = p.cmdline.to_lowercase();
    let flat: String = cmd.chars().filter(|c| !matches!(c, ' ' | '"' | '^' | '\'' | '`')).collect();
    let is_ps = matches!(child.as_str(), "powershell.exe" | "pwsh.exe");
    let mut out = Vec::new();

    elevation(p, &child, &parent, &cmd, &flat, is_ps, &mut out);
    remote_execution(p, &child, &parent, &cmd, &mut out);
    passwords(&child, &cmd, &mut out);
    access_kept(&child, &parent, &cmd, &flat, is_ps, &mut out);
    out
}

fn elevation(p: &ProcStart, child: &str, parent: &str, cmd: &str, flat: &str, is_ps: bool, out: &mut Vec<Finding>) {
    // Contournement de la demande d'autorisation (UAC) : un réglage de
    // l'utilisateur détourne un programme de Windows qui s'élève tout seul.
    let writes = (child == "reg.exe" && cmd.contains(" add ")) || (is_ps && (flat.contains("new-item") || flat.contains("set-item") || flat.contains("regadd")));
    let hijacked_class = ["\\software\\classes\\ms-settings\\shell", "\\software\\classes\\mscfile\\shell"].iter().any(|k| flat.replace('/', "\\").contains(k));
    let child_dir_windows = p.image.to_lowercase().contains(":\\windows\\") && !in_transit_dir(&p.image.to_lowercase());
    let spawned = AUTO_ELEVATED.contains(&parent) && !p.image.is_empty() && (SHELLS.contains(&child) || !child_dir_windows);
    if (writes && hijacked_class) || spawned {
        let how = if spawned { format!("« {parent} », un programme de Windows, a lancé « {child} » avec les droits administrateur") } else { format!("« {child} » modifie un réglage qui détourne un programme de Windows") };
        out.push(mk(
            "uac_bypass",
            Severity::Critique,
            "T1548.002",
            "Passage en administrateur sans autorisation",
            format!("{how}, sans que Windows vous demande votre accord. C'est une technique connue pour prendre le contrôle complet de l'ordinateur."),
        ));
    }
    let named = |t: &[String]| t.iter().any(|n| child.starts_with(n.as_str()));
    if named(elevation_tools()) {
        out.push(mk(
            "privilege_tool",
            Severity::Critique,
            "T1134.001",
            "Outil qui prend les droits du système",
            format!("« {child} » est un outil d'attaque connu : il transforme un accès limité en contrôle complet de l'ordinateur."),
        ));
    } else if named(audit_tools()) {
        out.push(mk(
            "privilege_audit",
            Severity::Haute,
            "T1082",
            "Recherche d'un moyen de devenir administrateur",
            format!("« {child} » passe l'ordinateur en revue pour trouver une faiblesse qui donnerait les droits administrateur. Normal seulement si vous faites vous-même un test de sécurité."),
        ));
    }
    // Service redirigé vers un programme de passage.
    if child == "sc.exe" && (cmd.contains(" config ") || cmd.contains(" create ")) && cmd.contains("binpath") && in_transit_dir(cmd) {
        out.push(mk(
            "service_hijack",
            Severity::Haute,
            "T1543.003",
            "Service Windows détourné",
            "Un service de Windows est créé ou modifié pour lancer un programme placé dans un dossier temporaire ou de téléchargement. Ce programme démarrerait avec tous les droits.".into(),
        ));
    }
}

fn remote_execution(p: &ProcStart, child: &str, parent: &str, cmd: &str, out: &mut Vec<Finding>) {
    // Le résultat est renvoyé par un partage administratif de la machine elle-même.
    let admin_share = ["\\\\127.0.0.1\\admin$", "\\\\127.0.0.1\\c$", "\\\\localhost\\admin$", "\\\\localhost\\c$"].iter().any(|s| cmd.contains(s));
    let shell = SHELLS.contains(&child);
    let how = match parent {
        "wmiprvse.exe" if shell && admin_share => Some((Severity::Critique, "T1047", "par WMI")),
        "services.exe" if shell && (admin_share || cmd.contains("\\\\.\\pipe\\")) => Some((Severity::Critique, "T1569.002", "par un service créé à distance")),
        "services.exe" if random_exe_in_windows(&p.image) => Some((Severity::Haute, "T1569.002", "par un service temporaire au nom tiré au sort")),
        "svchost.exe" if child == "cmd.exe" && random_output_file(&p.cmdline) => Some((Severity::Critique, "T1053.005", "par une tâche planifiée créée à distance")),
        "wsmprovhost.exe" => Some((Severity::Haute, "T1021.006", "par une session PowerShell à distance (WinRM)")),
        "wmiprvse.exe" if shell => Some((Severity::Moyenne, "T1047", "par WMI")),
        _ if child == "wsmprovhost.exe" => Some((Severity::Moyenne, "T1021.006", "par une session PowerShell à distance (WinRM)")),
        _ => None,
    };
    if let Some((sev, mitre, via)) = how {
        let advice = if sev == Severity::Critique {
            "La forme de la commande est celle des outils d'intrusion : quelqu'un possède sans doute un mot de passe de cet ordinateur. Changez-le."
        } else {
            "Normal si vous ou votre service informatique administrez cet ordinateur à distance ; sinon, quelqu'un y a accès."
        };
        out.push(mk("remote_exec", sev, mitre, "Commande lancée depuis un autre ordinateur", format!("« {child} » a été lancé {via}. {advice}")));
    }
}

fn passwords(child: &str, cmd: &str, out: &mut Vec<Finding>) {
    if TEXT_TOOLS.contains(&child) {
        return;
    }
    let has = |s: &str| cmd.contains(s);
    let named = password_tools().iter().any(|n| child.starts_with(n.as_str()));
    let command = password_commands().iter().any(|c| has(c));
    // Demande ou injection de tickets d'authentification, quel que soit le nom du programme.
    let ticket = [hidden!("asktgt"), hidden!("asktgs"), hidden!("s4u")].iter().any(|v| cmd.split_whitespace().any(|t| t == v.as_str())) && has("/user:") && ["/rc4:", "/aes256:", "/ptt", "/ticket:"].iter().any(|a| has(a))
        || cmd.split_whitespace().any(|t| t == "ptt") && has("/ticket:");
    // Copie de la mémoire d'un processus vers un fichier, options propres à ces outils.
    let dump = has(".dmp") && (has("--fork") && has("--write") || has("--pid:") && has("--outfile:"));
    if named || command || ticket || dump {
        out.push(mk(
            "password_theft",
            Severity::Critique,
            "T1003",
            "Outil de vol de mots de passe",
            format!("« {child} » se comporte comme un outil connu de vol de mots de passe ou de sessions Windows, même s'il a changé de nom."),
        ));
    }
    let has = |s: &str| cmd.replace('"', " ").contains(s);
    if child == "reg.exe" && has(" save ") && (has("hklm\\system ") || has("hkey_local_machine\\system ") || has("hkey_local_machine\\security ")) {
        out.push(mk(
            "hive_copy",
            Severity::Haute,
            "T1003.002",
            "Copie des données secrètes de Windows",
            "Une partie de la base de registre qui permet de déchiffrer les mots de passe de l'ordinateur est copiée dans un fichier. Certains logiciels de sauvegarde le font ; les voleurs de mots de passe aussi.".into(),
        ));
    }
}

fn access_kept(child: &str, parent: &str, cmd: &str, flat: &str, is_ps: bool, out: &mut Vec<Finding>) {
    let has = |s: &str| cmd.contains(s);
    // Accès à distance installé en silence. Lancé par le logiciel lui-même
    // (bouton « Installer », mise à jour), c'est normal.
    let quiet_msi = child == "msiexec.exe" && (has("/q") || has("-q")) && ["screenconnect", "ateraagent", "anydesk", "teamviewer", "splashtop"].iter().any(|n| has(n));
    let anydesk = (child.starts_with("anydesk") || has("--start-with-win")) && child != parent && !parent.starts_with("anydesk") && (has("--install") && has("--silent") || has("--set-password"));
    let rustdesk = child.starts_with("rustdesk") && !parent.starts_with("rustdesk") && (has("--silent-install") || has("--password"));
    if quiet_msi || anydesk || rustdesk {
        out.push(mk(
            "hidden_remote_access",
            Severity::Haute,
            "T1219",
            "Accès à distance installé en silence",
            "Un logiciel de prise de contrôle à distance est installé ou réglé sans fenêtre. Si ce n'est pas vous ou votre technicien, quelqu'un pourra revenir sur cet ordinateur : désinstallez-le.".into(),
        ));
    }
    // net.exe relance net1.exe avec la même commande : une seule alerte.
    let net = child == "net.exe" || (child == "net1.exe" && parent != "net.exe");
    let to_admins = net && has(" localgroup ") && has("/add") && ["administra", "admins", "remote desktop", "bureau à distance"].iter().any(|g| has(g))
        || is_ps && flat.contains("add-localgroupmember") && (flat.contains("administra") || flat.contains("s-1-5-32-544"));
    let new_user = net && has(" user ") && has("/add") || is_ps && flat.contains("new-localuser");
    if to_admins {
        out.push(mk(
            "account_admin",
            Severity::Haute,
            "T1098",
            "Compte ajouté aux administrateurs",
            "Un compte vient de recevoir les droits d'administrateur ou d'accès à distance. Si ce n'est pas vous, retirez-le dans Paramètres > Comptes.".into(),
        ));
    } else if new_user {
        out.push(mk(
            "account_created",
            Severity::Moyenne,
            "T1136.001",
            "Nouveau compte Windows créé",
            "Un compte utilisateur est créé par une commande. Les pirates font cela pour pouvoir revenir. Si ce n'est ni vous ni un logiciel que vous installez, supprimez-le dans Paramètres > Comptes.".into(),
        ));
    }
    if child == "reg.exe" && has(" add ") && has("\\currentversion\\run") && in_transit_dir(cmd) {
        out.push(mk(
            "persistence_run",
            Severity::Haute,
            "T1547.001",
            "Démarrage automatique d'un programme suspect",
            "Un programme placé dans un dossier temporaire ou de téléchargement est réglé pour démarrer avec Windows.".into(),
        ));
    }
}

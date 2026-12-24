//! Autoprotection du service (sans pilote noyau) :
//! - le processus du service refuse l'arrêt et l'injection aux programmes non SYSTEM ;
//! - le dossier de données (%ProgramData%\Nguba) n'est modifiable que par
//!   SYSTEM et les administrateurs (sauf le dépôt dans la quarantaine) ;
//! - le programme du service est placé dans %ProgramFiles% (jamais lancé en SYSTEM
//!   depuis un dossier modifiable par un utilisateur) ;
//! - Windows relance le service s'il est tué, et le service le signale au redémarrage.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

/// Fichier témoin : présent tant que le service tourne. S'il existe au
/// démarrage, le service précédent n'a pas été arrêté proprement.
const MARKER: &str = "service.running";

/// Ce que le service précédent avait noté dans le fichier témoin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousRun {
    pub pid: u32,
    pub started: u64,
    /// Dernier signe de vie (mis à jour chaque minute).
    pub last_alive: u64,
}

fn now() -> u64 {
    nguba_monitor::now_secs()
}

fn write_marker(m: &Path, started: u64) {
    let body = format!("{{\"pid\":{},\"started\":{started},\"alive\":{}}}", std::process::id(), now());
    let tmp = m.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, m);
    }
}

fn read_marker(m: &Path) -> Option<PreviousRun> {
    let text = std::fs::read_to_string(m).ok()?;
    let mtime = std::fs::metadata(m).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    if let Ok(v @ serde_json::Value::Object(_)) = serde_json::from_str::<serde_json::Value>(&text) {
        let g = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        return Some(PreviousRun { pid: g("pid") as u32, started: g("started"), last_alive: g("alive").max(mtime) });
    }
    // Ancien format (0.14 à 0.17) : seulement le numéro de processus, écrit au démarrage.
    Some(PreviousRun { pid: text.trim().parse().unwrap_or(0), started: mtime, last_alive: mtime })
}

/// Note le démarrage. Renvoie le service précédent s'il ne s'est pas arrêté proprement.
pub fn begin(data: &Path) -> Option<PreviousRun> {
    let m = data.join(MARKER);
    let prev = if m.exists() { read_marker(&m) } else { None };
    write_marker(&m, now());
    prev
}

/// Signe de vie : à appeler régulièrement tant que la protection tourne.
pub fn heartbeat(data: &Path, started: u64) {
    let m = data.join(MARKER);
    if m.exists() {
        write_marker(&m, started);
    }
}

/// Note un arrêt normal (ou demandé : arrêt du service, de Windows, mise à jour).
pub fn end(data: &Path) {
    let _ = std::fs::remove_file(data.join(MARKER));
}

const PLANNED: &str = "stop.planned";

/// Note qu'un arrêt de la protection va être demandé (mise à jour de NGUBA,
/// réparation du service...) : s'il se passe mal, ce ne sera pas pris pour une attaque.
pub fn plan_stop(data: &Path, reason: &str) {
    let _ = std::fs::write(data.join(PLANNED), format!("{{\"time\":{},\"reason\":{}}}", now(), serde_json::Value::String(reason.into())));
}

/// Arrêt prévu dans les 15 dernières minutes : renvoie sa raison (et l'efface).
pub fn take_planned_stop(data: &Path) -> Option<String> {
    let p = data.join(PLANNED);
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).ok()?).ok()?;
    let _ = std::fs::remove_file(&p);
    let t = v.get("time")?.as_u64()?;
    (now().saturating_sub(t) < 900).then(|| v.get("reason").and_then(|r| r.as_str()).unwrap_or("").to_string())
}

/// Emplacement sûr du programme du service : %ProgramFiles%\NGUBA.
/// `None` si l'exécutable courant y est déjà (installation classique).
pub fn secure_target(exe: &Path, program_files: Option<&Path>) -> Option<PathBuf> {
    let pf = program_files?;
    let low = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
    let pfs = low(pf).trim_end_matches('\\').to_string() + "\\";
    if low(exe).starts_with(&pfs) {
        return None;
    }
    Some(pf.join("NGUBA").join(exe.file_name()?))
}

/// Les deux fichiers sont-ils identiques ?
pub fn same_file_content(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) if ma.len() == mb.len() => std::fs::read(a).ok() == std::fs::read(b).ok(),
        _ => false,
    }
}

/// SDDL du processus : SYSTEM tout ; administrateurs : seulement interroger
/// (nom, état). Un programme d'utilisateur ne peut ni l'arrêter ni s'y injecter.
pub const PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x1000;;;BA)";
/// SDDL du dossier de données : SYSTEM et administrateurs tout, utilisateurs lecture.
pub const DATA_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// SDDL du coffre anti-rançongiciel : SYSTEM et administrateurs seulement
/// (un programme de l'utilisateur ne peut ni lire ni chiffrer les copies).
pub const VAULT_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Quarantaine : les utilisateurs peuvent y déposer un fichier (analyse manuelle),
/// le créateur garde la main sur ce qu'il a déposé. Les contenus isolés par le
/// service restent fermés ; seules les fiches `.json` sont ensuite ouvertes en
/// lecture, une par une (`Quarantine::share_metadata`).
pub const QUARANTINE_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1201bf;;;BU)(A;OICIIO;FA;;;CO)";

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    /// Applique `f` à la DACL décrite par `sddl`.
    fn with_dacl(sddl: &str, f: impl FnOnce(*const ACL) -> u32) -> Result<(), String> {
        let w = wide(std::ffi::OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY : chaînes terminées par zéro, pointeurs de sortie valides ; `sd` libéré par LocalFree.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
                return Err(format!("SDDL invalide : {}", std::io::Error::last_os_error()));
            }
            let (mut present, mut defaulted) = (0, 0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let r = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
                Err(std::io::Error::last_os_error().to_string())
            } else {
                match f(dacl) {
                    ERROR_SUCCESS => Ok(()),
                    e => Err(std::io::Error::from_raw_os_error(e as i32).to_string()),
                }
            };
            LocalFree(sd as _);
            r
        }
    }

    pub fn harden_process() -> Result<(), String> {
        with_dacl(super::PROCESS_SDDL, |dacl| unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        })
    }

    pub fn harden_path(path: &Path, sddl: &str) -> Result<(), String> {
        let w = wide(path.as_os_str());
        with_dacl(sddl, |dacl| unsafe {
            SetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        })
    }
}

#[cfg(windows)]
pub use imp::{harden_path, harden_process};

#[cfg(not(windows))]
pub fn harden_process() -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
pub fn harden_path(_path: &Path, _sddl: &str) -> Result<(), String> {
    Ok(())
}

/// Protège le dossier de données et sa quarantaine. Renvoie les erreurs éventuelles.
pub fn harden_data(data: &Path) -> Vec<String> {
    let mut errs = Vec::new();
    if let Err(e) = harden_path(data, DATA_SDDL) {
        errs.push(format!("{} : {e}", data.display()));
    }
    let q = data.join("Quarantine");
    let _ = std::fs::create_dir_all(&q);
    if let Err(e) = harden_path(&q, QUARANTINE_SDDL) {
        errs.push(format!("{} : {e}", q.display()));
    }
    // Répare aussi les fiches créées par les versions précédentes, illisibles
    // pour l'interface (« Accès refusé » dans l'écran Quarantaine).
    match nguba_engine::quarantine::Quarantine::open(&q) {
        Ok(v) => errs.extend(v.share_metadata()),
        Err(e) => errs.push(format!("{} : {e}", q.display())),
    }
    let v = nguba_monitor::vault::vault_dir(data);
    let _ = std::fs::create_dir_all(&v);
    if let Err(e) = harden_path(&v, VAULT_SDDL) {
        errs.push(format!("{} : {e}", v.display()));
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_detects_abnormal_stop() {
        let d = std::env::temp_dir().join(format!("nguba-sp-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let _ = std::fs::remove_file(d.join(MARKER));
        assert!(begin(&d).is_none(), "premier démarrage : rien d'anormal");
        heartbeat(&d, 5);
        let prev = begin(&d).expect("le témoin est resté : arrêt anormal");
        assert_eq!(prev.pid, std::process::id());
        assert_eq!(prev.started, 5);
        assert!(prev.last_alive >= 5);
        end(&d);
        assert!(begin(&d).is_none());
        // Ancien format : un simple numéro de processus.
        std::fs::write(d.join(MARKER), "1234").unwrap();
        assert_eq!(begin(&d).unwrap().pid, 1234);
        plan_stop(&d, "mise à jour vers 0.18.0");
        assert_eq!(take_planned_stop(&d).as_deref(), Some("mise à jour vers 0.18.0"));
        assert_eq!(take_planned_stop(&d), None);
        end(&d);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn secure_location() {
        let pf = Path::new(r"C:\Program Files");
        assert_eq!(secure_target(Path::new(r"C:\Program Files\NGUBA\nguba-service.exe"), Some(pf)), None);
        assert_eq!(secure_target(Path::new(r"c:\program files\autre\nguba-service.exe"), Some(pf)), None);
        let t = secure_target(Path::new(r"C:\Nguba\nguba-service.exe"), Some(pf)).unwrap();
        assert!(t.to_string_lossy().ends_with("nguba-service.exe"));
        assert!(t.starts_with(pf));
        assert_eq!(secure_target(Path::new(r"C:\x\a.exe"), None), None);
    }

    /// ACE d'une chaîne SDDL : (type, drapeaux, droits, compte).
    fn aces(sddl: &str) -> Vec<(String, String, u32, String)> {
        sddl.split('(')
            .skip(1)
            .map(|a| {
                let f: Vec<&str> = a.trim_end_matches(')').split(';').collect();
                let rights = match f[2] {
                    "GA" | "FA" => 0x1f01ff | 0x1000_0000,
                    r => u32::from_str_radix(r.trim_start_matches("0x"), 16).expect(r),
                };
                (f[0].to_string(), f[1].to_string(), rights, f[5].to_string())
            })
            .collect()
    }

    /// Comptes non privilégiés : utilisateurs, tout le monde, utilisateurs
    /// authentifiés, interactifs, invités, anonymes.
    const UNPRIVILEGED: [&str; 6] = ["BU", "WD", "AU", "IU", "BG", "AN"];

    /// Tests d'intrusion : un utilisateur standard ne peut ni modifier la
    /// configuration, ni les règles, ni le journal (tentatives d'altération
    /// de la configuration par un programme non administrateur).
    #[test]
    fn data_folder_is_read_only_for_users() {
        assert!(DATA_SDDL.starts_with("D:P"), "DACL protégée (pas d'héritage d'en haut)");
        const WRITE: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x4000_0000 | 0x1000_0000;
        for (t, _, rights, who) in aces(DATA_SDDL) {
            if t == "A" && UNPRIVILEGED.contains(&who.as_str()) {
                assert_eq!(rights & WRITE, 0, "{who} a un droit d'écriture : {rights:#x}");
            }
        }
        assert!(aces(DATA_SDDL).iter().any(|a| a.3 == "SY" && a.2 & 0x1000_0000 != 0));
    }

    #[test]
    fn vault_is_closed_to_users() {
        assert!(VAULT_SDDL.starts_with("D:P"));
        for (t, _, _, who) in aces(VAULT_SDDL) {
            assert!(!(t == "A" && UNPRIVILEGED.contains(&who.as_str())), "{who} a accès au coffre");
        }
    }

    /// Un utilisateur peut déposer dans la quarantaine, mais ni supprimer ni
    /// modifier les éléments des autres (pas de droit hérité, pas de
    /// suppression d'enfant, pas de changement de droits).
    #[test]
    fn quarantine_drop_box_cannot_touch_other_items() {
        assert!(QUARANTINE_SDDL.starts_with("D:P"));
        for (t, flags, rights, who) in aces(QUARANTINE_SDDL) {
            if t == "A" && UNPRIVILEGED.contains(&who.as_str()) {
                assert!(!flags.contains("OI") && !flags.contains("CI"), "{who} : droit hérité par les éléments");
                assert_eq!(rights & (0x40 | 0x10000 | 0x40000 | 0x80000), 0, "{who} : suppression ou changement de droits");
            }
        }
    }

    /// Arrêt ou suspension du service par un programme : seul SYSTEM a les
    /// droits ; les administrateurs ne peuvent qu'interroger le processus.
    #[test]
    fn service_process_cannot_be_killed_or_injected() {
        assert!(PROCESS_SDDL.starts_with("D:P"));
        const TERMINATE: u32 = 0x1;
        const CREATE_THREAD: u32 = 0x2;
        const VM_WRITE: u32 = 0x20;
        const VM_OPERATION: u32 = 0x8;
        const DUP_HANDLE: u32 = 0x40;
        const SET_INFO: u32 = 0x200;
        const SUSPEND_RESUME: u32 = 0x800;
        let danger = TERMINATE | CREATE_THREAD | VM_WRITE | VM_OPERATION | DUP_HANDLE | SET_INFO | SUSPEND_RESUME | 0x40000 | 0x80000;
        for (t, _, rights, who) in aces(PROCESS_SDDL) {
            if t == "A" && who != "SY" {
                assert_eq!(rights & danger, 0, "{who} peut arrêter, suspendre ou injecter : {rights:#x}");
            }
        }
    }
}

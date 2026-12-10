//! Autoprotection du service (sans pilote noyau) :
//! - le processus du service refuse l'arrêt et l'injection aux programmes non SYSTEM ;
//! - le dossier de données (%ProgramData%\CubicDefender) n'est modifiable que par
//!   SYSTEM et les administrateurs (sauf le dépôt dans la quarantaine) ;
//! - le programme du service est placé dans %ProgramFiles% (jamais lancé en SYSTEM
//!   depuis un dossier modifiable par un utilisateur) ;
//! - Windows relance le service s'il est tué, et le service le signale au redémarrage.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

/// Fichier témoin : présent tant que le service tourne. S'il existe au
/// démarrage, le service précédent n'a pas été arrêté proprement.
const MARKER: &str = "service.running";

/// Note le démarrage. Renvoie `true` si l'arrêt précédent était anormal.
pub fn begin(data: &Path) -> bool {
    let m = data.join(MARKER);
    let dirty = m.exists();
    let _ = std::fs::write(&m, std::process::id().to_string());
    dirty
}

/// Note un arrêt normal.
pub fn end(data: &Path) {
    let _ = std::fs::remove_file(data.join(MARKER));
}

/// Emplacement sûr du programme du service : %ProgramFiles%\CUBIC DEFENDER.
/// `None` si l'exécutable courant y est déjà (installation classique).
pub fn secure_target(exe: &Path, program_files: Option<&Path>) -> Option<PathBuf> {
    let pf = program_files?;
    let low = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
    let pfs = low(pf).trim_end_matches('\\').to_string() + "\\";
    if low(exe).starts_with(&pfs) {
        return None;
    }
    Some(pf.join("CUBIC DEFENDER").join(exe.file_name()?))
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
/// Quarantaine : les utilisateurs peuvent y déposer un fichier (analyse manuelle),
/// le créateur garde la main sur ce qu'il a déposé.
/// SDDL du coffre anti-rançongiciel : SYSTEM et administrateurs seulement
/// (un programme de l'utilisateur ne peut ni lire ni chiffrer les copies).
pub const VAULT_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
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
    let v = cubic_monitor::vault::vault_dir(data);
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
        let d = std::env::temp_dir().join(format!("cubic-sp-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(!begin(&d), "premier démarrage : rien d'anormal");
        assert!(begin(&d), "le témoin est resté : arrêt anormal");
        end(&d);
        assert!(!begin(&d));
        end(&d);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn secure_location() {
        let pf = Path::new(r"C:\Program Files");
        assert_eq!(secure_target(Path::new(r"C:\Program Files\CUBIC DEFENDER\cubic-defender-service.exe"), Some(pf)), None);
        assert_eq!(secure_target(Path::new(r"c:\program files\autre\cubic-defender-service.exe"), Some(pf)), None);
        let t = secure_target(Path::new(r"C:\CubicDefender\cubic-defender-service.exe"), Some(pf)).unwrap();
        assert!(t.to_string_lossy().ends_with("cubic-defender-service.exe"));
        assert!(t.starts_with(pf));
        assert_eq!(secure_target(Path::new(r"C:\x\a.exe"), None), None);
    }
}

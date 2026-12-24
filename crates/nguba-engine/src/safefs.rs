//! Opérations de fichiers sûres pour un processus privilégié (service SYSTEM,
//! outil lancé en administrateur) qui travaille dans des dossiers modifiables
//! par un utilisateur (Documents, Bureau, Téléchargements…).
//!
//! Attaque visée (constat CD-02 du rapport de pentest) : un programme de
//! l'utilisateur remplace un sous-dossier par une jonction ou un lien
//! symbolique vers un dossier système, au bon moment, pour que le service
//! écrive, déplace ou supprime un fichier protégé à sa place.
//!
//! Règles appliquées ici :
//! 1. aucun composant du chemin ne doit être un lien ou une jonction ;
//! 2. chaque fichier est ouvert **une fois**, puis on vérifie sur le handle
//!    ouvert que son chemin réel est bien le chemin attendu (un lien glissé
//!    avant l'ouverture est donc détecté, même s'il a été retiré depuis) ;
//! 3. la lecture et la suppression se font sur ce même handle ;
//! 4. une écriture passe par un fichier temporaire créé (jamais ouvert s'il
//!    existe) dans le dossier de destination, vérifié, puis renommé : si le
//!    dossier a été échangé entre-temps, le renommage ne trouve pas le
//!    temporaire et échoue.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

fn refused(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

fn absolute(p: &Path) -> io::Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

/// Forme comparable d'un chemin (préfixes `\\?\` retirés, casse ignorée sous Windows).
pub fn normalize(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    if cfg!(windows) {
        let s = s.replace('/', "\\");
        let s = if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{r}")
        } else if let Some(r) = s.strip_prefix(r"\\?\") {
            r.to_string()
        } else {
            s
        };
        s.trim_end_matches('\\').to_lowercase()
    } else {
        let t = s.trim_end_matches('/');
        if t.is_empty() { "/".into() } else { t.to_string() }
    }
}

/// Refuse un chemin contenant `..` ou dont un composant existant est un lien
/// symbolique ou une jonction.
pub fn check_no_links(path: &Path) -> io::Result<()> {
    let path = absolute(path)?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(refused(format!("{} : « .. » refusé", path.display())));
    }
    let mut cur = PathBuf::new();
    for c in path.components() {
        cur.push(c.as_os_str());
        if matches!(c, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(refused(format!("{} est un lien ou une jonction : opération refusée", cur.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Chemin réel de l'objet ouvert.
#[cfg(windows)]
pub fn final_path(f: &File) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: handle valide (emprunté à `f`), tampon de la taille annoncée.
        let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle() as _, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])));
        }
        buf.resize(n + 1, 0);
    }
}

#[cfg(unix)]
pub fn final_path(f: &File) -> io::Result<PathBuf> {
    use std::os::unix::io::AsRawFd;
    fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// Forme longue d'un chemin écrit avec des noms courts 8.3 (`RUNNER~1`).
/// `GetLongPathNameW` lit chaque nom dans son dossier sans suivre les
/// jonctions : un lien glissé dans le chemin reste donc visible.
#[cfg(windows)]
fn long_path(p: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: chaîne terminée par zéro, tampon de la taille annoncée.
    let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return p.to_path_buf();
    }
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))
}

#[cfg(not(windows))]
fn long_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}

/// Vérifie que le handle désigne bien `expected` (et pas la cible d'un lien).
pub fn verify_handle(f: &File, expected: &Path) -> io::Result<()> {
    let real = final_path(f)?;
    let exp = absolute(expected)?;
    if normalize(&real) != normalize(&exp) && normalize(&real) != normalize(&long_path(&exp)) {
        return Err(refused(format!(
            "{} pointe en réalité vers {} (lien ou jonction) : opération refusée",
            exp.display(),
            real.display()
        )));
    }
    if f.metadata()?.file_type().is_symlink() {
        return Err(refused(format!("{} est un lien : opération refusée", exp.display())));
    }
    Ok(())
}

fn open_checked(path: &Path, delete: bool) -> io::Result<File> {
    check_no_links(path)?;
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
        o.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        if delete {
            o.access_mode(FILE_GENERIC_READ | DELETE);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = delete;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    let f = o.open(path)?;
    verify_handle(&f, path)?;
    if !f.metadata()?.is_file() {
        return Err(refused(format!("{} n'est pas un fichier", path.display())));
    }
    Ok(f)
}

/// Lit un fichier situé dans un dossier d'utilisateur sans suivre de lien.
pub fn read_verified(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = open_checked(path, false)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Lit puis supprime un fichier (mise en quarantaine, mise de côté), en
/// supprimant exactement l'objet vérifié.
pub fn take_verified(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = open_checked(path, true)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    delete_handle(&f, path)?;
    Ok(buf)
}

/// Droits d'une fiche de quarantaine : SYSTEM, administrateurs et créateur
/// tout, utilisateurs lecture seule.
pub const SHARED_READ_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;BU)";

/// Rend un fichier lisible (et seulement lisible) par les utilisateurs.
///
/// Appelé par le service dans un dossier où un utilisateur peut déposer des
/// éléments : les droits sont posés sur le handle vérifié, jamais par le
/// chemin, et un lien, une jonction ou un fichier à plusieurs noms (lien
/// physique) est refusé. Sinon un faux élément ferait ouvrir la lecture d'un
/// fichier protégé situé ailleurs.
#[cfg(windows)]
pub fn share_read_only(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    };

    check_no_links(path)?;
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    verify_handle(&f, path)?;
    if !f.metadata()?.is_file() {
        return Err(refused(format!("{} n'est pas un fichier", path.display())));
    }
    // SAFETY: structure de sortie valide (que des entiers), handle ouvert.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1 {
        return Err(refused(format!("{} a plusieurs noms (lien physique) : opération refusée", path.display())));
    }
    let sddl: Vec<u16> = std::ffi::OsStr::new(SHARED_READ_SDDL).encode_wide().chain(Some(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: chaîne terminée par zéro, pointeurs de sortie valides ; `sd` libéré par LocalFree
    // après le dernier usage de `dacl`, qui pointe dedans.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let res = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            Err(io::Error::last_os_error())
        } else {
            match SetSecurityInfo(
                f.as_raw_handle() as _,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            ) {
                ERROR_SUCCESS => Ok(()),
                e => Err(io::Error::from_raw_os_error(e as i32)),
            }
        };
        LocalFree(sd as _);
        res
    }
}

/// Lit un fichier et dit s'il appartient au système ou au groupe des
/// administrateurs : un utilisateur ordinaire ne peut pas créer un tel fichier,
/// donc pas le falsifier. Un lien (symbolique, jonction ou physique) ne compte
/// jamais comme fichier du système.
#[cfg(windows)]
pub fn read_with_owner(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_OPEN_REPARSE_POINT};

    let mut f = OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    if verify_handle(&f, path).is_err() {
        return Ok((data, false));
    }
    // SAFETY: structure de sortie valide (que des entiers), handle ouvert.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 || info.nNumberOfLinks != 1 {
        return Ok((data, false));
    }
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: handle ouvert en lecture (READ_CONTROL compris), pointeurs de sortie
    // valides ; `owner` pointe dans `sd`, libéré après son dernier usage.
    let trusted = unsafe {
        let r = GetSecurityInfo(
            f.as_raw_handle() as _,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        let ok = r == ERROR_SUCCESS
            && !owner.is_null()
            && (IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0);
        if !sd.is_null() {
            LocalFree(sd as _);
        }
        ok
    };
    Ok((data, trusted))
}

#[cfg(not(windows))]
pub fn read_with_owner(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    Ok((fs::read(path)?, false))
}

#[cfg(not(windows))]
pub fn share_read_only(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn delete_handle(f: &File, _path: &Path) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO};
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: handle ouvert avec le droit DELETE, structure de la bonne taille.
    let ok = unsafe {
        SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfo, &info as *const _ as *const _, std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn delete_handle(f: &File, path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().ok_or_else(|| refused("pas de dossier parent".into()))?;
    let name = path.file_name().ok_or_else(|| refused("nom de fichier vide".into()))?;
    let dir = open_dir_verified(parent)?;
    let cname = std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let me = f.metadata()?;
    // Le nom désigne-t-il toujours l'objet vérifié ?
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    use std::os::unix::io::AsRawFd;
    // SAFETY: descripteur de dossier valide, nom terminé par zéro, structure initialisée.
    if unsafe { libc::fstatat(dir.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.st_ino != me.ino() || st.st_dev != me.dev() {
        return Err(refused(format!("{} a été remplacé pendant l'opération", path.display())));
    }
    // SAFETY: idem.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn open_dir_verified(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    check_no_links(dir)?;
    let d = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir)?;
    let real = final_path(&d)?;
    if normalize(&real) != normalize(&absolute(dir)?) {
        return Err(refused(format!("{} pointe en réalité vers {} : opération refusée", dir.display(), real.display())));
    }
    Ok(d)
}

/// Crée les dossiers manquants sans jamais passer par un lien ou une jonction.
pub fn create_dirs_no_links(dir: &Path) -> io::Result<()> {
    let dir = absolute(dir)?;
    check_no_links(&dir)?;
    let mut cur = PathBuf::new();
    for c in dir.components() {
        cur.push(c.as_os_str());
        if matches!(c, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Err(refused(format!("{} est un lien ou une jonction", cur.display()))),
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(refused(format!("{} n'est pas un dossier", cur.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
    check_no_links(&dir)
}

fn tmp_name(dest: &Path) -> std::ffi::OsString {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let base = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    format!(".{base}.{}-{n}.nguba-tmp", std::process::id()).into()
}

/// Écrit `data` dans `dest` (remplace le fichier s'il existe) sans suivre de
/// lien. `overwrite = false` refuse d'écraser un fichier existant.
pub fn write_verified(dest: &Path, data: &[u8], overwrite: bool) -> io::Result<()> {
    let dest = absolute(dest)?;
    let parent = dest.parent().ok_or_else(|| refused("pas de dossier parent".into()))?.to_path_buf();
    create_dirs_no_links(&parent)?;
    check_no_links(&dest)?;
    if let Ok(m) = fs::symlink_metadata(&dest) {
        if !overwrite {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} existe déjà", dest.display())));
        }
        if !m.is_file() {
            return Err(refused(format!("{} n'est pas un fichier", dest.display())));
        }
        // Un fichier en lecture seule (posé par un rançongiciel) empêcherait le remplacement.
        if m.permissions().readonly() {
            let mut p = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = fs::set_permissions(&dest, p);
        }
    }
    let tmp = parent.join(tmp_name(&dest));
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(&tmp)?;
    let res = (|| {
        verify_handle(&f, &tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if overwrite {
            fs::rename(&tmp, &dest)
        } else {
            rename_noreplace(&tmp, &dest)
        }
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Renommage qui échoue si la destination existe (pas de course entre test et action).
#[cfg(windows)]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let w = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let (a, b) = (w(from), w(to));
    // SAFETY: chaînes terminées par zéro, vivantes pendant l'appel ; flags 0 = pas d'écrasement.
    if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    fs::remove_file(from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_files_work() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("docs").join("a.txt");
        write_verified(&f, b"un", false).unwrap();
        assert!(write_verified(&f, b"deux", false).is_err(), "pas d'écrasement demandé");
        write_verified(&f, b"deux", true).unwrap();
        assert_eq!(read_verified(&f).unwrap(), b"deux");
        assert_eq!(take_verified(&f).unwrap(), b"deux");
        assert!(!f.exists());
        // Aucun temporaire oublié.
        assert_eq!(fs::read_dir(d.path().join("docs")).unwrap().count(), 0);
    }

    #[test]
    fn dotdot_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(check_no_links(&d.path().join("a").join("..").join("b")).is_err());
    }

    /// Les utilisateurs lisent la fiche, sans aucun droit d'écriture.
    #[test]
    fn shared_metadata_is_read_only_for_users() {
        assert!(SHARED_READ_SDDL.starts_with("D:P("));
        let others: Vec<&str> = SHARED_READ_SDDL.split('(').skip(1).filter(|a| !["SY)", "BA)", "OW)"].iter().any(|w| a.ends_with(w))).collect();
        assert_eq!(others, ["A;;FR;;;BU)"]);
    }

    /// Un lien physique vers un fichier d'ailleurs ne doit pas en ouvrir la lecture.
    #[cfg(windows)]
    #[test]
    fn sharing_refuses_hard_links_and_folders() {
        let d = tempfile::tempdir().unwrap();
        let secret = d.path().join("secret.txt");
        fs::write(&secret, b"secret").unwrap();
        share_read_only(&secret).unwrap();
        let piege = d.path().join("piege.json");
        fs::hard_link(&secret, &piege).unwrap();
        assert_eq!(share_read_only(&piege).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        fs::create_dir(d.path().join("dossier.json")).unwrap();
        assert!(share_read_only(&d.path().join("dossier.json")).is_err());
    }

    #[cfg(unix)]
    mod attacks {
        use super::super::*;
        use std::os::unix::fs::symlink;

        /// Dossier « système » que l'utilisateur ne doit pas pouvoir faire toucher.
        fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
            let d = tempfile::tempdir().unwrap();
            let system = d.path().join("system");
            fs::create_dir(&system).unwrap();
            fs::write(system.join("victime.dll"), b"ORIGINAL").unwrap();
            let docs = d.path().join("docs");
            fs::create_dir(&docs).unwrap();
            (d, system, docs)
        }

        #[test]
        fn directory_link_swapped_in_is_refused_for_every_operation() {
            let (_d, system, docs) = setup();
            symlink(&system, docs.join("sous-dossier")).unwrap();
            let p = docs.join("sous-dossier").join("victime.dll");
            assert!(read_verified(&p).is_err());
            assert!(take_verified(&p).is_err());
            assert!(write_verified(&p, b"PIEGE", true).is_err());
            assert!(write_verified(&docs.join("sous-dossier").join("nouveau.dll"), b"PIEGE", false).is_err());
            assert!(create_dirs_no_links(&docs.join("sous-dossier").join("x")).is_err());
            assert_eq!(fs::read(system.join("victime.dll")).unwrap(), b"ORIGINAL");
            assert_eq!(fs::read_dir(&system).unwrap().count(), 1, "rien de créé dans le dossier système");
        }

        #[test]
        fn file_symlink_is_refused() {
            let (_d, system, docs) = setup();
            symlink(system.join("victime.dll"), docs.join("rapport.docx")).unwrap();
            let p = docs.join("rapport.docx");
            assert!(read_verified(&p).is_err());
            assert!(take_verified(&p).is_err());
            assert_eq!(fs::read(system.join("victime.dll")).unwrap(), b"ORIGINAL");
            assert!(write_verified(&p, b"PIEGE", true).is_err());
            assert_eq!(fs::read(system.join("victime.dll")).unwrap(), b"ORIGINAL");
        }

        #[test]
        fn handle_check_catches_link_removed_after_open() {
            // Ouverture à travers un lien, puis le lien est retiré : la
            // vérification sur le handle voit quand même le vrai fichier.
            let (_d, system, docs) = setup();
            symlink(&system, docs.join("s")).unwrap();
            let f = File::open(docs.join("s").join("victime.dll")).unwrap();
            fs::remove_file(docs.join("s")).unwrap();
            fs::create_dir(docs.join("s")).unwrap();
            fs::write(docs.join("s").join("victime.dll"), b"leurre").unwrap();
            check_no_links(&docs.join("s").join("victime.dll")).unwrap();
            assert!(verify_handle(&f, &docs.join("s").join("victime.dll")).is_err());
        }

        #[test]
        fn swap_between_tmp_creation_and_rename_fails_safely() {
            // Simule l'échange du dossier juste avant le renommage : le
            // temporaire n'existe pas dans la cible, donc rien n'y est écrit.
            let (_d, system, docs) = setup();
            let sub = docs.join("sub");
            fs::create_dir(&sub).unwrap();
            let dest = sub.join("victime.dll");
            let tmp = sub.join(tmp_name(&dest));
            fs::write(&tmp, b"PIEGE").unwrap();
            fs::rename(&sub, docs.join("ailleurs")).unwrap();
            symlink(&system, &sub).unwrap();
            assert!(fs::rename(&tmp, &dest).is_err());
            assert_eq!(fs::read(system.join("victime.dll")).unwrap(), b"ORIGINAL");
        }
    }
}

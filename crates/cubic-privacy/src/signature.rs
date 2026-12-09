//! Signature numérique (Authenticode) d'un exécutable.
//!
//! Windows vérifie d'abord la signature intégrée au fichier ; beaucoup de
//! fichiers du système ne sont pas signés eux-mêmes mais listés dans un
//! « catalogue » signé par Microsoft : on cherche alors le fichier dans les
//! catalogues. Aucune vérification en ligne (révocation) : rapide et sans réseau.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Signature {
    /// Signature valide. `catalog` : signé via un catalogue du système.
    Signed { publisher: String, catalog: bool },
    /// Aucune signature.
    Unsigned,
    /// Signature présente mais invalide (fichier modifié, certificat non reconnu...).
    Invalid { reason: String },
    /// Fichier illisible.
    Error { reason: String },
}

impl Signature {
    pub fn is_trusted(&self) -> bool {
        matches!(self, Signature::Signed { .. })
    }

    pub fn publisher(&self) -> Option<&str> {
        match self {
            Signature::Signed { publisher, .. } => Some(publisher),
            _ => None,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Signature::Signed { publisher, catalog } => {
                format!("signé : {publisher}{}", if *catalog { " (catalogue)" } else { "" })
            }
            Signature::Unsigned => "non signé".into(),
            Signature::Invalid { reason } => format!("signature invalide : {reason}"),
            Signature::Error { reason } => format!("vérification impossible : {reason}"),
        }
    }
}

/// Cache (chemin, taille, date de modification) -> signature.
type CacheMap = HashMap<PathBuf, (u64, Option<SystemTime>, Signature)>;
static CACHE: Mutex<Option<CacheMap>> = Mutex::new(None);

/// Vérifie la signature, avec un cache tant que le fichier ne change pas.
pub fn check_cached(path: &Path) -> Signature {
    let meta = std::fs::metadata(path).ok();
    let key = (meta.as_ref().map(|m| m.len()).unwrap_or(0), meta.as_ref().and_then(|m| m.modified().ok()));
    if let Some((l, m, s)) = CACHE.lock().unwrap().as_ref().and_then(|c| c.get(path)) {
        if (*l, *m) == key {
            return s.clone();
        }
    }
    let s = check(path);
    let mut g = CACHE.lock().unwrap();
    let c = g.get_or_insert_with(HashMap::new);
    if c.len() > 4000 {
        c.clear();
    }
    c.insert(path.to_path_buf(), (key.0, key.1, s.clone()));
    s
}

#[cfg(not(windows))]
pub fn check(path: &Path) -> Signature {
    match std::fs::metadata(path) {
        Ok(_) => Signature::Unsigned,
        Err(e) => Signature::Error { reason: e.to_string() },
    }
}

#[cfg(windows)]
pub fn check(path: &Path) -> Signature {
    win::check(path)
}

#[cfg(windows)]
mod win {
    use super::Signature;
    use crate::reg::wide;
    use std::path::Path;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows_sys::Win32::Security::WinTrust::*;
    use windows_sys::Win32::Storage::FileSystem::*;

    fn reason(code: i32) -> String {
        match code {
            TRUST_E_BAD_DIGEST => "le fichier a été modifié après signature".into(),
            CERT_E_UNTRUSTEDROOT => "certificat racine non reconnu".into(),
            CERT_E_EXPIRED => "certificat expiré".into(),
            TRUST_E_EXPLICIT_DISTRUST => "certificat explicitement refusé".into(),
            TRUST_E_SUBJECT_NOT_TRUSTED => "éditeur non approuvé".into(),
            c => format!("code 0x{:08X}", c as u32),
        }
    }

    /// Lance WinVerifyTrust ; renvoie (code, éditeur).
    unsafe fn verify(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let code = WinVerifyTrust(std::ptr::null_mut(), &mut action, data as *mut _ as *mut _);
        let mut publisher = None;
        if code == 0 {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                if !sgnr.is_null() && (*sgnr).csCertChain > 0 && !(*sgnr).pasCertChain.is_null() {
                    let cert = (*(*sgnr).pasCertChain).pCert;
                    if !cert.is_null() {
                        let mut buf = [0u16; 512];
                        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32);
                        if n > 1 {
                            publisher = Some(String::from_utf16_lossy(&buf[..n as usize - 1]));
                        }
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, data as *mut _ as *mut _);
        (code, publisher)
    }

    pub fn check(path: &Path) -> Signature {
        if let Err(e) = std::fs::metadata(path) {
            return Signature::Error { reason: e.to_string() };
        }
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut file = WINTRUST_FILE_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: wpath.as_ptr(),
                hFile: std::ptr::null_mut(),
                pgKnownSubject: std::ptr::null_mut(),
            };
            let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_FILE, ..Default::default() };
            data.Anonymous.pFile = &mut file;
            let (code, publisher) = verify(&mut data);
            if code == 0 {
                return Signature::Signed { publisher: publisher.unwrap_or_else(|| "éditeur inconnu".into()), catalog: false };
            }
            let embedded_missing = code == TRUST_E_NOSIGNATURE || code == TRUST_E_SUBJECT_FORM_UNKNOWN || code == TRUST_E_PROVIDER_UNKNOWN;
            // Pas de signature intégrée : cherche dans les catalogues du système.
            match catalog(path, &wpath) {
                Some(Ok(publisher)) => Signature::Signed { publisher, catalog: true },
                Some(Err(e)) if !embedded_missing => Signature::Invalid { reason: format!("{} ; {e}", reason(code)) },
                _ if embedded_missing => Signature::Unsigned,
                _ => Signature::Invalid { reason: reason(code) },
            }
        }
    }

    /// Cherche le fichier dans les catalogues signés. `None` : absent.
    unsafe fn catalog(_path: &Path, wpath: &[u16]) -> Option<Result<String, String>> {
        let h = CreateFileW(wpath.as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut());
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut admin: isize = 0;
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0) == 0 {
            CloseHandle(h);
            return None;
        }
        let mut hash = [0u8; 64];
        let mut hlen = hash.len() as u32;
        let ok = CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut hlen, hash.as_mut_ptr(), 0) != 0;
        CloseHandle(h);
        let mut result = None;
        if ok {
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hlen, 0, std::ptr::null_mut());
            if cat != 0 {
                let mut info = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                    let tag: String = hash[..hlen as usize].iter().map(|b| format!("{b:02X}")).collect();
                    let wtag = wide(&tag);
                    let mut ci = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                        pcwszMemberTag: wtag.as_ptr(),
                        pcwszMemberFilePath: wpath.as_ptr(),
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hlen,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_CATALOG, ..Default::default() };
                    data.Anonymous.pCatalog = &mut ci;
                    let (code, publisher) = verify(&mut data);
                    result = Some(if code == 0 { Ok(publisher.unwrap_or_else(|| "Microsoft Windows".into())) } else { Err(reason(code)) });
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        result
    }
}

/// Résultat de la vérification d'une liste de programmes.
#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    pub path: String,
    pub signature: Signature,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub checked: usize,
    pub signed: usize,
    pub microsoft: usize,
    /// Non signés ou signature invalide.
    pub untrusted: Vec<Checked>,
    pub publishers: Vec<(String, usize)>,
}

/// Vérifie plusieurs fichiers en parallèle (sans doublons).
pub fn check_many(paths: Vec<PathBuf>) -> Vec<Checked> {
    let mut seen = std::collections::HashSet::new();
    let paths: Vec<PathBuf> = paths.into_iter().filter(|p| seen.insert(p.to_string_lossy().to_lowercase())).collect();
    let chunks: Vec<&[PathBuf]> = paths.chunks(paths.len().div_ceil(4).max(1)).collect();
    std::thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|c| s.spawn(move || c.iter().map(|p| Checked { path: p.to_string_lossy().to_string(), signature: check_cached(p) }).collect::<Vec<_>>()))
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

pub fn report(checked: Vec<Checked>) -> Report {
    let mut publishers: HashMap<String, usize> = HashMap::new();
    let mut untrusted = Vec::new();
    let (mut signed, mut microsoft) = (0, 0);
    let total = checked.len();
    for c in checked {
        match &c.signature {
            Signature::Signed { publisher, .. } => {
                signed += 1;
                if publisher.starts_with("Microsoft") {
                    microsoft += 1;
                }
                *publishers.entry(publisher.clone()).or_default() += 1;
            }
            Signature::Error { .. } => {}
            _ => untrusted.push(c),
        }
    }
    let mut publishers: Vec<_> = publishers.into_iter().collect();
    publishers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    untrusted.sort_by_key(|c| c.path.to_lowercase());
    Report { checked: total, signed, microsoft, untrusted, publishers }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_error_or_unsigned() {
        let s = check_cached(Path::new("/nonexistent/cubic.exe"));
        assert!(matches!(s, Signature::Error { .. }), "{s:?}");
        assert!(!s.is_trusted());
        let j = serde_json::to_value(Signature::Signed { publisher: "X".into(), catalog: true }).unwrap();
        assert_eq!(j["status"], "signed");
        assert_eq!(j["publisher"], "X");
    }
}

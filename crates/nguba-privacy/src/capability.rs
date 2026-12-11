//! Historique d'accès à la caméra et au micro.
//!
//! Windows note, pour chaque application, la dernière utilisation de la
//! caméra et du micro dans
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{webcam,microphone}`
//! (valeurs `LastUsedTimeStart` / `LastUsedTimeStop`, au format FILETIME ;
//! `LastUsedTimeStop` = 0 : en cours d'utilisation). Les applications
//! classiques sont sous la sous-clé `NonPackaged`, leur chemin écrit avec des
//! `#` à la place des `\`.

use serde::Serialize;

pub const CAPABILITIES: &[(&str, &str)] = &[("webcam", "Caméra"), ("microphone", "Micro")];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Access {
    /// `webcam` ou `microphone`.
    pub capability: String,
    /// Nom lisible de l'application.
    pub app: String,
    /// Chemin de l'exécutable (applications classiques).
    pub path: Option<String>,
    /// Application du Microsoft Store.
    pub packaged: bool,
    pub last_start: Option<u64>,
    pub last_stop: Option<u64>,
    pub in_use: bool,
    /// Accès autorisé (`Allow`) ou refusé (`Deny`) pour cette application.
    pub allowed: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub accesses: Vec<Access>,
    /// Autorisation globale par capacité (`webcam` -> autorisé ?).
    pub global: Vec<(String, Option<bool>)>,
}

/// Transforme le nom de sous-clé en (nom lisible, chemin).
pub fn decode_name(key: &str, packaged: bool) -> (String, Option<String>) {
    if packaged {
        // « Microsoft.WindowsCamera_8wekyb3d8bbwe » -> « Microsoft.WindowsCamera »
        let base = key.split('_').next().unwrap_or(key);
        let short = base.rsplit('.').next().filter(|s| !s.is_empty()).unwrap_or(base);
        (short.to_string(), None)
    } else {
        let path = key.replace('#', "\\");
        (crate::file_name(&path), Some(path))
    }
}

pub fn build(capability: &str, key: &str, packaged: bool, start: Option<u64>, stop: Option<u64>, value: Option<&str>) -> Access {
    let (app, path) = decode_name(key, packaged);
    let last_start = start.and_then(crate::filetime_to_unix);
    let last_stop = stop.and_then(crate::filetime_to_unix);
    Access {
        capability: capability.to_string(),
        app,
        path,
        packaged,
        in_use: last_start.is_some() && stop == Some(0),
        last_start,
        last_stop,
        allowed: value.map(|v| v.eq_ignore_ascii_case("allow")),
    }
}

/// Trie : en cours d'abord, puis du plus récent au plus ancien.
pub fn sort(v: &mut [Access]) {
    v.sort_by_key(|a| (std::cmp::Reverse(a.in_use), std::cmp::Reverse(a.last_start.unwrap_or(0))));
}

#[cfg(windows)]
pub fn report() -> Report {
    use crate::reg::{Key, HKEY_CURRENT_USER};
    const ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
    let mut accesses = Vec::new();
    let mut global = Vec::new();
    for (cap, _) in CAPABILITIES {
        let base = format!(r"{ROOT}\{cap}");
        let Some(k) = Key::open(HKEY_CURRENT_USER, &base) else {
            global.push((cap.to_string(), None));
            continue;
        };
        global.push((cap.to_string(), k.value("Value").and_then(|v| v.string()).map(|v| v.eq_ignore_ascii_case("allow"))));
        let read = |key: &Key, name: &str, packaged: bool| -> Option<Access> {
            let start = key.value("LastUsedTimeStart").and_then(|v| v.qword());
            let stop = key.value("LastUsedTimeStop").and_then(|v| v.qword());
            let value = key.value("Value").and_then(|v| v.string());
            (start.is_some() || value.is_some()).then(|| build(cap, name, packaged, start, stop, value.as_deref()))
        };
        for sub in k.subkeys() {
            if sub == "NonPackaged" {
                if let Some(np) = Key::open(HKEY_CURRENT_USER, &format!(r"{base}\NonPackaged")) {
                    for app in np.subkeys() {
                        if let Some(a) = Key::open(HKEY_CURRENT_USER, &format!(r"{base}\NonPackaged\{app}")).and_then(|ak| read(&ak, &app, false)) {
                            accesses.push(a);
                        }
                    }
                }
            } else if let Some(a) = Key::open(HKEY_CURRENT_USER, &format!(r"{base}\{sub}")).and_then(|ak| read(&ak, &sub, true)) {
                accesses.push(a);
            }
        }
    }
    sort(&mut accesses);
    Report { accesses, global }
}

#[cfg(not(windows))]
pub fn report() -> Report {
    Report { accesses: Vec::new(), global: CAPABILITIES.iter().map(|(c, _)| (c.to_string(), None)).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_names_and_state() {
        let a = build("webcam", "C:#Program Files#Zoom#bin#Zoom.exe", false, Some(crate::unix_to_filetime(1_765_000_000)), Some(0), Some("Allow"));
        assert_eq!(a.app, "Zoom.exe");
        assert_eq!(a.path.as_deref(), Some(r"C:\Program Files\Zoom\bin\Zoom.exe"));
        assert!(a.in_use);
        assert_eq!(a.last_start, Some(1_765_000_000));
        assert_eq!(a.allowed, Some(true));
        let b = build("microphone", "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe", true, Some(crate::unix_to_filetime(1_764_000_000)), Some(crate::unix_to_filetime(1_764_000_100)), None);
        assert_eq!(b.app, "WindowsSoundRecorder");
        assert!(!b.in_use);
        let never = build("webcam", "x_y", true, None, None, Some("Deny"));
        assert!(!never.in_use);
        let mut v = vec![b.clone(), never.clone(), a.clone()];
        sort(&mut v);
        assert_eq!(v[0], a);
        assert_eq!(v[1], b);
    }
}

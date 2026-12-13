//! Fonctionnement en arrière-plan de l'interface : réglages personnels,
//! icône près de l'horloge, lancement avec Windows et notifications.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Réglages propres à l'utilisateur (%LOCALAPPDATA%\Nguba\ui-settings.json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UiSettings {
    /// Notifications Windows (menaces, nouvel appareil, fuite…).
    pub notifications: bool,
    /// Notifier aussi chaque programme qui se connecte à Internet pour la première fois.
    pub notify_new_programs: bool,
    /// Fermer la fenêtre la cache : NGUBA reste près de l'horloge.
    pub background: bool,
    /// Lancement à l'ouverture de session (réduit près de l'horloge).
    pub autostart: bool,
    /// Assistant de premier lancement terminé.
    pub first_run_done: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self { notifications: true, notify_new_programs: false, background: true, autostart: true, first_run_done: false }
    }
}

pub fn settings_path() -> PathBuf {
    nguba_net::user_dir().join("ui-settings.json")
}

impl UiSettings {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(self).unwrap_or_default())
    }
}

fn file_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn mb(bytes: u64) -> String {
    format!("{:.1} Mo", bytes as f64 / 1_048_576.0)
}

/// Titre et texte de la notification d'un événement du journal du service (`None` : pas de notification).
pub fn toast_for(ev: &Value, s: &UiSettings) -> Option<(String, String)> {
    if !s.notifications {
        return None;
    }
    let st = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("");
    match st("event") {
        "threat" => {
            let rules: Vec<&str> = ev.get("detections")?.as_array()?.iter().filter_map(|d| d.get("rule")?.as_str()).collect();
            let done = if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) { "mise en quarantaine" } else { "détectée" };
            Some((format!("Menace {done}"), format!("{} · {}", file_name(st("path")), rules.join(", "))))
        }
        "behavior" => {
            let who = ev.get("image").and_then(Value::as_str).map(file_name).unwrap_or("un programme");
            if st("level") == "block" {
                Some(("Rançongiciel bloqué".into(), format!("{who} chiffrait vos fichiers : il a été arrêté.")))
            } else {
                Some(("Comportement suspect".into(), format!("{who} modifie beaucoup de fichiers. Ouvrez le journal pour vérifier.")))
            }
        }
        // Un simple redémarrage de l'ordinateur (prévu) ne mérite pas de notification.
        "self_protection" if matches!(st("kind"), "recovered" | "service_killed" | "service_crashed" | "pc_unexpected") => {
            let title = ev.get("title").and_then(Value::as_str).unwrap_or("Tentative d'arrêt de la protection").to_string();
            let body = ev.get("detail").and_then(Value::as_str).unwrap_or("La protection a été arrêtée anormalement puis relancée automatiquement.");
            Some((title, body.chars().take(220).collect()))
        }
        "exfiltration_suspected" if st("severity") != "info" => {
            let sent = ev.get("sent").and_then(Value::as_u64).unwrap_or(0);
            Some(("Fuite de données possible".into(), format!("{} a envoyé {} sur Internet.", st("name"), mb(sent))))
        }
        "new_program_online" if s.notify_new_programs => {
            Some(("Nouveau programme sur Internet".into(), format!("{} se connecte pour la première fois ({}).", st("name"), st("remote"))))
        }
        "exploit_behavior" if st("severity") != "moyenne" => {
            let stopped = ev.get("actions").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|t| t.contains("arrêté") && !t.contains("non arrêté"))));
            Some((
                format!("{}{}", st("title"), if stopped { " : bloqué" } else { "" }),
                format!("{} → {}", file_name(st("parent_image")), file_name(st("image"))),
            ))
        }
        "risky_file" => {
            let score = ev.get("score").and_then(Value::as_u64).unwrap_or(0);
            Some(("Programme inconnu à risque".into(), format!("{} · score de risque {score}/100. Ne l'ouvrez pas si vous n'êtes pas sûr de sa provenance.", file_name(st("path")))))
        }
        "script_threat" => {
            let score = ev.get("score").and_then(Value::as_u64).unwrap_or(0);
            let stopped = ev.get("actions").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.contains("arrêté") && !s.contains("non arrêté"))));
            let who = if st("image").is_empty() { st("app").to_string() } else { file_name(st("image")).to_string() };
            Some((
                if stopped { "Script dangereux arrêté".into() } else { "Script suspect".into() },
                format!("{who} · score {score}/100. Consultez le journal pour le détail."),
            ))
        }
        "files_restored" => {
            let n = ev.get("restored").and_then(Value::as_u64).unwrap_or(0);
            (n > 0).then(|| ("Fichiers récupérés".into(), format!("{n} fichier(s) touché(s) par le rançongiciel ont été remis dans leur état d'origine.")))
        }
        "scan_finished" => {
            let n = ev.get("threats").and_then(Value::as_u64).unwrap_or(0);
            (n > 0).then(|| ("Analyse automatique terminée".into(), format!("{n} menace(s) trouvée(s) et traitée(s).")))
        }
        _ => None,
    }
}

/// Lit la suite d'un fichier journal à partir de `offset` (gère la rotation).
pub fn read_new_lines(path: &Path, offset: &mut u64) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *offset {
        *offset = 0; // journal renouvelé
    }
    if len == *offset || f.seek(SeekFrom::Start(*offset)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.take((len - *offset).min(4 * 1024 * 1024)).read_to_end(&mut buf);
    // On ne consomme que des lignes complètes.
    let end = buf.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
    *offset += end as u64;
    String::from_utf8_lossy(&buf[..end]).lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[cfg(windows)]
mod reg {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn w(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// Écrit (ou efface si `value` est `None`) une valeur texte sous HKCU.
    pub fn set(key: &str, name: &str, value: Option<&str>) -> bool {
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY : chaînes terminées par zéro, clé refermée.
        unsafe {
            if RegCreateKeyExW(HKEY_CURRENT_USER, w(key).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, std::ptr::null(), &mut h, std::ptr::null_mut()) != 0 {
                return false;
            }
            let ok = match value {
                Some(v) => {
                    let data = w(v);
                    RegSetValueExW(h, w(name).as_ptr(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32) == 0
                }
                None => {
                    let _ = RegDeleteValueW(h, w(name).as_ptr());
                    true
                }
            };
            RegCloseKey(h);
            ok
        }
    }
}

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_NAME: &str = "NGUBA";

/// Lancement à l'ouverture de session (réduit près de l'horloge).
#[cfg(windows)]
pub fn set_autostart(on: bool) -> bool {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let cmd = format!("\"{exe}\" --background");
    reg::set(RUN_KEY, RUN_NAME, on.then_some(cmd.as_str()))
}
#[cfg(not(windows))]
pub fn set_autostart(_on: bool) -> bool {
    true
}

/// Retire le lancement automatique de l'ancienne version (CUBIC DEFENDER), qui
/// pointerait vers un programme renommé.
#[cfg(windows)]
pub fn remove_legacy_autostart() {
    reg::set(RUN_KEY, "CUBIC DEFENDER", None);
}
#[cfg(not(windows))]
pub fn remove_legacy_autostart() {}

/// Déclare l'application auprès de Windows pour ses notifications (version
/// portable : pas de raccourci d'installation).
#[cfg(windows)]
pub fn register_notifications(identifier: &str) {
    let icon = nguba_net::user_dir().join("nguba.png");
    if !icon.exists() {
        let _ = std::fs::create_dir_all(nguba_net::user_dir());
        let _ = std::fs::write(&icon, include_bytes!("../icons/icon.png"));
    }
    let key = format!(r"Software\Classes\AppUserModelId\{identifier}");
    reg::set(&key, "DisplayName", Some("NGUBA"));
    reg::set(&key, "IconUri", Some(&icon.display().to_string()));
}
#[cfg(not(windows))]
pub fn register_notifications(_identifier: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn toasts() {
        let s = UiSettings::default();
        let t = toast_for(&json!({"event":"threat","path":"C:\\Users\\a\\Downloads\\x.exe","detections":[{"rule":"EICAR"}],"quarantine_id":"1"}), &s).unwrap();
        assert_eq!(t.0, "Menace mise en quarantaine");
        assert!(t.1.starts_with("x.exe"));
        assert!(toast_for(&json!({"event":"new_program_online","name":"a","remote":"b"}), &s).is_none(), "désactivé par défaut");
        assert!(toast_for(&json!({"event":"exfiltration_suspected","name":"a","sent":10485760,"severity":"high"}), &s).unwrap().1.contains("10.0 Mo"));
        assert!(toast_for(&json!({"event":"exfiltration_suspected","name":"OneDrive","sent":1,"severity":"info"}), &s).is_none());
        assert!(toast_for(&json!({"event":"scan_finished","threats":0}), &s).is_none());
        assert!(toast_for(&json!({"event":"exploit_behavior","severity":"moyenne","title":"x"}), &s).is_none());
        let t = toast_for(&json!({"event":"exploit_behavior","severity":"critique","title":"Document piégé","image":"C:\\W\\powershell.exe","parent_image":"C:\\O\\WINWORD.EXE","actions":["« powershell.exe » arrêté"]}), &s).unwrap();
        assert!(t.0.ends_with("bloqué") && t.1.contains("WINWORD.EXE"), "{t:?}");
        assert!(toast_for(&json!({"event":"files_restored","restored":3}), &s).unwrap().1.contains('3'));
        assert!(toast_for(&json!({"event":"self_protection","kind":"recovered"}), &s).is_some());
        let off = UiSettings { notifications: false, ..Default::default() };
        assert!(toast_for(&json!({"event":"self_protection","kind":"recovered"}), &off).is_none());
        // Redémarrage prévu de l'ordinateur : pas de notification ; écran bleu : notification expliquée.
        assert!(toast_for(&json!({"event":"self_protection","kind":"pc_restart","title":"Redémarrage par Windows Update"}), &s).is_none());
        let (t, _) = toast_for(&json!({"event":"self_protection","kind":"pc_unexpected","title":"Écran bleu (code 0xEF)","detail":"x"}), &s).unwrap();
        assert_eq!(t, "Écran bleu (code 0xEF)");
    }

    #[test]
    fn tail_reads_only_complete_new_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        std::fs::write(&p, "{\"event\":\"a\"}\n{\"event\":\"b\"}\n{\"event\":").unwrap();
        let mut off = 0;
        assert_eq!(read_new_lines(&p, &mut off).len(), 2);
        assert!(read_new_lines(&p, &mut off).is_empty());
        std::fs::write(&p, "{\"event\":\"a\"}\n{\"event\":\"b\"}\n{\"event\":\"c\"}\n").unwrap();
        assert_eq!(read_new_lines(&p, &mut off)[0]["event"], "c");
        std::fs::write(&p, "{\"event\":\"z\"}\n").unwrap(); // rotation
        assert_eq!(read_new_lines(&p, &mut off)[0]["event"], "z");
    }
}

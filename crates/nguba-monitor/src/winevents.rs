//! Arrêts, redémarrages et plantages de l'ordinateur, lus dans le journal
//! d'événements de Windows, et expliqués simplement.
//!
//! Événements lus (journal « Système », et « Application » pour nos programmes) :
//! - User32 1074 : arrêt ou redémarrage demandé (par qui, quel programme, pourquoi) ;
//! - Kernel-Power 41 / EventLog 6008 : arrêt inattendu (courant coupé, bouton
//!   maintenu, gel, écran bleu) ;
//! - WER-SystemErrorReporting 1001 : écran bleu (code d'arrêt) ;
//! - Kernel-General 12 / 13 : démarrage et arrêt propre de Windows ;
//! - WindowsUpdateClient 19 / 20 : mise à jour installée ou en échec ;
//! - Service Control Manager 7031 / 7034 : notre service arrêté de façon inattendue ;
//! - Application Error 1000 : plantage d'un de nos programmes.
//!
//! La lecture passe par l'API `EvtQuery` (XML en UTF-16 : pas de souci
//! d'accents). L'analyse du XML est indépendante de Windows, donc testée partout.

use serde::Serialize;

/// Un événement du journal de Windows, déjà expliqué.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SysEvent {
    pub time: u64,
    pub id: u32,
    pub provider: String,
    /// restart_requested, shutdown_requested, unexpected_shutdown, bluescreen,
    /// boot, clean_shutdown, update_installed, update_failed, service_crashed, app_crashed
    pub kind: String,
    /// info, attention, grave
    pub severity: String,
    pub title: String,
    pub explanation: String,
    /// Détails bruts utiles (programme, utilisateur, code...).
    pub details: Vec<(String, String)>,
}

/// Événement brut extrait du XML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawEvent {
    pub provider: String,
    pub id: u32,
    pub time: u64,
    /// (nom éventuel, valeur) dans l'ordre.
    pub data: Vec<(String, String)>,
}

impl RawEvent {
    fn get(&self, name: &str) -> Option<&str> {
        self.data.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn nth(&self, i: usize) -> Option<&str> {
        self.data.get(i).map(|(_, v)| v.as_str())
    }
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&")
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    for q in ['\'', '"'] {
        let pat = format!("{name}={q}");
        if let Some(i) = tag.find(&pat) {
            let rest = &tag[i + pat.len()..];
            return rest.find(q).map(|j| &rest[..j]);
        }
    }
    None
}

/// Date ISO 8601 UTC (`2026-12-10T10:40:01.1234567Z`) -> secondes Unix.
pub fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |a: usize, l: usize| s.get(a..a + l)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0, 4)?, n(5, 2)?, n(8, 2)?, n(11, 2)?, n(14, 2)?, n(17, 2)?);
    // Jours depuis 1970 (algorithme de Howard Hinnant).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let t = days * 86400 + h * 3600 + mi * 60 + se;
    (t >= 0).then_some(t as u64)
}

/// Extrait les événements d'un texte XML (un ou plusieurs `<Event>`).
pub fn parse_events(xml: &str) -> Vec<RawEvent> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Event") {
        let after = &rest[start..];
        let Some(end) = after.find("</Event>") else { break };
        let ev = &after[..end];
        rest = &after[end + 8..];
        let mut r = RawEvent::default();
        if let Some(i) = ev.find("<Provider") {
            let tag = &ev[i..ev[i..].find('>').map(|j| i + j).unwrap_or(ev.len())];
            r.provider = attr(tag, "Name").unwrap_or("").to_string();
        }
        if let Some(i) = ev.find("<EventID") {
            let s = &ev[i..];
            if let (Some(a), Some(b)) = (s.find('>'), s.find("</EventID>")) {
                r.id = s[a + 1..b].trim().parse().unwrap_or(0);
            }
        }
        if let Some(i) = ev.find("<TimeCreated") {
            let tag = &ev[i..ev[i..].find('>').map(|j| i + j).unwrap_or(ev.len())];
            r.time = attr(tag, "SystemTime").and_then(parse_time).unwrap_or(0);
        }
        // <Data Name='x'>v</Data>, <Data>v</Data>, <Data Name='x'/>
        let mut d = ev;
        while let Some(i) = d.find("<Data") {
            let s = &d[i..];
            let Some(gt) = s.find('>') else { break };
            let tag = &s[..gt];
            let name = attr(tag, "Name").unwrap_or("").to_string();
            if tag.ends_with('/') {
                r.data.push((name, String::new()));
                d = &s[gt + 1..];
                continue;
            }
            let Some(close) = s.find("</Data>") else { break };
            r.data.push((name, unescape(s[gt + 1..close].trim())));
            d = &s[close + 7..];
        }
        if r.id != 0 {
            out.push(r);
        }
    }
    out
}

fn base(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).trim().to_string()
}

/// Signification simple des codes d'écran bleu les plus fréquents.
pub fn bugcheck_meaning(code: u32) -> &'static str {
    match code {
        0xEF => "un processus vital de Windows s'est arrêté (CRITICAL_PROCESS_DIED). Cela peut venir d'un fichier système abîmé, d'un disque en mauvais état, ou d'un programme qui a tué ce processus",
        0x9F => "un pilote n'a pas répondu lors d'une mise en veille ou d'un réveil (DRIVER_POWER_STATE_FAILURE)",
        0xD1 | 0x0A => "un pilote a accédé à la mémoire de façon interdite (pilote défectueux ou incompatible)",
        0x1A => "erreur de gestion de la mémoire (MEMORY_MANAGEMENT) : barrette de mémoire défectueuse ou pilote",
        0x50 => "accès à une zone de mémoire invalide (PAGE_FAULT_IN_NONPAGED_AREA) : pilote, mémoire ou disque",
        0x3B => "exception dans un service du système (SYSTEM_SERVICE_EXCEPTION), souvent un pilote graphique ou antivirus",
        0x7E | 0x1E | 0x7F => "exception non gérée dans le noyau, généralement causée par un pilote",
        0x133 => "le processeur est resté bloqué trop longtemps (DPC_WATCHDOG_VIOLATION), souvent un pilote de disque ou de stockage",
        0x124 => "erreur matérielle détectée par le processeur (WHEA_UNCORRECTABLE_ERROR) : surchauffe, alimentation ou composant défaillant",
        0x139 => "le noyau a détecté une corruption de ses données (KERNEL_SECURITY_CHECK_FAILURE), souvent un pilote",
        0xC2 => "un pilote a mal utilisé la mémoire (BAD_POOL_CALLER)",
        0x116 => "la carte graphique a cessé de répondre (VIDEO_TDR_FAILURE)",
        0xA0 => "erreur de gestion de l'alimentation (INTERNAL_POWER_ERROR)",
        0x1001 | 0xE2 => "écran bleu déclenché volontairement (test ou manipulation au clavier)",
        _ => "erreur grave du noyau de Windows",
    }
}

fn parse_hex_or_dec(s: &str) -> Option<u32> {
    let s = s.trim();
    let first = s.split([' ', '(', ',']).next().unwrap_or(s);
    if let Some(h) = first.strip_prefix("0x").or_else(|| first.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok().map(|v| v as u32)
    } else {
        first.parse::<u64>().ok().map(|v| v as u32)
    }
}

/// Explique qui a demandé un arrêt ou un redémarrage (événement 1074).
fn explain_initiator(process: &str, reason_code: u32) -> (&'static str, String) {
    let p = base(process).to_lowercase();
    let windows_update = ["trustedinstaller.exe", "mousocoreworker.exe", "usoclient.exe", "wuauclt.exe", "musnotification.exe", "musnotificationux.exe", "tiworker.exe", "sihclient.exe"];
    if windows_update.iter().any(|w| p.starts_with(w.trim_end_matches(".exe"))) || reason_code & 0xFFFF == 0x0010 || reason_code & 0xFFFF == 0x0002 && reason_code & 0x0002_0000 != 0 {
        return ("windows_update", "Windows Update a redémarré l'ordinateur pour terminer l'installation de mises à jour. C'est normal.".into());
    }
    match p.as_str() {
        "explorer.exe" | "runtimebroker.exe" | "startmenuexperiencehost.exe" | "shellexperiencehost.exe" => {
            ("user", "Vous (ou une personne à l'ordinateur) avez choisi Arrêter ou Redémarrer dans le menu Démarrer.".into())
        }
        "winlogon.exe" | "logonui.exe" => ("user", "Arrêt ou redémarrage demandé depuis l'écran de connexion ou par Ctrl+Alt+Suppr.".into()),
        "shutdown.exe" => ("command", "La commande « shutdown » a été lancée (par un script, un programme d'installation ou une personne).".into()),
        "msiexec.exe" | "setup.exe" | "install.exe" => ("installer", format!("Un programme d'installation ({}) a demandé un redémarrage.", base(process))),
        "" => ("unknown", "Le programme à l'origine n'est pas indiqué.".into()),
        _ => ("program", format!("Le programme « {} » a demandé l'arrêt ou le redémarrage. Vérifiez que vous le connaissez.", base(process))),
    }
}

/// Transforme un événement brut en événement expliqué (`None` si sans intérêt).
pub fn explain(r: &RawEvent, our_service: &str, our_exes: &[&str]) -> Option<SysEvent> {
    let mk = |kind: &str, severity: &str, title: String, explanation: String, details: Vec<(String, String)>| SysEvent {
        time: r.time,
        id: r.id,
        provider: r.provider.clone(),
        kind: kind.into(),
        severity: severity.into(),
        title,
        explanation,
        details,
    };
    let prov = r.provider.to_lowercase();
    match (r.id, prov.as_str()) {
        (1074, p) if p.contains("user32") => {
            let process = r.get("param1").or(r.nth(0)).unwrap_or("").to_string();
            let reason = r.get("param3").or(r.nth(2)).unwrap_or("").to_string();
            let code = r.get("param4").or(r.nth(3)).and_then(parse_hex_or_dec).unwrap_or(0);
            let typ = r.get("param5").or(r.nth(4)).unwrap_or("").to_lowercase();
            let comment = r.get("param6").or(r.nth(5)).unwrap_or("").to_string();
            let user = r.get("param7").or(r.nth(6)).unwrap_or("").to_string();
            let restart = typ.contains("restart") || typ.contains("redémarr") || typ.contains("redemarr");
            let (who, expl) = explain_initiator(process.split(" (").next().unwrap_or(&process), code);
            let mut details = vec![("Programme".to_string(), process.clone())];
            if !user.is_empty() {
                details.push(("Compte".into(), user));
            }
            if !reason.is_empty() {
                details.push(("Raison donnée à Windows".into(), reason));
            }
            if !comment.is_empty() {
                details.push(("Commentaire".into(), comment));
            }
            details.push(("Code de raison".into(), format!("0x{code:08X}")));
            let severity = if who == "program" || who == "command" { "attention" } else { "info" };
            let title = match (restart, who) {
                (true, "windows_update") => "Redémarrage par Windows Update".to_string(),
                (true, _) => "Redémarrage demandé".to_string(),
                (false, "windows_update") => "Arrêt par Windows Update".to_string(),
                (false, _) => "Arrêt demandé".to_string(),
            };
            Some(mk(if restart { "restart_requested" } else { "shutdown_requested" }, severity, title, expl, details))
        }
        (41, p) if p.contains("kernel-power") => {
            let bug = r.get("BugcheckCode").and_then(parse_hex_or_dec).unwrap_or(0);
            let button = r.get("PowerButtonTimestamp").and_then(parse_hex_or_dec).unwrap_or(0);
            let (title, expl) = if bug != 0 {
                (format!("Écran bleu (code 0x{bug:X})"), format!("Windows s'est arrêté brutalement à cause d'une erreur grave : {}.", bugcheck_meaning(bug)))
            } else if button != 0 {
                ("Arrêt forcé avec le bouton d'alimentation".into(), "Le bouton d'alimentation a été maintenu enfoncé : l'ordinateur s'est éteint sans fermer Windows. Souvent fait quand l'écran est figé.".into())
            } else {
                ("Arrêt inattendu".into(), "L'ordinateur s'est éteint sans que Windows ait pu se fermer : coupure de courant, batterie vide, ordinateur figé puis éteint, ou surchauffe.".into())
            };
            let mut details = Vec::new();
            if bug != 0 {
                details.push(("Code d'arrêt".into(), format!("0x{bug:X}")));
            }
            Some(mk(if bug != 0 { "bluescreen" } else { "unexpected_shutdown" }, "grave", title, expl, details))
        }
        (6008, p) if p.contains("eventlog") => Some(mk(
            "unexpected_shutdown",
            "grave",
            "L'arrêt précédent était inattendu".into(),
            "Au démarrage, Windows a constaté qu'il n'avait pas été fermé correctement la fois précédente.".into(),
            r.data.iter().take(2).filter(|(_, v)| !v.is_empty()).map(|(_, v)| ("Heure de l'arrêt (locale)".to_string(), v.replace('\u{200e}', ""))).collect(),
        )),
        (1001, p) if p.contains("wer-systemerrorreporting") => {
            let p1 = r.get("param1").or(r.nth(0)).unwrap_or("");
            let code = parse_hex_or_dec(p1).unwrap_or(0);
            let mut details = vec![("Code d'arrêt".to_string(), p1.to_string())];
            if let Some(dump) = r.get("param2").or(r.nth(1)).filter(|d| !d.is_empty()) {
                details.push(("Fichier de diagnostic".into(), dump.to_string()));
            }
            Some(mk("bluescreen", "grave", format!("Écran bleu (code 0x{code:X})"), format!("Windows a redémarré après un écran bleu : {}.", bugcheck_meaning(code)), details))
        }
        (12, p) if p.contains("kernel-general") => Some(mk("boot", "info", "Démarrage de Windows".into(), "L'ordinateur a démarré.".into(), vec![])),
        (13, p) if p.contains("kernel-general") => Some(mk("clean_shutdown", "info", "Arrêt normal de Windows".into(), "Windows s'est fermé proprement.".into(), vec![])),
        (19, p) if p.contains("windowsupdateclient") => {
            let t = r.get("updateTitle").or(r.nth(0)).unwrap_or("").to_string();
            Some(mk("update_installed", "info", "Mise à jour Windows installée".into(), t.clone(), vec![("Mise à jour".into(), t)]))
        }
        (20, p) if p.contains("windowsupdateclient") => {
            let t = r.get("updateTitle").or(r.nth(1)).unwrap_or("").to_string();
            let code = r.get("errorCode").or(r.nth(0)).unwrap_or("").to_string();
            Some(mk("update_failed", "attention", "Échec d'une mise à jour Windows".into(), t.clone(), vec![("Mise à jour".into(), t), ("Erreur".into(), code)]))
        }
        (7031 | 7034, p) if p.contains("service control manager") => {
            let name = r.get("param1").or(r.nth(0)).unwrap_or("").to_string();
            if our_service.is_empty() || !name.to_lowercase().contains(&our_service.to_lowercase()) {
                return None;
            }
            Some(mk(
                "service_crashed",
                "attention",
                "La protection s'est arrêtée de façon inattendue".into(),
                "Windows a constaté l'arrêt inattendu du service de protection (plantage ou programme qui l'a tué), puis l'a relancé.".into(),
                vec![("Service".into(), name)],
            ))
        }
        (1000, p) if p.contains("application error") => {
            let app = r.get("AppName").or(r.nth(0)).unwrap_or("").to_string();
            if !our_exes.iter().any(|e| app.eq_ignore_ascii_case(e)) {
                return None;
            }
            let module = r.get("ModuleName").or(r.nth(3)).unwrap_or("").to_string();
            let code = r.get("ExceptionCode").or(r.nth(6)).unwrap_or("").to_string();
            Some(mk(
                "app_crashed",
                "attention",
                format!("Plantage de {app}"),
                "Un programme de la protection a planté. Ce n'est pas une attaque : c'est un défaut à corriger de notre côté.".into(),
                vec![("Programme".into(), app), ("Module".into(), module), ("Code".into(), code)],
            ))
        }
        _ => None,
    }
}

/// Requête XPath pour les événements utiles du journal Système sur `days` jours.
pub fn system_query(days: u64) -> String {
    format!(
        "*[System[(EventID=41 or EventID=1074 or EventID=6008 or EventID=1001 or EventID=12 or EventID=13 or EventID=19 or EventID=20 or EventID=7031 or EventID=7034) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        days * 86_400_000
    )
}

/// Requête XPath pour les plantages d'applications sur `days` jours.
pub fn application_query(days: u64) -> String {
    format!("*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {}]]]", days * 86_400_000)
}

/// Événements expliqués des `days` derniers jours, du plus récent au plus ancien.
pub fn recent(days: u64, our_service: &str, our_exes: &[&str]) -> Result<Vec<SysEvent>, String> {
    let mut raw = query("System", &system_query(days), 400)?;
    raw.extend(query("Application", &application_query(days), 100).unwrap_or_default());
    let mut v: Vec<SysEvent> = raw.iter().filter_map(|r| explain(r, our_service, our_exes)).collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.time));
    Ok(v)
}

/// Heure de démarrage de Windows (secondes Unix).
#[cfg(windows)]
pub fn boot_time() -> u64 {
    // SAFETY: fonction sans paramètre.
    let up = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } / 1000;
    crate::now_secs().saturating_sub(up)
}

#[cfg(not(windows))]
pub fn boot_time() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split('.').next()?.parse::<u64>().ok())
        .map(|up| crate::now_secs().saturating_sub(up))
        .unwrap_or(0)
}

#[cfg(windows)]
pub fn query(channel: &str, xpath: &str, max: usize) -> Result<Vec<RawEvent>, String> {
    use windows_sys::Win32::System::EventLog::*;
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let (c, q) = (wide(channel), wide(xpath));
    let mut out = Vec::new();
    // SAFETY: handles fermés avec EvtClose ; tampons dimensionnés par l'API.
    unsafe {
        let rs = EvtQuery(0, c.as_ptr(), q.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection);
        if rs == 0 {
            return Err(format!("lecture du journal {channel} impossible (erreur {})", std::io::Error::last_os_error()));
        }
        let mut handles = [0isize; 32];
        'outer: loop {
            let mut got = 0u32;
            if EvtNext(rs, handles.len() as u32, handles.as_mut_ptr(), 2000, 0, &mut got) == 0 {
                break;
            }
            for &h in &handles[..got as usize] {
                let mut used = 0u32;
                let mut count = 0u32;
                EvtRender(0, h, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut used, &mut count);
                let mut buf = vec![0u16; (used as usize / 2) + 1];
                if EvtRender(0, h, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut _, &mut used, &mut count) != 0 {
                    let n = (used as usize / 2).min(buf.len());
                    let xml = String::from_utf16_lossy(&buf[..n]);
                    out.extend(parse_events(&xml));
                }
                EvtClose(h);
                if out.len() >= max {
                    for &rest in handles[..got as usize].iter().skip_while(|&&x| x != h).skip(1) {
                        EvtClose(rest);
                    }
                    break 'outer;
                }
            }
        }
        EvtClose(rs);
    }
    Ok(out)
}

#[cfg(not(windows))]
pub fn query(_channel: &str, _xpath: &str, _max: usize) -> Result<Vec<RawEvent>, String> {
    Err("journal d'événements Windows indisponible sur ce système".into())
}

/// Ce qui est arrivé à la protection pendant qu'elle tournait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    /// pc_restart (prévu), pc_unexpected (courant, bouton, écran bleu),
    /// service_crashed (plantage de notre programme), service_killed.
    pub kind: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    /// Événement de Windows qui explique la cause, s'il existe.
    pub cause: Option<SysEvent>,
}

/// Diagnostique un arrêt non signalé de la protection.
/// `last_alive` : dernier signe de vie du service précédent ; `boot` : démarrage
/// de Windows ; `events` : événements expliqués (n'importe quel ordre).
pub fn diagnose(last_alive: u64, boot: u64, events: &[SysEvent]) -> Diagnosis {
    let near = |e: &&SysEvent, before: u64, after: u64| e.time + before >= last_alive && e.time <= after;
    if boot > last_alive + 30 {
        // Windows a redémarré depuis : la protection s'est arrêtée avec l'ordinateur.
        let window_end = boot + 600;
        let mut evs: Vec<&SysEvent> = events.iter().filter(|e| near(e, 900, window_end)).collect();
        evs.sort_by_key(|e| e.time);
        if let Some(b) = evs.iter().find(|e| e.kind == "bluescreen") {
            return Diagnosis {
                kind: "pc_unexpected",
                severity: "grave",
                title: format!("Ordinateur redémarré après un écran bleu ({})", b.title.trim_start_matches("Écran bleu ").trim_matches(['(', ')'])),
                detail: format!("{} La protection a été relancée au démarrage.", b.explanation),
                cause: Some((*b).clone()),
            };
        }
        if let Some(u) = evs.iter().find(|e| e.kind == "unexpected_shutdown" && e.id == 41).or_else(|| evs.iter().find(|e| e.kind == "unexpected_shutdown")) {
            return Diagnosis {
                kind: "pc_unexpected",
                severity: "attention",
                title: u.title.clone(),
                detail: format!("{} La protection s'est arrêtée avec l'ordinateur puis a été relancée au démarrage. Rien n'indique une attaque.", u.explanation),
                cause: Some((*u).clone()),
            };
        }
        if let Some(r) = evs.iter().rev().find(|e| e.kind == "restart_requested" || e.kind == "shutdown_requested") {
            let prog = r.details.first().map(|(_, v)| v.as_str()).unwrap_or("");
            return Diagnosis {
                kind: "pc_restart",
                severity: if r.severity == "attention" { "attention" } else { "info" },
                title: r.title.clone(),
                detail: format!("{} Programme : {}. La protection s'est arrêtée avec l'ordinateur puis a été relancée au démarrage : rien d'anormal.", r.explanation, if prog.is_empty() { "inconnu" } else { prog }),
                cause: Some((*r).clone()),
            };
        }
        return Diagnosis {
            kind: "pc_restart",
            severity: "info",
            title: "Ordinateur redémarré".into(),
            detail: "Windows a redémarré pendant que la protection tournait (arrêt, redémarrage ou mise à jour). La protection a été relancée au démarrage. Le journal de Windows ne précise pas qui l'a demandé.".into(),
            cause: None,
        };
    }
    // Windows tournait toujours : seul le programme de la protection s'est arrêté.
    let mut evs: Vec<&SysEvent> = events.iter().filter(|e| e.time + 60 >= last_alive).collect();
    evs.sort_by_key(|e| e.time);
    if let Some(c) = evs.iter().find(|e| e.kind == "app_crashed") {
        return Diagnosis {
            kind: "service_crashed",
            severity: "attention",
            title: "La protection a planté puis a été relancée".into(),
            detail: format!("{} Windows l'a relancée automatiquement. Ce n'est pas une attaque.", c.explanation),
            cause: Some((*c).clone()),
        };
    }
    Diagnosis {
        kind: "service_killed",
        severity: "grave",
        title: "Arrêt forcé de la protection".into(),
        detail: "Le programme de la protection a été arrêté de force pendant que Windows tournait (par un autre programme ou un administrateur), sans plantage enregistré. Windows l'a relancée automatiquement. Si vous n'avez rien fait, lancez une analyse complète.".into(),
        cause: evs.into_iter().find(|e| e.kind == "service_crashed").cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML_1074: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='User32' Guid='{b0aa8734-56f7-41cc-b2f4-de228e98b946}' EventSourceName='User32'/><EventID Qualifiers='32768'>1074</EventID><TimeCreated SystemTime='2026-12-10T10:39:58.1234567Z'/></System><EventData><Data Name='param1'>C:\Windows\servicing\TrustedInstaller.exe (PC-ERIC)</Data><Data Name='param2'>PC-ERIC</Data><Data Name='param3'>Système d&apos;exploitation : Service pack (planifié)</Data><Data Name='param4'>0x80020010</Data><Data Name='param5'>redémarrer</Data><Data Name='param6'></Data><Data Name='param7'>AUTORITE NT\Système</Data></EventData></Event>"#;
    const XML_41: &str = r#"<Event><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='{x}'/><EventID>41</EventID><TimeCreated SystemTime='2026-12-10T11:01:30.5Z'/></System><EventData><Data Name='BugcheckCode'>239</Data><Data Name='BugcheckParameter1'>0xffff</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>0</Data></EventData></Event>"#;
    const XML_APP: &str = r#"<Event><System><Provider Name='Application Error'/><EventID Qualifiers='0'>1000</EventID><TimeCreated SystemTime="2026-12-10T10:40:00.0Z"/></System><EventData><Data Name='AppName'>nguba-service.exe</Data><Data Name='AppVersion'>0.16.0.0</Data><Data Name='AppTimeStamp'>0</Data><Data Name='ModuleName'>ntdll.dll</Data><Data Name='ModuleVersion'>10</Data><Data Name='ModuleTimeStamp'>0</Data><Data Name='ExceptionCode'>c0000005</Data></EventData></Event>"#;

    #[test]
    fn time_parsing() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-12-10T10:39:58.1234567Z"), Some(1_796_899_198));
    }

    #[test]
    fn parses_and_explains_windows_update_restart() {
        let evs = parse_events(&format!("{XML_1074}\n{XML_41}"));
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].id, 1074);
        assert_eq!(evs[0].provider, "User32");
        let e = explain(&evs[0], "Nguba", &[]).unwrap();
        assert_eq!(e.kind, "restart_requested");
        assert_eq!(e.title, "Redémarrage par Windows Update");
        assert_eq!(e.severity, "info");
        assert!(e.details.iter().any(|(k, v)| k == "Raison donnée à Windows" && v.contains("Système d'exploitation")));
        assert!(e.details.iter().any(|(k, v)| k == "Compte" && v.contains("AUTORITE")));
    }

    #[test]
    fn kernel_power_bugcheck_is_a_bluescreen() {
        let e = explain(&parse_events(XML_41)[0], "", &[]).unwrap();
        assert_eq!(e.kind, "bluescreen");
        assert!(e.title.contains("0xEF"));
        assert!(e.explanation.contains("processus vital"));
    }

    #[test]
    fn unknown_program_restart_needs_attention() {
        let xml = XML_1074.replace(r"C:\Windows\servicing\TrustedInstaller.exe", r"C:\Users\x\AppData\Local\Temp\evil.exe").replace("0x80020010", "0x0");
        let e = explain(&parse_events(&xml)[0], "", &[]).unwrap();
        assert_eq!(e.severity, "attention");
        assert!(e.explanation.contains("evil.exe"));
    }

    #[test]
    fn only_our_crashes_are_kept() {
        let r = &parse_events(XML_APP)[0];
        assert!(explain(r, "", &["nguba-service.exe"]).is_some());
        assert!(explain(r, "", &["autre.exe"]).is_none());
    }

    #[test]
    fn diagnosis_after_planned_restart() {
        let up = explain(&parse_events(XML_1074)[0], "", &[]).unwrap();
        let last_alive = up.time - 30;
        let boot = up.time + 60;
        let d = diagnose(last_alive, boot, &[up]);
        assert_eq!(d.kind, "pc_restart");
        assert_eq!(d.severity, "info");
        assert!(d.detail.contains("Windows Update"));
    }

    #[test]
    fn diagnosis_bluescreen_wins() {
        let up = explain(&parse_events(XML_1074)[0], "", &[]).unwrap();
        let bsod = explain(&parse_events(XML_41)[0], "", &[]).unwrap();
        let d = diagnose(bsod.time - 100, bsod.time + 5, &[up, bsod]);
        assert_eq!(d.kind, "pc_unexpected");
        assert_eq!(d.severity, "grave");
    }

    #[test]
    fn diagnosis_without_reboot() {
        let crash = explain(&parse_events(XML_APP)[0], "", &["nguba-service.exe"]).unwrap();
        let boot = crash.time - 86_400;
        assert_eq!(diagnose(crash.time - 20, boot, std::slice::from_ref(&crash)).kind, "service_crashed");
        assert_eq!(diagnose(crash.time - 20, boot, &[]).kind, "service_killed");
    }
}

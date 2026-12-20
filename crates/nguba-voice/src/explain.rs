//! Alertes racontées en langage simple, pour être lues à voix haute.
//!
//! Les événements du journal du service portent souvent déjà un titre et une
//! explication ; ici on les rend « parlables » : nom de fichier au lieu du
//! chemin complet, pas de jargon, une phrase sur ce que NGUBA a fait et une
//! sur ce que la personne peut faire.

use serde_json::Value;

fn s<'a>(ev: &'a Value, k: &str) -> &'a str {
    ev.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Nom de fichier sans le dossier, sans « .exe ».
pub fn short_name(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let base = base.strip_suffix(".exe").or_else(|| base.strip_suffix(".EXE")).unwrap_or(base);
    base.to_string()
}

fn first_sentences(t: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for part in t.split_inclusive(['.', '!', '?']) {
        if !out.is_empty() && out.chars().count() + part.chars().count() > max_chars {
            break;
        }
        out.push_str(part);
    }
    let out = out.trim().to_string();
    if out.chars().count() > max_chars {
        let cut: String = out.chars().take(max_chars).collect();
        format!("{}…", cut.trim_end())
    } else {
        out
    }
}

fn actions_said(ev: &Value) -> Option<String> {
    let acts: Vec<&str> = ev.get("actions")?.as_array()?.iter().filter_map(Value::as_str).collect();
    (!acts.is_empty()).then(|| format!("NGUBA a réagi : {}.", acts.join(", ").trim_end_matches('.')))
}

/// Programme mis en cause par un événement (chemin de l'exécutable), s'il y en a un.
pub fn culprit(ev: &Value) -> Option<String> {
    for k in ["culprit", "image", "exe"] {
        let v = s(ev, k);
        if v.to_ascii_lowercase().ends_with(".exe") {
            return Some(v.to_string());
        }
    }
    None
}

/// Courte phrase qui résume l'événement (pour une liste d'alertes).
pub fn headline(ev: &Value) -> Option<String> {
    let t = match s(ev, "event") {
        "threat" => {
            let done = if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) { "mis en quarantaine" } else { "détecté" };
            format!("virus {done} : {}", short_name(s(ev, "path")))
        }
        "behavior" => {
            if s(ev, "level") == "block" {
                format!("rançongiciel arrêté : {}", short_name(s(ev, "image")))
            } else {
                format!("{} modifie beaucoup de fichiers", short_name(s(ev, "image")))
            }
        }
        "risky_file" => format!("programme inconnu à risque : {}", short_name(s(ev, "path"))),
        "files_restored" => "fichiers abîmés par un rançongiciel remis en état".into(),
        "exfiltration_suspected" => format!("fuite de données possible par {}", s(ev, "name")),
        "new_program_online" => format!("{} se connecte à Internet pour la première fois", s(ev, "name")),
        "scan_finished" => {
            let n = ev.get("threats").and_then(Value::as_u64).unwrap_or(0);
            if n == 0 {
                return None;
            }
            format!("analyse automatique : {n} menace{} traitée{}", if n > 1 { "s" } else { "" }, if n > 1 { "s" } else { "" })
        }
        "learned" | "decoys_ready" | "vault_ready" => return None,
        _ => {
            let t = s(ev, "title");
            if t.is_empty() {
                return None;
            }
            let who = culprit(ev).map(|c| format!(" ({})", short_name(&c))).unwrap_or_default();
            format!("{}{who}", t.trim_end_matches('.'))
        }
    };
    Some(t)
}

/// Explication complète, à lire à voix haute.
pub fn explain(ev: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    match s(ev, "event") {
        "threat" => {
            let rules: Vec<&str> = ev.get("detections").and_then(Value::as_array).map(|a| a.iter().filter_map(|d| d.get("rule")?.as_str()).collect()).unwrap_or_default();
            parts.push(format!("Le fichier {} contient un programme malveillant connu", short_name(s(ev, "path"))));
            if let Some(r) = rules.first() {
                parts.last_mut().unwrap().push_str(&format!(", reconnu par la signature {r}"));
            }
            parts.last_mut().unwrap().push('.');
            if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) {
                parts.push("Il a été mis en quarantaine : il ne peut plus rien faire. Vous n'avez rien d'autre à faire.".into());
            } else {
                parts.push("Il n'a pas été mis en quarantaine. Ouvrez l'écran Analyse ou demandez-moi une analyse rapide.".into());
            }
        }
        "behavior" => {
            let who = short_name(s(ev, "image"));
            if s(ev, "level") == "block" {
                parts.push(format!("Le programme {who} chiffrait vos fichiers très vite, comme un rançongiciel. NGUBA l'a arrêté."));
                parts.push("Les fichiers touchés sont remis en état depuis le coffre quand c'est possible.".into());
            } else {
                parts.push(format!("Le programme {who} modifie beaucoup de fichiers d'un coup. Cela peut être normal, par exemple une sauvegarde ou une synchronisation, mais c'est aussi ce que fait un rançongiciel."));
                parts.push("Si vous ne connaissez pas ce programme, demandez-moi de l'isoler.".into());
            }
        }
        "risky_file" => {
            let score = ev.get("score").and_then(Value::as_u64).unwrap_or(0);
            parts.push(format!("Un programme inconnu, {}, est arrivé sur l'ordinateur avec un score de risque de {score} sur 100.", short_name(s(ev, "path"))));
            parts.push("Ce n'est pas une preuve qu'il est dangereux. Ne l'ouvrez pas si vous n'êtes pas sûr de sa provenance.".into());
        }
        "exfiltration_suspected" => {
            let sent = ev.get("sent").and_then(Value::as_u64).unwrap_or(0) as f64 / 1_048_576.0;
            parts.push(format!("Le programme {} a envoyé {:.0} mégaoctets sur Internet, bien plus que d'habitude.", s(ev, "name"), sent));
            parts.push("Si ce n'est pas une sauvegarde ou un envoi que vous avez lancé, demandez-moi d'isoler ce programme.".into());
        }
        _ => {
            let title = s(ev, "title");
            let expl = s(ev, "explanation");
            let detail = s(ev, "detail");
            if !title.is_empty() {
                parts.push(format!("{}.", title.trim_end_matches('.')));
            } else if let Some(h) = headline(ev) {
                let mut h = h;
                if let Some(c) = h.get(..1) {
                    h = c.to_uppercase() + &h[1..];
                }
                parts.push(format!("{h}."));
            }
            let body = if expl.is_empty() { detail } else { expl };
            if !body.is_empty() {
                parts.push(first_sentences(body, 320));
            }
            if let Some(c) = culprit(ev) {
                parts.push(format!("Le programme en cause est {}.", short_name(&c)));
            }
            if let Some(a) = actions_said(ev) {
                parts.push(a);
            }
        }
    }
    if parts.is_empty() {
        return "Je n'ai pas de détail sur cette alerte. Ouvrez le journal pour la voir.".into();
    }
    parts.join(" ")
}

/// Date lisible à voix haute : « le 20/12 à 23 h 05 » (fuseau local en minutes, comme `-getTimezoneOffset()`).
pub fn when(secs: u64, tz_offset_min: i32) -> String {
    if secs == 0 {
        return String::new();
    }
    let t = secs as i64 + tz_offset_min as i64 * 60;
    let days = t.div_euclid(86_400);
    let sod = t.rem_euclid(86_400);
    // jours depuis 1970 -> date civile (algorithme de H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("le {:02}/{:02} à {} h {:02}", d, m, sod / 3600, (sod % 3600) / 60)
}

fn time_of(ev: &Value) -> u64 {
    ev.get("time").and_then(|t| t.as_u64().or_else(|| t.as_f64().map(|f| f as u64))).unwrap_or(0)
}

fn severity_said(sev: &str) -> Option<&'static str> {
    Some(match sev {
        "critique" | "critical" => "critique",
        "haute" | "high" | "elevee" | "élevée" => "élevée",
        "moyenne" | "medium" => "moyenne",
        "basse" | "low" | "faible" => "faible",
        "info" => "information",
        _ => return None,
    })
}

/// Tout ce que NGUBA sait d'un événement, à lire en entier (« donne-moi les détails »).
pub fn explain_full(ev: &Value, tz_offset_min: i32) -> String {
    let mut parts: Vec<String> = Vec::new();
    let w = when(time_of(ev), tz_offset_min);
    if !w.is_empty() {
        parts.push(format!("Alerte du {}.", w.trim_start_matches("le ")));
    }
    if let Some(sev) = severity_said(s(ev, "severity")) {
        parts.push(format!("Gravité : {sev}."));
    }
    // explication principale, sans coupure
    let title = s(ev, "title");
    let expl = if s(ev, "explanation").is_empty() { s(ev, "detail") } else { s(ev, "explanation") };
    match s(ev, "event") {
        "threat" | "behavior" | "risky_file" | "exfiltration_suspected" => parts.push(explain(ev)),
        _ => {
            if !title.is_empty() {
                parts.push(format!("{}.", title.trim_end_matches('.')));
            } else if let Some(h) = headline(ev) {
                parts.push(format!("{h}."));
            }
            if !expl.is_empty() {
                parts.push(expl.trim().to_string());
            }
        }
    }
    if let Some(r) = ev.get("detections").and_then(Value::as_array) {
        let rules: Vec<&str> = r.iter().filter_map(|d| d.get("rule")?.as_str()).collect();
        if rules.len() > 1 {
            parts.push(format!("Signatures qui l'ont reconnu : {}.", rules.join(", ")));
        }
    }
    for (k, label) in [("path", "Fichier"), ("image", "Programme"), ("culprit", "Programme responsable"), ("parent_image", "Lancé par"), ("app", "Application"), ("name", "Programme"), ("remote", "Destination"), ("domain", "Domaine"), ("rule", "Règle"), ("mitre", "Technique d'attaque connue"), ("kind", "Type"), ("cause", "Cause")] {
        let v = s(ev, k);
        if !v.is_empty() && !parts.iter().any(|p| p.contains(v)) {
            parts.push(format!("{label} : {v}."));
        }
    }
    let cmd = s(ev, "cmdline");
    if !cmd.is_empty() {
        let c: String = cmd.chars().take(300).collect();
        parts.push(format!("Commande lancée : {c}."));
    }
    if let Some(score) = ev.get("score").and_then(Value::as_u64) {
        parts.push(format!("Score de risque : {score} sur 100."));
    }
    if let Some(reasons) = ev.get("reasons").and_then(Value::as_array) {
        let r: Vec<&str> = reasons.iter().filter_map(Value::as_str).take(6).collect();
        if !r.is_empty() {
            parts.push(format!("Raisons : {}.", r.join(" ; ")));
        }
    }
    if let Some(users) = ev.get("users").and_then(Value::as_array) {
        let u: Vec<&str> = users.iter().filter_map(Value::as_str).collect();
        if !u.is_empty() {
            parts.push(format!("Comptes visés : {}.", u.join(", ")));
        }
    }
    if let Some(a) = actions_said(ev) {
        if !parts.iter().any(|p| p.starts_with("NGUBA a réagi")) {
            parts.push(a);
        }
    }
    if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) && !parts.iter().any(|p| p.contains("quarantaine")) {
        parts.push("Le fichier est en quarantaine.".into());
    }
    parts.push(advice(ev).into());
    parts.join(" ")
}

/// Que faire, selon le type d'événement.
fn advice(ev: &Value) -> &'static str {
    match s(ev, "event") {
        "threat" if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) => "Que faire : rien, la menace est neutralisée. Si vous pensez que c'est une erreur, vous pouvez restaurer le fichier depuis l'écran Quarantaine.",
        "threat" => "Que faire : lancez une analyse rapide et supprimez le fichier si vous ne le connaissez pas.",
        "behavior" | "exploit_behavior" | "script_threat" | "decoy_touched" => "Que faire : si vous ne reconnaissez pas ce programme, demandez-moi de l'isoler, puis lancez une analyse complète.",
        "logon_attack" => "Que faire : vérifiez que vos mots de passe sont solides ; les adresses qui attaquent sont bloquées automatiquement pendant 24 heures.",
        "risky_file" => "Que faire : ne l'ouvrez pas si vous n'êtes pas sûr de sa provenance ; l'écran Protection avancée donne son score détaillé.",
        "exfiltration_suspected" | "new_program_online" => "Que faire : si ce programme ne devrait pas utiliser Internet, demandez-moi de l'isoler.",
        "self_protection" => "Que faire : si cela se répète, lancez une analyse complète ; un logiciel malveillant essaie peut-être d'arrêter NGUBA.",
        _ => "Le journal de NGUBA garde la trace complète de cet événement.",
    }
}

/// Explication d'une anomalie de l'intelligence réseau (champs « quoi », « pourquoi », « que faire »).
pub fn explain_finding(title: &str, what: &str, why: &str, todo: Option<&str>) -> String {
    let mut out = format!("{}. {}", title.trim_end_matches('.'), first_sentences(what, 220));
    if !why.is_empty() {
        out.push(' ');
        out.push_str(&first_sentences(why, 220));
    }
    if let Some(t) = todo.filter(|t| !t.is_empty()) {
        out.push_str(" Conseil : ");
        out.push_str(&first_sentences(t, 160));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn menace_en_quarantaine() {
        let ev = json!({"event":"threat","path":"C:\\Users\\a\\Downloads\\facture.exe","detections":[{"rule":"EICAR"}],"quarantine_id":"1"});
        assert_eq!(headline(&ev).unwrap(), "virus mis en quarantaine : facture");
        let e = explain(&ev);
        assert!(e.contains("facture") && e.contains("EICAR") && e.contains("quarantaine"), "{e}");
        assert!(!e.contains("C:\\"), "pas de chemin complet à voix haute : {e}");
    }

    #[test]
    fn evenement_avec_titre_et_explication() {
        let ev = json!({"event":"exploit_behavior","title":"Word lance PowerShell","explanation":"Un document a lancé une commande cachée. C'est la marque d'un document piégé. Autre phrase.","image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","actions":["processus arrêté"],"severity":"haute"});
        let e = explain(&ev);
        assert!(e.starts_with("Word lance PowerShell."), "{e}");
        assert!(e.contains("powershell") && e.contains("processus arrêté"), "{e}");
        assert_eq!(culprit(&ev).unwrap(), "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        assert_eq!(headline(&ev).unwrap(), "Word lance PowerShell (powershell)");
    }

    #[test]
    fn evenements_sans_interet_ignores() {
        assert!(headline(&json!({"event":"learned"})).is_none());
        assert!(headline(&json!({"event":"scan_finished","threats":0})).is_none());
        assert!(headline(&json!({"event":"scan_finished","threats":2})).unwrap().contains("2 menaces"));
    }

    #[test]
    fn dates_locales() {
        // 2026-12-20 22:05 UTC = 23 h 05 à Douala (UTC+1)
        assert_eq!(when(1_797_804_300, 60), "le 20/12 à 23 h 05");
        assert_eq!(when(0, 60), "");
    }

    #[test]
    fn detail_complet() {
        let ev = json!({"event":"exploit_behavior","time":1_797_804_300u64,"severity":"haute","title":"Word lance PowerShell","explanation":"Un document a lancé une commande cachée. C'est la marque d'un document piégé.","image":"C:\\Windows\\powershell.exe","parent_image":"C:\\Office\\WINWORD.EXE","cmdline":"powershell -enc AAAA","mitre":"T1059.001","actions":["processus arrêté"]});
        let e = explain_full(&ev, 60);
        for want in ["20/12 à 23 h 05", "Gravité : élevée", "document piégé", "WINWORD.EXE", "powershell -enc", "T1059.001", "processus arrêté", "Que faire"] {
            assert!(e.contains(want), "manque « {want} » : {e}");
        }
    }

    #[test]
    fn coupe_les_longs_textes() {
        let long = "Une phrase. ".repeat(100);
        assert!(first_sentences(&long, 50).chars().count() <= 51);
        assert_eq!(first_sentences("Court.", 50), "Court.");
    }
}

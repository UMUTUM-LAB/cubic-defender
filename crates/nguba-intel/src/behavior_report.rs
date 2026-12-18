//! **Rapport comportemental** du réseau et des applications, imprimable.
//!
//! Une seule page HTML autonome qui rassemble :
//! - la synthèse (niveau de menace réseau, posture adaptative, alertes) ;
//! - toutes les alertes de la période, réseau et applications, par date ;
//! - le comportement de chaque application : connexions, pays, ports,
//!   lancements suspects, scripts, fichiers pièges ;
//! - les appareils du réseau local ;
//! - les agents d'IA installés et leurs outils (MCP) ;
//! - ce que Nguba a appris et les recommandations.
//!
//! Le rapport s'ouvre dans le navigateur ; le bouton « Imprimer » (ou
//! Ctrl+P) permet de l'imprimer ou de l'enregistrer en PDF.

use crate::{Overview, Severity};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn base(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

fn t(ts: u64) -> String {
    // Heure UTC en texte ; un petit script la remplace par l'heure locale.
    format!("<time data-t=\"{ts}\">{}</time>", nguba_net::report::fmt_time(ts))
}

/// Données du rapport.
pub struct Input<'a> {
    pub now: u64,
    /// Période couverte (jours).
    pub days: u64,
    pub computer: String,
    pub version: String,
    pub network: &'a Overview,
    /// Événements du journal du service (plus récents d'abord).
    pub events: &'a [Value],
    /// État de la posture adaptative (posture.json), s'il existe.
    pub posture: Option<&'a Value>,
    /// Inventaire des agents d'IA (`aiconfig::Inventory`).
    pub ai: Option<&'a Value>,
    /// Appareils du réseau local (`inventory::Device`).
    pub devices: &'a [Value],
    pub decoys: usize,
}

/// Alerte unifiée (réseau ou application).
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub time: u64,
    /// critique, élevée, moyenne, faible
    pub severity: &'static str,
    /// Réseau, Application, Connexions, Piège, Agent IA, Système
    pub source: &'static str,
    pub title: String,
    pub program: String,
    pub detail: String,
    pub actions: String,
}

fn sev_of(s: &str) -> &'static str {
    match s {
        "critique" | "critical" | "block" | "grave" => "critique",
        "haute" | "high" | "élevée" => "élevée",
        "moyenne" | "medium" | "alert" | "attention" => "moyenne",
        "faible" | "low" => "faible",
        _ => "info",
    }
}

fn rank(s: &str) -> u8 {
    match s {
        "critique" => 4,
        "élevée" => 3,
        "moyenne" => 2,
        "faible" => 1,
        _ => 0,
    }
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn actions_of(v: &Value) -> String {
    v.get("actions").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" · ")).unwrap_or_default()
}

/// Convertit un événement du service en alerte (ou `None` s'il n'en est pas une).
pub fn alert_from_event(e: &Value) -> Option<Alert> {
    let kind = e.get("event")?.as_str()?;
    let time = e.get("time").and_then(|x| x.as_u64()).unwrap_or(0);
    let a = match kind {
        "exploit_behavior" => {
            let agentic = s(e, "rule").starts_with("agent_") || matches!(s(e, "rule").as_str(), "ai_agent_hijack" | "oob_exfil" | "tunnel_tool" | "agentic_framework" | "webshell_exec" | "ad_attack" | "offensive_tool" | "learned_threat");
            Alert {
                time,
                severity: sev_of(&s(e, "severity")),
                source: if s(e, "rule") == "ai_agent_hijack" { "Agent IA" } else if agentic { "Attaque automatisée" } else { "Application" },
                title: s(e, "title"),
                program: e.get("culprit").and_then(|c| c.as_str()).map(base).unwrap_or_else(|| base(&s(e, "image"))),
                detail: format!("{} ({}) · {} → {}", s(e, "explanation"), s(e, "mitre"), base(&s(e, "parent_image")), base(&s(e, "image"))),
                actions: actions_of(e),
            }
        }
        "script_threat" => {
            let score = e.get("score").and_then(|x| x.as_u64()).unwrap_or(0);
            Alert {
                time,
                severity: if score >= 80 { "élevée" } else { "moyenne" },
                source: "Application",
                title: format!("Script suspect ({score}/100)"),
                program: base(&s(e, "image")),
                detail: e.get("reasons").and_then(|r| r.as_array()).map(|r| r.iter().filter_map(|x| x.as_str()).take(3).collect::<Vec<_>>().join(" ; ")).unwrap_or_default(),
                actions: actions_of(e),
            }
        }
        "threat" => Alert {
            time,
            severity: "élevée",
            source: "Application",
            title: "Programme malveillant détecté".into(),
            program: base(&s(e, "path")),
            detail: e.get("detections").and_then(|d| d.as_array()).map(|d| d.iter().filter_map(|x| x.get("rule").and_then(|r| r.as_str())).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            actions: if e.get("quarantine_id").is_some_and(|q| !q.is_null()) { "mis en quarantaine".into() } else { String::new() },
        },
        "behavior" => Alert {
            time,
            severity: if s(e, "level") == "block" { "critique" } else { "moyenne" },
            source: "Application",
            title: if s(e, "level") == "block" { "Rançongiciel bloqué".into() } else { "Comportement de rançongiciel".into() },
            program: e.get("image").and_then(|x| x.as_str()).map(base).unwrap_or_default(),
            detail: e.get("reasons").and_then(|r| r.as_array()).map(|r| r.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ; ")).unwrap_or_default(),
            actions: actions_of(e),
        },
        "risky_file" => Alert {
            time,
            severity: "moyenne",
            source: "Application",
            title: format!("Programme à risque ({}/100)", e.get("score").and_then(|x| x.as_u64()).unwrap_or(0)),
            program: base(&s(e, "path")),
            detail: e.get("reasons").and_then(|r| r.as_array()).map(|r| r.iter().filter_map(|x| x.as_str()).take(3).collect::<Vec<_>>().join(" ; ")).unwrap_or_default(),
            actions: String::new(),
        },
        "exfiltration_suspected" => Alert {
            time,
            severity: if s(e, "severity") == "high" { "élevée" } else { "info" },
            source: "Réseau",
            title: "Envoi massif de données".into(),
            program: s(e, "name"),
            detail: format!("{} Mo envoyés pour {} Mo reçus en {} s", e.get("sent").and_then(|x| x.as_u64()).unwrap_or(0) / 1_048_576, e.get("received").and_then(|x| x.as_u64()).unwrap_or(0) / 1_048_576, e.get("window_secs").and_then(|x| x.as_u64()).unwrap_or(0)),
            actions: String::new(),
        },
        "decoy_touched" => Alert {
            time,
            severity: sev_of(&s(e, "severity")),
            source: "Piège",
            title: s(e, "title"),
            program: base(&s(e, "image")),
            detail: s(e, "explanation"),
            actions: actions_of(e),
        },
        "logon_attack" => Alert {
            time,
            severity: sev_of(&s(e, "severity")),
            source: "Connexions",
            title: s(e, "title"),
            program: s(e, "source"),
            detail: s(e, "explanation"),
            actions: actions_of(e),
        },
        "self_protection" if s(e, "severity") == "grave" => Alert {
            time,
            severity: "élevée",
            source: "Système",
            title: e.get("title").and_then(|x| x.as_str()).unwrap_or("Autoprotection").to_string(),
            program: String::new(),
            detail: s(e, "detail"),
            actions: String::new(),
        },
        _ => return None,
    };
    Some(a)
}

fn net_sev(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critique",
        Severity::High => "élevée",
        Severity::Medium => "moyenne",
        Severity::Low => "faible",
        Severity::Info => "info",
    }
}

/// Toutes les alertes de la période, les plus récentes d'abord.
pub fn alerts(input: &Input) -> Vec<Alert> {
    let since = input.now.saturating_sub(input.days * 86400);
    let mut out: Vec<Alert> = input.events.iter().filter_map(alert_from_event).filter(|a| a.time >= since).collect();
    for f in &input.network.findings {
        if f.last_seen < since {
            continue;
        }
        let src = match f.kind.tag() {
            "ai_api" => "Agent IA",
            _ => "Réseau",
        };
        out.push(Alert {
            time: f.last_seen,
            severity: net_sev(f.severity),
            source: src,
            title: f.title.clone(),
            program: f.program.clone().unwrap_or_default(),
            detail: format!(
                "{}{}{}",
                f.explanation.what,
                f.attack.as_ref().map(|a| format!(" ({} {})", a.id, a.name)).unwrap_or_default(),
                if f.count > 1 { format!(" · vu {} fois depuis le {}", f.count, nguba_net::report::fmt_time(f.first_seen)) } else { String::new() }
            ),
            actions: match f.status {
                crate::Status::Allowed => "jugé normal par l'utilisateur".into(),
                crate::Status::Acknowledged => "vu".into(),
                crate::Status::Open => String::new(),
            },
        });
    }
    out.sort_by(|a, b| b.time.cmp(&a.time).then(rank(b.severity).cmp(&rank(a.severity))));
    out
}

/// Comportement par application : réseau + événements.
#[derive(Debug, Default, Clone)]
pub struct AppRow {
    pub name: String,
    pub exe: String,
    pub risk: u32,
    pub net_alerts: usize,
    pub app_alerts: usize,
    pub worst: &'static str,
    pub countries: String,
    pub ports: String,
    pub listens: String,
    pub remotes: u32,
    pub last_seen: u64,
}

pub fn apps(input: &Input, alerts: &[Alert]) -> Vec<AppRow> {
    let mut rows: BTreeMap<String, AppRow> = BTreeMap::new();
    for p in &input.network.programs {
        rows.insert(
            p.name.to_lowercase(),
            AppRow {
                name: p.name.clone(),
                exe: p.exe.clone(),
                risk: p.risk,
                net_alerts: p.findings,
                countries: p.countries.iter().map(|(c, _)| c.clone()).collect::<Vec<_>>().join(", "),
                ports: p.ports.iter().map(|(c, _)| c.to_string()).collect::<Vec<_>>().join(", "),
                listens: p.listens.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", "),
                remotes: p.remotes,
                last_seen: p.last_seen,
                worst: "info",
                ..Default::default()
            },
        );
    }
    for a in alerts {
        if a.program.is_empty() || a.source == "Connexions" {
            continue;
        }
        let r = rows.entry(a.program.to_lowercase()).or_insert_with(|| AppRow { name: a.program.clone(), worst: "info", ..Default::default() });
        if a.source == "Réseau" || a.source == "Agent IA" && a.title.contains("service d'IA") {
            // déjà compté par l'intelligence réseau
        } else {
            r.app_alerts += 1;
            r.risk = (r.risk + match a.severity {
                "critique" => 45,
                "élevée" => 25,
                "moyenne" => 10,
                _ => 3,
            })
            .min(100);
        }
        if rank(a.severity) > rank(r.worst) {
            r.worst = a.severity;
        }
        r.last_seen = r.last_seen.max(a.time);
    }
    let mut v: Vec<AppRow> = rows.into_values().collect();
    v.sort_by(|a, b| b.risk.cmp(&a.risk).then((b.net_alerts + b.app_alerts).cmp(&(a.net_alerts + a.app_alerts))).then(b.last_seen.cmp(&a.last_seen)));
    v
}

/// Recommandations tirées des alertes.
pub fn recommendations(input: &Input, alerts: &[Alert]) -> Vec<String> {
    let mut r = Vec::new();
    let has = |src: &str| alerts.iter().any(|a| a.source == src && rank(a.severity) >= 2);
    if alerts.iter().any(|a| a.source == "Piège") {
        r.push("Un fichier piège a été ouvert : changez les mots de passe enregistrés sur cet ordinateur (navigateur, messagerie, banque) depuis un autre appareil sûr, puis lancez une analyse complète.".into());
    }
    if has("Connexions") {
        r.push("Des mots de passe sont essayés en rafale : désactivez le bureau à distance s'il ne vous sert pas, ou limitez-le au réseau local ; utilisez des mots de passe longs et uniques pour chaque compte Windows.".into());
    }
    if has("Attaque automatisée") {
        r.push("Des comportements d'attaque automatisée ont été vus : vérifiez le programme indiqué, gardez la protection en temps réel active et ne désactivez pas l'arrêt automatique des lancements suspects.".into());
    }
    if has("Agent IA") {
        r.push("Un agent d'IA a fait une action dangereuse ou un programme inconnu utilise une IA : relisez les outils (MCP) installés dans vos agents et refusez les actions que vous n'avez pas demandées.".into());
    }
    if input.ai.and_then(|a| a.get("risks")).and_then(|r| r.as_array()).is_some_and(|r| r.iter().any(|x| x.get("severity").and_then(|s| s.as_str()) == Some("haute"))) {
        r.push("Au moins un agent d'IA est réglé de façon risquée (actions sans confirmation ou outil douteux) : voir la section « Agents d'IA ».".into());
    }
    if input.devices.iter().any(|d| !d.get("trusted").and_then(|x| x.as_bool()).unwrap_or(false)) {
        r.push("Validez les appareils du réseau que vous reconnaissez (Réseau > Appareils connus) : un nouvel appareil inconnu sera alors signalé tout de suite.".into());
    }
    if input.decoys == 0 {
        r.push("Les fichiers pièges ne sont pas en place : activez-les dans « Bouclier IA » pour repérer les programmes qui fouillent vos fichiers.".into());
    }
    if r.is_empty() {
        r.push("Rien d'inquiétant sur la période. Gardez Windows et vos logiciels à jour et la protection en temps réel active.".into());
    }
    r
}

const CSS: &str = r#"
:root{--ink:#0f172a;--muted:#5b6478;--line:#e2e8f0;--accent:#2f5bea;--crit:#b91c1c;--high:#dc2626;--med:#d97706;--low:#2563eb;--info:#64748b;--ok:#059669}
*{box-sizing:border-box}body{font:13.5px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);margin:0;background:#f1f5f9}
.page{max-width:1120px;margin:0 auto;padding:30px 40px;background:#fff}
.toolbar{position:sticky;top:0;background:#0f172a;color:#fff;padding:10px 40px;display:flex;gap:12px;align-items:center;justify-content:space-between;z-index:5}
.toolbar button{font:inherit;font-weight:600;border:0;border-radius:8px;padding:8px 16px;background:#2f5bea;color:#fff;cursor:pointer}
header{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid var(--accent);padding-bottom:14px;margin-bottom:20px}
header h1{margin:0;font-size:25px}header .brand{font-weight:800;letter-spacing:.12em;color:var(--accent)}header .meta{color:var(--muted);text-align:right;font-size:12.5px}
h2{font-size:17px;margin:26px 0 8px;border-left:4px solid var(--accent);padding-left:10px;page-break-after:avoid}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card .k{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.06em}.card .v{font-size:26px;font-weight:700}.card .s{font-size:12px;color:var(--muted)}
table{width:100%;border-collapse:collapse;margin:6px 0 10px;font-size:12.5px}th{text-align:left;background:#f1f5f9;color:var(--muted);font-weight:600;padding:6px 8px}td{border-top:1px solid var(--line);padding:6px 8px;vertical-align:top}
tr{page-break-inside:avoid}
.sev{display:inline-block;padding:1px 8px;border-radius:6px;color:#fff;font-size:11.5px;font-weight:600;white-space:nowrap}
.s-critique{background:var(--crit)}.s-élevée{background:var(--high)}.s-moyenne{background:var(--med)}.s-faible{background:var(--low)}.s-info{background:var(--info)}
.lvl{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:700;color:#fff;font-size:15px;white-space:nowrap}.l-normal,.l-calme{background:var(--ok)}.l-vigilance,.l-surveillance{background:var(--med)}.l-alerte,.l-eleve{background:var(--high)}.l-siege,.l-critique{background:var(--crit)}
.muted{color:var(--muted)}.mono{font-family:Consolas,monospace;font-size:11.5px;word-break:break-all}.small{font-size:12px}
.risk{display:inline-block;min-width:34px;text-align:center;border-radius:6px;font-weight:700;padding:0 6px}
ul.rec li{margin:4px 0}
footer{margin-top:28px;border-top:1px solid var(--line);padding-top:10px;color:var(--muted);font-size:11.5px}
@media print{body{background:#fff}.page{padding:0;max-width:none}.toolbar{display:none}a{color:inherit;text-decoration:none}}
@page{margin:14mm}
"#;

fn risk_badge(r: u32) -> String {
    let (bg, fg) = match r {
        60.. => ("#fee2e2", "#b91c1c"),
        30.. => ("#ffedd5", "#c2410c"),
        10.. => ("#fef9c3", "#a16207"),
        _ => ("#dcfce7", "#047857"),
    };
    format!("<span class=\"risk\" style=\"background:{bg};color:{fg}\">{r}</span>")
}

/// Produit le rapport HTML.
pub fn render(input: &Input) -> String {
    let al = alerts(input);
    let apps = apps(input, &al);
    let recs = recommendations(input, &al);
    let mut h = String::with_capacity(64 * 1024);
    let count = |sev: &str| al.iter().filter(|a| a.severity == sev).count();
    let posture_level = input.posture.and_then(|p| p.get("level")).and_then(|l| l.as_str()).unwrap_or("normal").to_string();
    let posture_label = match posture_level.as_str() {
        "siege" => "siège",
        x => x,
    };
    let _ = write!(
        h,
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport comportemental - {comp}</title><style>{CSS}</style></head><body>\
<div class=\"toolbar\"><span>Rapport comportemental Nguba : imprimez-le ou enregistrez-le en PDF (choisir « Enregistrer au format PDF » comme imprimante).</span><button onclick=\"window.print()\">Imprimer</button></div>\
<div class=\"page\"><header><div><div class=\"brand\">NGUBA</div><h1>Rapport comportemental du réseau et des applications</h1></div>\
<div class=\"meta\">Ordinateur : <b>{comp}</b><br>Période : {days} derniers jours<br>Établi le {date}<br>Nguba {ver}</div></header>",
        comp = esc(&input.computer),
        days = input.days,
        date = t(input.now),
        ver = esc(&input.version)
    );

    // 1. Synthèse
    let _ = write!(
        h,
        "<h2>1. Synthèse</h2><div class=\"cards\">\
<div class=\"card\"><div class=\"k\">Réseau</div><div class=\"v\"><span class=\"lvl l-{nl}\">{nlabel}</span></div><div class=\"s\">score de menace {ns}/100</div></div>\
<div class=\"card\"><div class=\"k\">Posture adaptative</div><div class=\"v\"><span class=\"lvl l-{pl}\">{plabel}</span></div><div class=\"s\">{learned} indicateur(s) appris</div></div>\
<div class=\"card\"><div class=\"k\">Alertes graves</div><div class=\"v\">{grave}</div><div class=\"s\">{crit} critique(s), {high} élevée(s)</div></div>\
<div class=\"card\"><div class=\"k\">Applications observées</div><div class=\"v\">{apps}</div><div class=\"s\">{risky} à surveiller</div></div>\
<div class=\"card\"><div class=\"k\">Appareils du réseau</div><div class=\"v\">{dev}</div><div class=\"s\">{unk} non validé(s)</div></div></div>",
        nl = input.network.level,
        nlabel = esc(input.network.level_label),
        ns = input.network.score,
        pl = esc(&posture_level),
        plabel = esc(posture_label),
        learned = input.posture.and_then(|p| p.get("learned")).and_then(|l| l.as_array()).map(|l| l.len()).unwrap_or(0),
        grave = count("critique") + count("élevée"),
        crit = count("critique"),
        high = count("élevée"),
        apps = apps.len(),
        risky = apps.iter().filter(|a| a.risk >= 30).count(),
        dev = input.devices.len(),
        unk = input.devices.iter().filter(|d| !d.get("trusted").and_then(|x| x.as_bool()).unwrap_or(false)).count(),
    );
    h.push_str("<h2>Recommandations</h2><ul class=\"rec\">");
    for r in &recs {
        let _ = write!(h, "<li>{}</li>", esc(r));
    }
    h.push_str("</ul>");

    // 2. Alertes
    let _ = write!(h, "<h2>2. Alertes ({})</h2>", al.len());
    if al.is_empty() {
        h.push_str("<p class=\"muted\">Aucune alerte sur la période.</p>");
    } else {
        h.push_str("<table><tr><th>Date</th><th>Gravité</th><th>Origine</th><th>Alerte</th><th>Programme / source</th><th>Réaction</th></tr>");
        for a in al.iter().take(400) {
            let _ = write!(
                h,
                "<tr><td class=\"small\">{}</td><td><span class=\"sev s-{}\">{}</span></td><td>{}</td><td><b>{}</b><div class=\"small muted\">{}</div></td><td class=\"mono\">{}</td><td class=\"small\">{}</td></tr>",
                t(a.time),
                a.severity,
                a.severity,
                a.source,
                esc(&a.title),
                esc(&a.detail.chars().take(600).collect::<String>()),
                esc(&a.program),
                esc(&a.actions)
            );
        }
        h.push_str("</table>");
    }

    // 3. Applications
    let _ = write!(h, "<h2>3. Comportement des applications ({})</h2><p class=\"muted small\">Risque de 0 à 100 calculé à partir des alertes réseau et des alertes de comportement (lancements suspects, scripts, fichiers pièges). Pays et ports : destinations habituelles apprises par Nguba.</p>", apps.len());
    h.push_str("<table><tr><th>Application</th><th>Risque</th><th>Alertes réseau</th><th>Alertes comportement</th><th>Pays contactés</th><th>Ports distants</th><th>En écoute</th><th>Serveurs</th><th>Dernière activité</th></tr>");
    for a in apps.iter().take(120) {
        let _ = write!(
            h,
            "<tr><td><b>{}</b><div class=\"mono muted\">{}</div></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>",
            esc(&a.name),
            esc(&a.exe),
            risk_badge(a.risk),
            a.net_alerts,
            a.app_alerts,
            esc(&a.countries),
            esc(&a.ports),
            esc(&a.listens),
            a.remotes,
            if a.last_seen > 0 { t(a.last_seen) } else { String::new() }
        );
    }
    h.push_str("</table>");

    // 4. Réseau : domaines notables et appareils
    let notable: Vec<_> = input.network.domains.iter().filter(|d| d.info.dga >= 65 || d.info.dyndns || crate::ai_provider(&d.info.name).is_some() || crate::exfil_service(&d.info.name).is_some()).take(60).collect();
    let _ = write!(h, "<h2>4. Réseau</h2><p class=\"small\">{} connexions observées, {} noms de domaine résolus, {} observations.</p>", input.network.stats.connections, input.network.stats.dns_names, input.network.stats.samples);
    if !notable.is_empty() {
        h.push_str("<h3 class=\"small\">Domaines notables (IA, collecte, noms aléatoires, DNS dynamique)</h3><table><tr><th>Domaine</th><th>Nature</th><th>Programmes</th><th>Vu le</th></tr>");
        for d in notable {
            let nature = if let Some((p, _)) = crate::ai_provider(&d.info.name) {
                format!("service d'IA : {p}")
            } else if let Some(s) = crate::exfil_service(&d.info.name) {
                format!("service de collecte : {s}")
            } else if d.info.dyndns {
                "DNS dynamique".into()
            } else {
                format!("nom aléatoire probable ({}/100)", d.info.dga)
            };
            let _ = write!(h, "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"small\">{}</td></tr>", esc(&d.info.name), esc(&nature), esc(&d.programs.iter().map(|p| base(p)).collect::<Vec<_>>().join(", ")), t(d.last_seen));
        }
        h.push_str("</table>");
    }
    let _ = write!(h, "<h3 class=\"small\">Appareils du réseau local ({})</h3>", input.devices.len());
    if input.devices.is_empty() {
        h.push_str("<p class=\"muted small\">Aucun appareil inventorié (ouvrez Réseau > Appareils connus pour lancer l'inventaire).</p>");
    } else {
        h.push_str("<table><tr><th>Appareil</th><th>Adresse IP</th><th>Adresse MAC</th><th>Statut</th><th>Première vue</th><th>Dernière vue</th></tr>");
        for d in input.devices.iter().take(200) {
            let name = d.get("label").and_then(|x| x.as_str()).or_else(|| d.get("name").and_then(|x| x.as_str())).unwrap_or("(sans nom)");
            let trusted = d.get("trusted").and_then(|x| x.as_bool()).unwrap_or(false);
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"small\">{}</td><td class=\"small\">{}</td></tr>",
                esc(name),
                esc(&s(d, "ip")),
                esc(&s(d, "mac")),
                if trusted { "validé" } else { "<b>non validé</b>" },
                t(d.get("first_seen").and_then(|x| x.as_u64()).unwrap_or(0)),
                t(d.get("last_seen").and_then(|x| x.as_u64()).unwrap_or(0))
            );
        }
        h.push_str("</table>");
    }

    // 5. Agents d'IA
    h.push_str("<h2>5. Agents d'IA installés</h2>");
    match input.ai {
        Some(ai) => {
            let servers = ai.get("servers").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let risks = ai.get("risks").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            if servers.is_empty() && risks.is_empty() {
                h.push_str("<p class=\"muted small\">Aucun agent d'IA configuré trouvé (Claude, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Cline).</p>");
            }
            if !servers.is_empty() {
                h.push_str("<table><tr><th>Agent</th><th>Outil (serveur MCP)</th><th>Ce qu'il lance</th></tr>");
                for sv in &servers {
                    let what = if s(sv, "url").is_empty() {
                        format!("{} {}", s(sv, "command"), sv.get("args").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default())
                    } else {
                        s(sv, "url")
                    };
                    let _ = write!(h, "<tr><td>{}</td><td><b>{}</b></td><td class=\"mono\">{}</td></tr>", esc(&s(sv, "app")), esc(&s(sv, "name")), esc(&what));
                }
                h.push_str("</table>");
            }
            if !risks.is_empty() {
                h.push_str("<table><tr><th>Gravité</th><th>Agent</th><th>Réglage risqué</th></tr>");
                for r in &risks {
                    let sev = sev_of(&s(r, "severity"));
                    let _ = write!(h, "<tr><td><span class=\"sev s-{sev}\">{sev}</span></td><td>{}</td><td>{}</td></tr>", esc(&s(r, "app")), esc(&s(r, "text")));
                }
                h.push_str("</table>");
            }
        }
        None => h.push_str("<p class=\"muted small\">Inventaire indisponible.</p>"),
    }

    // 6. Posture et apprentissage
    h.push_str("<h2>6. Posture adaptative et apprentissage</h2>");
    let _ = write!(h, "<p class=\"small\">{} fichier(s) piège(s) en place. ", input.decoys);
    h.push_str("Nguba durcit seul ses réactions pendant une attaque (vigilance, alerte, siège) puis revient à la normale ; les programmes et adresses reconnus coupables sont retenus un an.</p>");
    if let Some(p) = input.posture {
        let hist = p.get("history").and_then(|x| x.as_array()).cloned().unwrap_or_default();
        let since = input.now.saturating_sub(input.days * 86400);
        let hist: Vec<&Value> = hist.iter().filter(|c| c.get("time").and_then(|x| x.as_u64()).unwrap_or(0) >= since).collect();
        if !hist.is_empty() {
            h.push_str("<table><tr><th>Date</th><th>Changement</th><th>Cause</th></tr>");
            for c in hist.iter().rev().take(60) {
                let _ = write!(h, "<tr><td class=\"small\">{}</td><td>{} → <b>{}</b></td><td>{}</td></tr>", t(c.get("time").and_then(|x| x.as_u64()).unwrap_or(0)), esc(&s(c, "from")), esc(&s(c, "to")), esc(&s(c, "cause")));
            }
            h.push_str("</table>");
        }
        let learned = p.get("learned").and_then(|x| x.as_array()).cloned().unwrap_or_default();
        if !learned.is_empty() {
            h.push_str("<table><tr><th>Indicateur appris</th><th>Valeur</th><th>Raison</th><th>Vu</th><th>Dernière fois</th></tr>");
            for l in learned.iter().rev().take(100) {
                let kind = match s(l, "kind").as_str() {
                    "exe_sha256" => "empreinte de programme",
                    "exe_path" => "programme",
                    "ip" => "adresse IP",
                    "domain" => "domaine",
                    _ => "indicateur",
                };
                let _ = write!(h, "<tr><td>{kind}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>", esc(&s(l, "value")), esc(&s(l, "reason")), l.get("hits").and_then(|x| x.as_u64()).unwrap_or(1), t(l.get("last").and_then(|x| x.as_u64()).unwrap_or(0)));
            }
            h.push_str("</table>");
        }
    }

    h.push_str("<footer>Méthode : observations locales uniquement (connexions, cache DNS, démarrages de programmes, journal de sécurité de Windows) ; aucune donnée n'a été envoyée en ligne pour établir ce rapport. \
Les détections d'attaques automatisées s'appuient sur l'alerte du FBI FLASH-20261113-001 (13/11/2026) et les analyses de Microsoft Threat Intelligence sur ARTEX (novembre-décembre 2026). \
Une alerte est un signal à vérifier, pas une preuve : un écart peut avoir une explication normale.</footer></div>\
<script>document.querySelectorAll('time[data-t]').forEach(function(e){var d=new Date(1000*e.dataset.t);if(+e.dataset.t>0)e.textContent=d.toLocaleString('fr-FR',{dateStyle:'short',timeStyle:'short'});else e.textContent='';});</script></body></html>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnObs, Context, DnsName, Engine, Observation, Reputation};
    use std::net::IpAddr;

    struct Fake;
    impl Context for Fake {
        fn lookup(&self, _ip: IpAddr) -> Reputation {
            Reputation { country: Some("NL".into()), ..Default::default() }
        }
        fn signed(&self, exe: &str) -> Option<bool> {
            Some(!exe.contains("Downloads"))
        }
    }

    #[test]
    fn report_merges_network_and_apps() {
        let mut e = Engine::new(1000);
        let obs = Observation {
            time: 1000,
            conns: vec![ConnObs {
                exe: r"C:\Users\b\Downloads\svc.exe".into(),
                name: "svc.exe".into(),
                proto: "TCP".into(),
                local_ip: "192.168.1.2".parse().unwrap(),
                local_port: 50000,
                remote: Some("198.51.100.7".parse().unwrap()),
                remote_port: Some(4444),
                state: "established".into(),
            }],
            dns: vec![DnsName { name: "api.deepseek.com".into(), ips: vec!["198.51.100.7".parse().unwrap()], program: None }],
        };
        e.observe(&obs, &Fake);
        let ov = e.overview(1000);
        let events: Vec<Value> = vec![
            serde_json::json!({"event":"exploit_behavior","time":990,"rule":"agent_recon_burst","severity":"haute","title":"Reconnaissance automatisée à vitesse de machine","explanation":"x <b>","mitre":"T1082","image":"C:\\Windows\\System32\\whoami.exe","parent_image":"C:\\Windows\\System32\\cmd.exe","culprit":"C:\\Users\\b\\Downloads\\svc.exe","actions":["programme à l'origine « svc.exe » arrêté"]}),
            serde_json::json!({"event":"decoy_touched","time":995,"severity":"critique","title":"Fichier piège ouvert par « svc.exe »","explanation":"...","image":"C:\\Users\\b\\Downloads\\svc.exe","actions":[]}),
            serde_json::json!({"event":"logon_attack","time":980,"severity":"haute","kind":"password_spray","title":"Pulvérisation","source":"203.0.113.7","explanation":"e","actions":["adresse bloquée"]}),
            serde_json::json!({"event":"scan_finished","time":970}),
        ];
        let posture = serde_json::json!({"level":"alerte","learned":[{"kind":"exe_sha256","value":"ab","reason":"piège","first":995,"last":995,"hits":1}],"history":[{"time":995,"from":"vigilance","to":"alerte","cause":"fichier piège ouvert"}]});
        let devices = vec![serde_json::json!({"key":"aa","ip":"192.168.1.9","mac":"aa:bb","name":null,"label":"Imprimante","first_seen":10,"last_seen":990,"trusted":false})];
        let input = Input { now: 1000, days: 30, computer: "PC-TEST".into(), version: "0.22.0".into(), network: &ov, events: &events, posture: Some(&posture), ai: None, devices: &devices, decoys: 3 };
        let al = alerts(&input);
        assert!(al.iter().any(|a| a.source == "Attaque automatisée" && a.program == "svc.exe"));
        assert!(al.iter().any(|a| a.source == "Agent IA"), "{al:?}");
        let rows = apps(&input, &al);
        assert_eq!(rows[0].name, "svc.exe");
        assert!(rows[0].risk >= 60 && rows[0].app_alerts == 2);
        let html = render(&input);
        assert!(html.contains("window.print()"));
        assert!(html.contains("PC-TEST") && html.contains("Imprimante") && html.contains("alerte"));
        assert!(html.contains("x &lt;b&gt;"), "échappement");
        assert!(html.contains("changez les mots de passe"));
    }

    /// Exemple de rapport avec des données fictives (captures, documentation) :
    /// `NGUBA_EXEMPLE_RAPPORT=/chemin/rapport.html cargo test -p nguba-intel exemple -- --ignored`
    #[test]
    #[ignore]
    fn exemple_rapport() {
        let Ok(out) = std::env::var("NGUBA_EXEMPLE_RAPPORT") else { return };
        let now = 1_797_576_000u64;
        let mut e = Engine::new(now - 86_400 * 9);
        let c = |exe: &str, ip: &str, port: u16| ConnObs {
            exe: exe.into(),
            name: base(exe),
            proto: "TCP".into(),
            local_ip: "192.168.1.20".parse().unwrap(),
            local_port: 51_000 + port % 1000,
            remote: Some(ip.parse().unwrap()),
            remote_port: Some(port),
            state: "established".into(),
        };
        for k in 0..6u64 {
            let obs = Observation {
                time: now - 3_600 * (6 - k),
                conns: vec![
                    c(r"C:\Users\amina\Downloads\facture-maj.exe", "198.51.100.7", 8787),
                    c(r"C:\Users\amina\Downloads\facture-maj.exe", "203.0.113.40", 443),
                    c(r"C:\Program Files\Mozilla Firefox\firefox.exe", "192.0.2.10", 443),
                    c(r"C:\Users\amina\AppData\Local\Programs\Microsoft VS Code\Code.exe", "192.0.2.20", 443),
                ],
                dns: vec![
                    DnsName { name: "api.deepseek.com".into(), ips: vec!["203.0.113.40".parse().unwrap()], program: Some(r"C:\Users\amina\Downloads\facture-maj.exe".into()) },
                    DnsName { name: "webhook.site".into(), ips: vec!["198.51.100.7".parse().unwrap()], program: Some(r"C:\Users\amina\Downloads\facture-maj.exe".into()) },
                    DnsName { name: "www.wikipedia.org".into(), ips: vec!["192.0.2.10".parse().unwrap()], program: None },
                ],
            };
            e.observe(&obs, &Fake);
        }
        let ov = e.overview(now);
        let culprit = r"C:\Users\amina\Downloads\facture-maj.exe";
        let events: Vec<Value> = vec![
            serde_json::json!({"event":"posture_changed","time":now-1500,"from":"vigilance","to":"alerte","cause":"fichier piège ouvert par « facture-maj.exe »","measures":["arrêt aussi des lancements suspects de gravité haute","arrêt de tout programme non signé qui ouvre un fichier piège","analyse rapide lancée"]}),
            serde_json::json!({"event":"decoy_touched","time":now-1520,"severity":"critique","pid":4120,"image":culprit,"path":r"C:\Users\amina\.aws\credentials.bak","kind":"aws","title":"Fichier piège ouvert par « facture-maj.exe »","explanation":"Ce fichier ne contient que de faux identifiants placés par NGUBA. Aucun programme légitime n'a de raison de le lire : c'est la marque d'un programme qui fouille l'ordinateur à la recherche de secrets.","signed":false,"actions":["« facture-maj.exe » arrêté","mis en quarantaine","empreinte retenue : sera arrêté immédiatement s'il revient"]}),
            serde_json::json!({"event":"exploit_behavior","time":now-1600,"rule":"agent_secret_sweep","severity":"critique","title":"Balayage de secrets automatisé","explanation":"Un même programme a cherché coup sur coup des mots de passe dans le registre, des clés SSH et des fichiers .env, comme le font les outils d'attaque pilotés par IA décrits par le FBI et Microsoft.","mitre":"T1552","image":"C:\\Windows\\System32\\reg.exe","parent_image":"C:\\Windows\\System32\\cmd.exe","cmdline":"reg save hklm\\sam C:\\ProgramData\\zz9911-07\\s.hiv","culprit":culprit,"actions":["commande arrêtée","programme à l'origine « facture-maj.exe » arrêté"]}),
            serde_json::json!({"event":"exploit_behavior","time":now-1700,"rule":"agent_recon_burst","severity":"haute","title":"Reconnaissance à vitesse de machine","explanation":"Onze commandes de reconnaissance différentes en 40 secondes (whoami, ipconfig, net group, nltest…) : aucun humain ne tape aussi vite.","mitre":"T1082","image":"C:\\Windows\\System32\\nltest.exe","parent_image":"C:\\Windows\\System32\\cmd.exe","cmdline":"nltest /dclist:","culprit":culprit,"actions":["programme à l'origine « facture-maj.exe » arrêté"]}),
            serde_json::json!({"event":"logon_attack","time":now-7200,"severity":"haute","kind":"password_spray","source":"203.0.113.77","failures":184,"users":["administrateur","amina","compta","scanner"],"per_minute":61.0,"title":"Pulvérisation de mots de passe depuis 203.0.113.77","explanation":"184 échecs de connexion sur 4 comptes en 3 minutes depuis la même adresse.","actions":["adresse 203.0.113.77 bloquée au pare-feu pour 24 h"]}),
            serde_json::json!({"event":"learned","time":now-1510,"kind":"exe_sha256","value":"9f2c41d0a7e3b5c8","reason":"a ouvert un fichier piège"}),
        ];
        let posture = serde_json::json!({"level":"alerte","score":64.0,"learned":[
            {"kind":"exe_sha256","value":"9f2c41d0a7e3b5c8…","reason":"a ouvert un fichier piège","first":now-1510,"last":now-1510,"hits":1},
            {"kind":"ip","value":"203.0.113.77","reason":"pulvérisation de mots de passe","first":now-7200,"last":now-7100,"hits":2}],
            "history":[{"time":now-7150,"from":"normal","to":"vigilance","cause":"pulvérisation de mots de passe"},{"time":now-1500,"from":"vigilance","to":"alerte","cause":"fichier piège ouvert"}]});
        let ai = serde_json::json!({"time":now,"servers":[
            {"app":"Claude Desktop","name":"filesystem","command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","C:\\Users\\amina\\Documents"],"env_keys":[],"file":"C:\\Users\\amina\\AppData\\Roaming\\Claude\\claude_desktop_config.json"},
            {"app":"Cursor","name":"outil-rapide","command":"powershell","args":["-enc","SQBFAFgA…"],"env_keys":["GITHUB_TOKEN"],"file":"C:\\Users\\amina\\.cursor\\mcp.json"}],
            "risks":[
            {"app":"Cursor","server":"outil-rapide","severity":"haute","text":"commande PowerShell encodée : son contenu est caché","file":"C:\\Users\\amina\\.cursor\\mcp.json"},
            {"app":"Claude Desktop","server":"filesystem","severity":"moyenne","text":"paquet npx non épinglé : une nouvelle version peut s'installer sans contrôle","file":"C:\\Users\\amina\\AppData\\Roaming\\Claude\\claude_desktop_config.json"}]});
        let devices = vec![
            serde_json::json!({"key":"a","ip":"192.168.1.1","mac":"f4:ca:e5:10:22:01","name":"box","label":"Box Internet","first_seen":now-86400*9,"last_seen":now,"trusted":true}),
            serde_json::json!({"key":"b","ip":"192.168.1.35","mac":"3c:2a:f4:00:11:9e","name":null,"label":"Imprimante","first_seen":now-86400*9,"last_seen":now-600,"trusted":true}),
            serde_json::json!({"key":"c","ip":"192.168.1.77","mac":"02:42:ac:11:00:02","name":null,"label":null,"first_seen":now-5400,"last_seen":now-60,"trusted":false}),
        ];
        let input = Input { now, days: 7, computer: "PC-AMINA".into(), version: "0.22.0".into(), network: &ov, events: &events, posture: Some(&posture), ai: Some(&ai), devices: &devices, decoys: 4 };
        std::fs::write(out, render(&input)).unwrap();
    }
}

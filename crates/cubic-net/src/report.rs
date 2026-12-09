//! Rapport d'audit réseau en HTML autonome (une seule page, imprimable en PDF
//! depuis le navigateur : Imprimer > Enregistrer au format PDF).

use crate::checks::{severity_rank, SEVERITIES};
use crate::history::{Diff, Snapshot};
use serde_json::Value;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Note de 0 à 100 et lettre (A à E) selon les constats.
pub fn score(sev_counts: &[(String, usize)]) -> (u32, char) {
    let get = |s: &str| sev_counts.iter().find(|(k, _)| k == s).map(|(_, n)| *n as i64).unwrap_or(0);
    let penalty = get("critique") * 30 + get("élevée") * 15 + get("moyenne") * 6 + get("faible") * 2;
    let s = (100 - penalty).clamp(0, 100) as u32;
    let g = match s {
        90.. => 'A',
        75.. => 'B',
        55.. => 'C',
        35.. => 'D',
        _ => 'E',
    };
    (s, g)
}

pub fn fmt_time(t: u64) -> String {
    // Date UTC lisible (AAAA-MM-JJ HH:MM), sans dépendance.
    let days = (t / 86400) as i64;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", (t % 86400) / 3600, (t % 3600) / 60)
}

const CSS: &str = r#"
:root{--ink:#0f172a;--muted:#5b6478;--line:#e2e8f0;--accent:#2f5bea;--crit:#b91c1c;--high:#dc2626;--med:#d97706;--low:#2563eb;--info:#64748b;--ok:#059669}
*{box-sizing:border-box}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);margin:0;background:#f8fafc}
.page{max-width:1100px;margin:0 auto;padding:32px 40px;background:#fff}
header{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid var(--accent);padding-bottom:14px;margin-bottom:22px}
header h1{margin:0;font-size:26px}header .brand{font-weight:800;letter-spacing:.12em;color:var(--accent)}header .meta{color:var(--muted);text-align:right;font-size:13px}
h2{font-size:18px;margin:28px 0 10px;border-left:4px solid var(--accent);padding-left:10px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.card{border:1px solid var(--line);border-radius:10px;padding:14px 16px}.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}.card .v{font-size:30px;font-weight:700}
.grade{display:flex;gap:14px;align-items:center}.grade .g{width:58px;height:58px;border-radius:12px;display:grid;place-items:center;font-size:32px;font-weight:800;color:#fff}
.g-A{background:var(--ok)}.g-B{background:#65a30d}.g-C{background:var(--med)}.g-D{background:var(--high)}.g-E{background:var(--crit)}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line);margin-top:8px}.bar i{display:block;height:100%}
table{width:100%;border-collapse:collapse;margin:6px 0 10px;font-size:13px}th{text-align:left;background:#f1f5f9;color:var(--muted);font-weight:600;padding:7px 9px}td{border-top:1px solid var(--line);padding:7px 9px;vertical-align:top}
.sev{display:inline-block;padding:1px 8px;border-radius:6px;color:#fff;font-size:12px;font-weight:600;white-space:nowrap}
.s-critique{background:var(--crit)}.s-élevée{background:var(--high)}.s-moyenne{background:var(--med)}.s-faible{background:var(--low)}.s-info,.s-aucune,.s-inconnu{background:var(--info)}
.host{border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin:10px 0;page-break-inside:avoid}.host h3{margin:0 0 6px;font-size:15px}.muted{color:var(--muted)}
.mono{font-family:Consolas,monospace;font-size:12px}.plus{color:var(--high);font-weight:600}.minus{color:var(--ok);font-weight:600}
footer{margin-top:30px;border-top:1px solid var(--line);padding-top:10px;color:var(--muted);font-size:12px}
@media print{body{background:#fff}.page{padding:0}h2{page-break-after:avoid}}
"#;

fn sev_color(s: &str) -> &'static str {
    match s {
        "critique" => "#b91c1c",
        "élevée" => "#dc2626",
        "moyenne" => "#d97706",
        "faible" => "#2563eb",
        _ => "#64748b",
    }
}

/// Construit le rapport. `vulns` : liste de `ProductVulns` (sérialisés) ou `Null`.
pub fn html(snap: &Snapshot, diff: Option<&Diff>, vulns: &Value, author: &str) -> String {
    let mut findings: Vec<(&str, &crate::checks::Finding)> = snap.hosts.iter().flat_map(|h| h.findings.iter().map(move |f| (h.ip.as_str(), f))).collect();
    findings.sort_by_key(|(ip, f)| (severity_rank(&f.severity), ip.to_string(), f.port));
    let counts: Vec<(String, usize)> = SEVERITIES.iter().map(|s| (s.to_string(), findings.iter().filter(|(_, f)| f.severity == *s).count())).collect();
    let (score, grade) = score(&counts);
    let ports: usize = snap.hosts.iter().map(|h| h.ports.len()).sum();
    let total = findings.len().max(1);
    let mut o = String::new();
    o.push_str("<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport d'audit réseau - ");
    o.push_str(&esc(&snap.target));
    o.push_str("</title><style>");
    o.push_str(CSS);
    o.push_str("</style></head><body><div class=\"page\">");
    o.push_str(&format!(
        "<header><div><div class=\"brand\">CUBIC DEFENDER</div><h1>Rapport d'audit réseau</h1><div class=\"muted\">Cible : <b>{}</b>{}</div></div><div class=\"meta\">Scan du {}<br>Rapport généré le {}<br>Auditeur : {}</div></header>",
        esc(&snap.target),
        snap.profile.as_deref().map(|p| format!(" · profil {}", esc(p))).unwrap_or_default(),
        fmt_time(snap.time),
        fmt_time(crate::now_secs()),
        esc(author)
    ));
    // Synthèse.
    o.push_str("<h2>Synthèse</h2><div class=\"cards\">");
    o.push_str(&format!("<div class=\"card grade\"><div class=\"g g-{grade}\">{grade}</div><div><div class=\"k\">Note de sécurité</div><div class=\"v\">{score}/100</div></div></div>"));
    o.push_str(&format!("<div class=\"card\"><div class=\"k\">Machines</div><div class=\"v\">{}</div></div>", snap.hosts.len()));
    o.push_str(&format!("<div class=\"card\"><div class=\"k\">Ports ouverts</div><div class=\"v\">{ports}</div></div>"));
    o.push_str(&format!("<div class=\"card\"><div class=\"k\">Constats</div><div class=\"v\">{}</div><div class=\"bar\">", findings.len()));
    for (s, n) in &counts {
        if *n > 0 {
            o.push_str(&format!("<i style=\"width:{}%;background:{}\" title=\"{s} : {n}\"></i>", n * 100 / total, sev_color(s)));
        }
    }
    o.push_str("</div><div class=\"muted\">");
    o.push_str(&counts.iter().filter(|(_, n)| *n > 0).map(|(s, n)| format!("{n} {s}")).collect::<Vec<_>>().join(" · "));
    o.push_str("</div></div></div>");
    // Constats.
    o.push_str("<h2>Constats et corrections</h2>");
    if findings.is_empty() {
        o.push_str("<p>Aucun problème détecté par les vérifications automatiques.</p>");
    } else {
        o.push_str("<table><tr><th>Gravité</th><th>Machine</th><th>Port</th><th>Constat</th><th>Correction</th></tr>");
        for (ip, f) in &findings {
            o.push_str(&format!(
                "<tr><td><span class=\"sev s-{0}\">{0}</span></td><td class=\"mono\">{1}</td><td>{2}</td><td><b>{3}</b>{4}</td><td>{5}</td></tr>",
                esc(&f.severity),
                esc(ip),
                f.port.map(|p| format!("{p}/{}", f.proto)).unwrap_or_else(|| "–".into()),
                esc(&f.title),
                f.detail.as_deref().map(|d| format!("<br><span class=\"muted\">{}</span>", esc(d))).unwrap_or_default(),
                esc(&f.fix)
            ));
        }
        o.push_str("</table>");
    }
    // Failles connues.
    if let Some(list) = vulns.as_array().filter(|l| !l.is_empty()) {
        o.push_str("<h2>Failles connues (CVE) des logiciels identifiés</h2><table><tr><th>Logiciel</th><th>CVE</th><th>Gravité</th><th>Résumé</th></tr>");
        for p in list {
            let name = format!("{} {}", p["product"].as_str().unwrap_or(""), p["version"].as_str().unwrap_or(""));
            let vs = p["vulns"].as_array().cloned().unwrap_or_default();
            if vs.is_empty() {
                o.push_str(&format!("<tr><td>{}</td><td colspan=\"3\" class=\"muted\">aucune faille connue pour cette version</td></tr>", esc(&name)));
            }
            for v in vs.iter().take(15) {
                let sev = v["severity"].as_str().unwrap_or("inconnu");
                o.push_str(&format!(
                    "<tr><td>{}</td><td class=\"mono\">{}{}</td><td><span class=\"sev s-{}\">{} {}</span></td><td>{}</td></tr>",
                    esc(&name),
                    esc(v["id"].as_str().unwrap_or("")),
                    if v["exploited"].as_bool() == Some(true) { " <b style=\"color:#b91c1c\">exploitée</b>" } else { "" },
                    esc(sev),
                    esc(sev),
                    v["score"].as_f64().map(|s| format!("{s:.1}")).unwrap_or_default(),
                    esc(&v["summary"].as_str().unwrap_or("").chars().take(220).collect::<String>())
                ));
            }
        }
        o.push_str("</table>");
    }
    // Évolution.
    if let Some(d) = diff {
        o.push_str(&format!("<h2>Évolution depuis le scan du {}</h2>", fmt_time(d.since)));
        if d.is_empty() {
            o.push_str("<p>Aucun changement : mêmes machines, mêmes ports, mêmes versions.</p>");
        } else {
            o.push_str("<ul>");
            for ip in &d.new_hosts {
                o.push_str(&format!("<li><span class=\"plus\">+ machine</span> <span class=\"mono\">{}</span></li>", esc(ip)));
            }
            for ip in &d.gone_hosts {
                o.push_str(&format!("<li><span class=\"minus\">− machine</span> <span class=\"mono\">{}</span></li>", esc(ip)));
            }
            for c in &d.opened {
                o.push_str(&format!("<li><span class=\"plus\">+ port ouvert</span> <span class=\"mono\">{}:{}/{}</span> {}</li>", esc(&c.ip), c.port, c.proto, esc(c.after.as_deref().or(c.service.as_deref()).unwrap_or(""))));
            }
            for c in &d.closed {
                o.push_str(&format!("<li><span class=\"minus\">− port fermé</span> <span class=\"mono\">{}:{}/{}</span></li>", esc(&c.ip), c.port, c.proto));
            }
            for c in &d.changed {
                o.push_str(&format!("<li>version changée <span class=\"mono\">{}:{}</span> : {} → {}</li>", esc(&c.ip), c.port, esc(c.before.as_deref().unwrap_or("?")), esc(c.after.as_deref().unwrap_or("?"))));
            }
            o.push_str("</ul>");
        }
    }
    // Détail par machine.
    o.push_str("<h2>Détail par machine</h2>");
    for h in &snap.hosts {
        o.push_str(&format!(
            "<div class=\"host\"><h3><span class=\"mono\">{}</span> {}{}</h3>",
            esc(&h.ip),
            h.name.as_deref().map(esc).unwrap_or_default(),
            h.os.as_deref().map(|s| format!(" <span class=\"muted\">· {}</span>", esc(s))).unwrap_or_default()
        ));
        if h.ports.is_empty() {
            o.push_str("<p class=\"muted\">Aucun port ouvert parmi ceux testés.</p>");
        } else {
            o.push_str("<table><tr><th>Port</th><th>Service</th><th>Logiciel</th><th>Constats</th></tr>");
            for p in &h.ports {
                let fs: Vec<String> = h.findings.iter().filter(|f| f.port == Some(p.port) && f.proto == p.proto).map(|f| format!("<span class=\"sev s-{0}\">{0}</span> {1}", esc(&f.severity), esc(&f.title))).collect();
                o.push_str(&format!(
                    "<tr><td>{}/{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    p.port,
                    p.proto,
                    esc(p.service.as_deref().unwrap_or("?")),
                    esc(&[p.product.clone(), p.version.clone()].into_iter().flatten().collect::<Vec<_>>().join(" ")),
                    fs.join("<br>")
                ));
            }
            o.push_str("</table>");
        }
        o.push_str("</div>");
    }
    o.push_str("<footer>Rapport produit par CUBIC DEFENDER, logiciel créé par METSIEM Éric Gabriel. Les vérifications sont non intrusives (aucune exploitation, aucun essai de mot de passe) et portent uniquement sur le périmètre déclaré ; chaque action est inscrite au journal d'audit. Pour obtenir un PDF : Imprimer, puis « Enregistrer au format PDF ».</footer>");
    o.push_str("</div></body></html>");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{SnapHost, SnapPort};

    #[test]
    fn report_contains_grade_findings_and_escapes() {
        let f = crate::checks::Finding { port: Some(21), proto: "tcp".into(), id: "ftp-anonymous".into(), severity: "élevée".into(), title: "FTP <anonyme>".into(), detail: None, fix: "Fermer".into() };
        let snap = Snapshot {
            time: 1_765_000_000,
            kind: "ports".into(),
            target: "192.168.1.0/24".into(),
            profile: Some("standard".into()),
            hosts: vec![SnapHost { ip: "192.168.1.5".into(), mac: None, name: Some("nas".into()), ports: vec![SnapPort { port: 21, proto: "tcp".into(), service: Some("FTP".into()), product: Some("vsftpd".into()), version: Some("3.0.3".into()) }], findings: vec![f], os: Some("Linux".into()) }],
        };
        let d = Diff { since: 1_764_000_000, new_hosts: vec!["192.168.1.5".into()], ..Default::default() };
        let vulns = serde_json::json!([{ "product": "vsftpd", "version": "3.0.3", "vulns": [{ "id": "CVE-2021-3618", "severity": "élevée", "score": 7.4, "summary": "ALPACA", "exploited": false }] }]);
        let h = html(&snap, Some(&d), &vulns, "eric");
        assert!(h.contains("FTP &lt;anonyme&gt;"));
        assert!(h.contains("g-B"), "une constatation élevée : note B (85/100)");
        assert!(h.contains("85/100"));
        assert!(h.contains("CVE-2021-3618"));
        assert!(h.contains("+ machine"));
        assert!(h.contains("2025-12-06"));
        assert_eq!(score(&[("critique".into(), 4)]).1, 'E');
    }
}

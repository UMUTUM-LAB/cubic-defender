//! Vérifications de sécurité automatiques après un scan de ports (l'équivalent
//! des scripts « sûrs » de Nmap, écrits ici) : chaque service ouvert est
//! examiné avec des requêtes ordinaires et sans danger (lecture d'une page,
//! connexion anonyme, négociation SSH ou VNC). Aucune tentative de mot de
//! passe, aucune exploitation, rien n'est modifié sur la machine visée.

use crate::fingerprint::{connect, header, read_some};
use crate::portscan::OpenPort;
use crate::udp::UdpPort;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

/// Gravité, de la plus forte à la plus faible.
pub const SEVERITIES: &[&str] = &["critique", "élevée", "moyenne", "faible", "info"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub port: Option<u16>,
    /// `tcp`, `udp` ou `host`.
    pub proto: String,
    /// Identifiant stable (ex. `http-git-exposed`).
    pub id: String,
    /// `critique`, `élevée`, `moyenne`, `faible`, `info`.
    pub severity: String,
    pub title: String,
    pub detail: Option<String>,
    /// Que faire.
    pub fix: String,
}

pub fn severity_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len())
}

fn f(port: u16, proto: &str, id: &str, severity: &str, title: &str, detail: Option<String>, fix: &str) -> Finding {
    Finding { port: Some(port), proto: proto.into(), id: id.into(), severity: severity.into(), title: title.into(), detail, fix: fix.into() }
}

/// Gravité d'une faiblesse déjà relevée pendant l'identification.
fn weakness_finding(port: u16, proto: &str, w: &str) -> Finding {
    let l = w.to_lowercase();
    let (id, sev, fix) = if l.contains("smb version 1") {
        ("smb-v1", "critique", "Désactivez SMBv1 (Fonctionnalités Windows > Support de partage de fichiers SMB 1.0).")
    } else if l.contains("tftp") {
        ("tftp-open", "élevée", "Fermez TFTP s'il ne sert pas (démarrage réseau) : il ne demande aucun mot de passe.")
    } else if l.contains("upnp") {
        ("upnp-exposed", "moyenne", "Désactivez UPnP sur la box ou l'appareil s'il n'est pas nécessaire.")
    } else if l.contains("redis") {
        ("redis-noauth", "critique", "Exigez un mot de passe (requirepass) et n'exposez Redis qu'en local.")
    } else if l.contains("sans authentification") || l.contains("sans mot de passe") {
        ("noauth", "critique", "Activez l'authentification de ce service ou fermez-le au réseau.")
    } else if l.contains("ssh version 1") {
        ("ssh-v1", "élevée", "Désactivez le protocole SSH 1 dans la configuration du serveur.")
    } else if l.contains("nla") {
        ("rdp-no-nla", "élevée", "Exigez l'authentification au niveau du réseau (NLA) pour le Bureau à distance.")
    } else if l.contains("communauté") || l.contains("snmp") {
        ("snmp-public", "élevée", "Changez la communauté SNMP par défaut ou passez à SNMPv3.")
    } else if l.contains("signature smb") {
        ("smb-signing", "moyenne", "Exigez la signature SMB (stratégie « Signer numériquement les communications (toujours) »).")
    } else if l.contains("en clair") {
        ("cleartext", "moyenne", "Utilisez la version chiffrée du protocole (SFTP, FTPS, IMAPS...).")
    } else if l.contains("obsolète") {
        ("tls-old", "moyenne", "Désactivez TLS 1.0/1.1 et SSL ; gardez TLS 1.2 et 1.3.")
    } else if l.contains("amplification") || l.contains("récursi") {
        ("udp-amplification", "moyenne", "Limitez ce service au réseau local : il peut servir à des attaques par amplification.")
    } else {
        ("weakness", "moyenne", "Vérifiez la configuration de ce service.")
    };
    f(port, proto, id, sev, w, None, fix)
}

/// Vérifications d'une machine. `now` : date du jour (secondes Unix).
pub fn run(ip: IpAddr, open: &[OpenPort], udp: &[UdpPort], timeout: Duration, now: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    for o in open {
        let svc = o.service.clone().unwrap_or_default().to_uppercase();
        if let Some(w) = &o.weakness {
            out.push(weakness_finding(o.port, "tcp", w));
        }
        if o.port == 23 || svc == "TELNET" {
            out.push(f(o.port, "tcp", "telnet", "élevée", "Telnet ouvert : identifiants et commandes circulent en clair", None, "Fermez Telnet et utilisez SSH."));
        }
        if let Some(t) = &o.tls {
            out.extend(tls_findings(o.port, t, now));
        }
        if svc == "HTTP" {
            out.extend(http_checks(ip, o.port, timeout));
        }
        if svc == "FTP" {
            out.extend(ftp_anonymous(ip, o.port, timeout));
        }
        if svc == "SSH" {
            out.extend(ssh_algorithms(ip, o.port, timeout));
        }
        if svc == "VNC" || (5900..=5910).contains(&o.port) {
            out.extend(vnc_auth(ip, o.port, timeout));
        }
        if o.port == 2375 {
            out.extend(http_json_open(ip, o.port, timeout, "/version", "ApiVersion", "docker-api", "critique", "API Docker accessible sans authentification (prise de contrôle de la machine possible)", "Fermez le port 2375 ou protégez l'API par TLS mutuel (port 2376)."));
        }
        if o.port == 9200 {
            out.extend(http_json_open(ip, o.port, timeout, "/", "cluster_name", "elastic-open", "élevée", "Elasticsearch accessible sans authentification (données lisibles)", "Activez la sécurité d'Elasticsearch (xpack.security) et limitez l'accès."));
        }
        if o.weakness.is_none() && o.tls.is_none() {
            if let Some(r) = &o.risk {
                out.push(f(o.port, "tcp", "sensitive-port", "info", &format!("Service sensible exposé : {r}"), None, "Vérifiez que ce service doit vraiment être accessible depuis le réseau."));
            }
        }
    }
    for u in udp.iter().filter(|u| u.state == "open") {
        if let Some(w) = &u.weakness {
            out.push(weakness_finding(u.port, "udp", w));
        }
    }
    out.sort_by_key(|x| (severity_rank(&x.severity), x.port));
    out.dedup_by(|a, b| a.id == b.id && a.port == b.port);
    out
}

// ------------------------------------------------------------------ TLS ----

/// « 2027-03-01 » -> jours depuis 1970.
fn days_from_date(s: &str) -> Option<i64> {
    let mut it = s.get(..10)?.split('-');
    let (y, m, d): (i64, i64, i64) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    // Algorithme de Howard Hinnant (jours depuis l'époque civile).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

pub fn tls_findings(port: u16, t: &crate::fingerprint::TlsInfo, now: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(end) = t.not_after.as_deref().and_then(days_from_date) {
        let today = (now / 86400) as i64;
        if end < today {
            out.push(f(port, "tcp", "tls-expired", "moyenne", "Certificat TLS expiré", t.not_after.clone().map(|d| format!("expiré le {d}")), "Renouvelez le certificat."));
        } else if end - today < 30 {
            out.push(f(port, "tcp", "tls-expiring", "faible", "Certificat TLS bientôt expiré", Some(format!("expire dans {} jour(s)", end - today)), "Planifiez le renouvellement du certificat."));
        }
    }
    if t.self_signed {
        out.push(f(port, "tcp", "tls-self-signed", "faible", "Certificat auto-signé", t.subject.clone(), "Utilisez un certificat émis par une autorité reconnue (ou interne) pour éviter les attaques de l'intercepteur."));
    }
    out
}

// ----------------------------------------------------------------- HTTP ----

fn http_get(ip: IpAddr, port: u16, timeout: Duration, method: &str, path: &str) -> Option<(u16, String)> {
    let mut s = connect(ip, port, timeout)?;
    let host = match ip {
        IpAddr::V6(a) => format!("[{a}]"),
        IpAddr::V4(a) => a.to_string(),
    };
    let req = format!("{method} {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: CubicDefender\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let b = read_some(&mut s, 32 * 1024, Duration::from_millis(2500));
    let text = String::from_utf8_lossy(&b).into_owned();
    let code = text.strip_prefix("HTTP/")?.split_whitespace().nth(1)?.parse().ok()?;
    Some((code, text))
}

fn body(text: &str) -> &str {
    text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n")).map(|(_, b)| b).unwrap_or("")
}

/// Analyse de la page d'accueil (pure, testable).
pub fn http_root_findings(port: u16, code: u16, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(server) = header(text, "Server").or_else(|| header(text, "X-Powered-By")) {
        if server.chars().any(|c| c.is_ascii_digit()) {
            out.push(f(port, "tcp", "http-version-disclosure", "faible", "Le serveur web annonce sa version exacte", Some(server.to_string()), "Masquez la version (ServerTokens Prod, server_tokens off, removeServerHeader...)."));
        }
    }
    let b = body(text);
    if code == 200 && (b.contains("<title>Index of /") || b.contains("<h1>Index of /") || b.contains("Directory listing for /")) {
        out.push(f(port, "tcp", "http-dir-listing", "moyenne", "Liste des fichiers du site visible (listing de répertoire)", None, "Désactivez l'affichage des répertoires (Options -Indexes, autoindex off)."));
    }
    let lower = b.to_lowercase();
    for (needle, what) in [("welcome to nginx", "nginx"), ("apache2 ubuntu default page", "Apache"), ("it works!", "Apache"), ("iis windows server", "IIS")] {
        if code == 200 && lower.contains(needle) {
            out.push(f(port, "tcp", "http-default-page", "info", &format!("Page par défaut de {what} : serveur installé mais pas configuré"), None, "Retirez la page par défaut ou arrêtez le serveur s'il ne sert à rien."));
            break;
        }
    }
    if (200..400).contains(&code) && header(text, "X-Frame-Options").is_none() && !header(text, "Content-Security-Policy").is_some_and(|c| c.contains("frame-ancestors")) {
        out.push(f(port, "tcp", "http-no-frame-protection", "info", "Protection contre l'intégration dans un cadre absente (clickjacking)", None, "Ajoutez l'en-tête X-Frame-Options: DENY ou une politique CSP frame-ancestors."));
    }
    out
}

/// Chemins sensibles, testés par une simple lecture (GET).
const SENSITIVE_PATHS: &[(&str, &str, &str, &str, &str)] = &[
    ("/.git/HEAD", "ref: ", "http-git-exposed", "élevée", "Dépôt Git du site téléchargeable (code source, mots de passe éventuels)"),
    ("/.env", "=", "http-env-exposed", "élevée", "Fichier .env lisible (clés et mots de passe de l'application)"),
    ("/server-status", "Apache Server Status", "http-server-status", "moyenne", "Page d'état Apache publique (adresses et requêtes des visiteurs)"),
    ("/phpmyadmin/", "phpMyAdmin", "http-phpmyadmin", "moyenne", "Interface phpMyAdmin accessible"),
    ("/manager/html", "Tomcat", "http-tomcat-manager", "moyenne", "Console d'administration Tomcat accessible"),
];

pub fn http_checks(ip: IpAddr, port: u16, timeout: Duration) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some((code, root)) = http_get(ip, port, timeout, "GET", "/") else { return out };
    out.extend(http_root_findings(port, code, &root));
    for (path, needle, id, sev, title) in SENSITIVE_PATHS {
        if let Some((c, t)) = http_get(ip, port, timeout, "GET", path) {
            let b = body(&t);
            let html = b.trim_start().starts_with('<');
            let hit = c == 200 && b.contains(needle) && (!path.starts_with("/.") || !html);
            // Pour les chemins « /.x » : un site qui renvoie sa page d'accueil pour tout chemin n'est pas une fuite.
            if hit && !(path.starts_with("/.") && b == body(&root)) {
                out.push(f(port, "tcp", id, sev, title, Some(path.to_string()), "Bloquez l'accès à ce chemin depuis le serveur web ou retirez le fichier."));
            }
        }
    }
    if let Some((200, t)) = http_get(ip, port, timeout, "TRACE", "/") {
        if body(&t).starts_with("TRACE /") {
            out.push(f(port, "tcp", "http-trace", "faible", "Méthode HTTP TRACE activée", None, "Désactivez TRACE (TraceEnable off)."));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn http_json_open(ip: IpAddr, port: u16, timeout: Duration, path: &str, key: &str, id: &str, sev: &str, title: &str, fix: &str) -> Vec<Finding> {
    match http_get(ip, port, timeout, "GET", path) {
        Some((200, t)) if body(&t).contains(&format!("\"{key}\"")) => vec![f(port, "tcp", id, sev, title, None, fix)],
        _ => Vec::new(),
    }
}

// ------------------------------------------------------------------ FTP ----

/// Connexion anonyme (comme le permet le protocole FTP) : aucun mot de passe réel n'est essayé.
pub fn ftp_anonymous(ip: IpAddr, port: u16, timeout: Duration) -> Vec<Finding> {
    let Some(mut s) = connect(ip, port, timeout) else { return Vec::new() };
    let greet = read_some(&mut s, 2048, Duration::from_millis(2000));
    if !greet.starts_with(b"220") {
        return Vec::new();
    }
    if s.write_all(b"USER anonymous\r\n").is_err() {
        return Vec::new();
    }
    let r = read_some(&mut s, 1024, Duration::from_millis(2000));
    let ok = if r.starts_with(b"230") {
        true
    } else if r.starts_with(b"331") {
        s.write_all(b"PASS cubic@defender.invalid\r\n").is_ok() && read_some(&mut s, 1024, Duration::from_millis(2500)).starts_with(b"230")
    } else {
        false
    };
    let _ = s.write_all(b"QUIT\r\n");
    if ok {
        vec![f(port, "tcp", "ftp-anonymous", "élevée", "Connexion FTP anonyme acceptée (fichiers lisibles par tous)", None, "Désactivez l'accès anonyme du serveur FTP.")]
    } else {
        Vec::new()
    }
}

// ------------------------------------------------------------------ SSH ----

const WEAK_SSH: &[(&str, &str)] = &[
    ("diffie-hellman-group1-sha1", "échange de clés DH groupe 1 (1024 bits)"),
    ("diffie-hellman-group-exchange-sha1", "échange de clés SHA-1"),
    ("diffie-hellman-group14-sha1", "échange de clés SHA-1"),
    ("ssh-dss", "clé DSA"),
    ("arcfour", "chiffrement RC4"),
    ("arcfour128", "chiffrement RC4"),
    ("arcfour256", "chiffrement RC4"),
    ("3des-cbc", "chiffrement 3DES"),
    ("blowfish-cbc", "chiffrement Blowfish"),
    ("aes128-cbc", "chiffrement en mode CBC"),
    ("aes256-cbc", "chiffrement en mode CBC"),
    ("hmac-md5", "intégrité MD5"),
    ("hmac-md5-96", "intégrité MD5"),
    ("hmac-sha1-96", "intégrité SHA-1 tronquée"),
];

/// Algorithmes faibles annoncés dans le message KEXINIT du serveur.
pub fn ssh_weak_from_kexinit(b: &[u8]) -> Vec<String> {
    // Paquet : longueur (4), bourrage (1), type 20, cookie (16), puis 10 listes de noms.
    let Some(i) = (0..b.len().saturating_sub(6)).find(|&i| b[i + 5] == 20 && u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize <= 35000 && i + 22 <= b.len()) else {
        return Vec::new();
    };
    let mut pos = i + 6 + 16;
    let mut names: Vec<String> = Vec::new();
    for _ in 0..8 {
        let Some(len) = b.get(pos..pos + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize) else { break };
        let Some(list) = b.get(pos + 4..pos + 4 + len) else { break };
        names.extend(String::from_utf8_lossy(list).split(',').map(str::to_string));
        pos += 4 + len;
    }
    let mut weak: Vec<String> = WEAK_SSH.iter().filter(|(n, _)| names.iter().any(|x| x == n)).map(|(n, why)| format!("{n} ({why})")).collect();
    weak.dedup();
    weak
}

pub fn ssh_algorithms(ip: IpAddr, port: u16, timeout: Duration) -> Vec<Finding> {
    let Some(mut s) = connect(ip, port, timeout) else { return Vec::new() };
    let banner = read_some(&mut s, 512, Duration::from_millis(2000));
    if !banner.starts_with(b"SSH-") || s.write_all(b"SSH-2.0-CubicDefender\r\n").is_err() {
        return Vec::new();
    }
    let mut b = Vec::new();
    for _ in 0..6 {
        let more = read_some(&mut s, 16 * 1024, Duration::from_millis(1200));
        if more.is_empty() {
            break;
        }
        b.extend(more);
        if b.len() > 200 {
            break;
        }
    }
    // La bannière peut être suivie, dans le même paquet, du KEXINIT.
    let start = b.windows(2).position(|w| w == b"\r\n").filter(|_| b.starts_with(b"SSH-")).map(|p| p + 2).unwrap_or(0);
    let weak = ssh_weak_from_kexinit(&b[start..]);
    if weak.is_empty() {
        return Vec::new();
    }
    vec![f(port, "tcp", "ssh-weak-algorithms", "moyenne", "SSH accepte des algorithmes faibles", Some(weak.join(", ")), "Retirez ces algorithmes de la configuration (KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms).")]
}

// ------------------------------------------------------------------ VNC ----

pub fn vnc_auth(ip: IpAddr, port: u16, timeout: Duration) -> Vec<Finding> {
    let Some(mut s) = connect(ip, port, timeout) else { return Vec::new() };
    let v = read_some(&mut s, 12, Duration::from_millis(2000));
    if !v.starts_with(b"RFB ") || v.len() < 12 {
        return Vec::new();
    }
    if s.write_all(&v[..12]).is_err() {
        return Vec::new();
    }
    let r = read_some(&mut s, 64, Duration::from_millis(2000));
    let none = if &v[..11] == b"RFB 003.003" {
        r.len() >= 4 && u32::from_be_bytes([r[0], r[1], r[2], r[3]]) == 1
    } else {
        r.first().is_some_and(|&n| n > 0 && r[1..].iter().take(n as usize).any(|&t| t == 1))
    };
    if none {
        vec![f(port, "tcp", "vnc-noauth", "critique", "VNC sans mot de passe : l'écran est contrôlable par tous", None, "Définissez un mot de passe VNC ou fermez ce port.")]
    } else {
        Vec::new()
    }
}

/// Résumé : nombre de constats par gravité.
pub fn counts(findings: &[Finding]) -> Vec<(String, usize)> {
    SEVERITIES.iter().map(|s| (s.to_string(), findings.iter().filter(|x| x.severity == *s).count())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn serve(responses: Vec<(&'static str, String)>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = c.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = req.lines().next().unwrap_or("").to_string();
                let resp = responses.iter().find(|(p, _)| line.contains(&format!(" {p} "))).map(|(_, r)| r.clone()).unwrap_or_else(|| "HTTP/1.0 404 Not Found\r\n\r\nnon".into());
                let _ = c.write_all(resp.as_bytes());
            }
        });
        port
    }

    #[test]
    fn http_findings() {
        let port = serve(vec![
            ("/", "HTTP/1.0 200 OK\r\nServer: Apache/2.4.29 (Ubuntu)\r\n\r\n<html><title>Index of /</title></html>".into()),
            ("/.git/HEAD", "HTTP/1.0 200 OK\r\n\r\nref: refs/heads/main\n".into()),
            ("/.env", "HTTP/1.0 200 OK\r\n\r\n<html>accueil</html>".into()),
        ]);
        let r = http_checks("127.0.0.1".parse().unwrap(), port, Duration::from_millis(800));
        let ids: Vec<&str> = r.iter().map(|x| x.id.as_str()).collect();
        assert!(ids.contains(&"http-version-disclosure"), "{ids:?}");
        assert!(ids.contains(&"http-dir-listing"));
        assert!(ids.contains(&"http-git-exposed"));
        assert!(!ids.contains(&"http-env-exposed"), "page HTML renvoyée pour .env : pas une fuite");
    }

    #[test]
    fn ftp_anonymous_detected() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut c)) = l.incoming().next() {
                let _ = c.write_all(b"220 test\r\n");
                let mut buf = [0u8; 256];
                let _ = c.read(&mut buf);
                let _ = c.write_all(b"331 password\r\n");
                let _ = c.read(&mut buf);
                let _ = c.write_all(b"230 logged in\r\n");
                let _ = c.read(&mut buf);
            }
        });
        let r = ftp_anonymous("127.0.0.1".parse().unwrap(), port, Duration::from_millis(800));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].severity, "élevée");
    }

    #[test]
    fn ssh_kexinit_weak_algorithms() {
        let lists = ["curve25519-sha256,diffie-hellman-group1-sha1", "ssh-ed25519,ssh-dss", "aes128-ctr,3des-cbc", "aes128-ctr", "hmac-sha2-256,hmac-md5", "hmac-sha2-256", "none", "none", "", ""];
        let mut payload = vec![20u8];
        payload.extend([7u8; 16]);
        for l in lists {
            payload.extend((l.len() as u32).to_be_bytes());
            payload.extend(l.as_bytes());
        }
        payload.extend([0u8; 5]);
        let pad = 4u8;
        let mut pkt = ((payload.len() + 1 + pad as usize) as u32).to_be_bytes().to_vec();
        pkt.push(pad);
        pkt.extend(payload);
        pkt.extend([0u8; 4]);
        let w = ssh_weak_from_kexinit(&pkt);
        assert_eq!(w.len(), 4, "{w:?}");
        assert!(w[0].starts_with("diffie-hellman-group1-sha1"));
    }

    #[test]
    fn tls_dates_and_weakness_mapping() {
        assert_eq!(days_from_date("1970-01-02"), Some(1));
        assert_eq!(days_from_date("2026-12-09"), Some(20796));
        let t = crate::fingerprint::TlsInfo { version: "TLS 1.2".into(), not_after: Some("2026-12-20".into()), self_signed: true, ..Default::default() };
        let r = tls_findings(443, &t, 20796 * 86400);
        let ids: Vec<&str> = r.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["tls-expiring", "tls-self-signed"]);
        assert_eq!(weakness_finding(445, "tcp", "SMB version 1 (obsolète, exploité par WannaCry)").severity, "critique");
        assert_eq!(weakness_finding(445, "tcp", "signature SMB non exigée (attaques par relais possibles)").severity, "moyenne");
        assert_eq!(severity_rank("élevée"), 1);
    }
}

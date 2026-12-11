//! Identification des services et de leur version, par nos propres sondes.
//!
//! Pour chaque port TCP ouvert : on écoute d'abord ce que le service annonce
//! (SSH, FTP, SMTP...), sinon on lui parle dans son protocole (HTTP, TLS,
//! SMB, RDP, PostgreSQL, Redis). Rien n'est copié des bases de Nmap.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServiceInfo {
    /// Protocole reconnu (ex. « SSH », « HTTP », « SMB »).
    pub protocol: Option<String>,
    /// Logiciel (ex. « OpenSSH », « nginx », « Microsoft IIS »).
    pub product: Option<String>,
    pub version: Option<String>,
    /// Détails : système deviné, options de sécurité...
    pub extra: Vec<String>,
    /// Première ligne utile renvoyée par le service.
    pub banner: Option<String>,
    pub tls: Option<TlsInfo>,
    /// Faiblesse constatée par la sonde (ex. « signature SMB non exigée »).
    pub weakness: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsInfo {
    pub version: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Date de fin de validité du certificat, ex. « 2027-03-01 ».
    pub not_after: Option<String>,
    pub self_signed: bool,
}

/// Sonde active : renvoie `true` si le service est reconnu.
type Probe = fn(IpAddr, u16, Duration, &mut ServiceInfo) -> bool;

const IO_TIMEOUT: Duration = Duration::from_millis(2000);

pub(crate) fn connect(ip: IpAddr, port: u16, timeout: Duration) -> Option<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).ok()?;
    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
    Some(s)
}

/// Lit jusqu'à `max` octets ou jusqu'à la fin du délai.
pub(crate) fn read_some(s: &mut TcpStream, max: usize, total: Duration) -> Vec<u8> {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < max && start.elapsed() < total {
        let _ = s.set_read_timeout(Some(total.saturating_sub(start.elapsed()).max(Duration::from_millis(50))));
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
        if out.len() >= 4 && looks_complete(&out) {
            break;
        }
    }
    out
}

fn looks_complete(b: &[u8]) -> bool {
    // Une ligne terminée suffit pour les protocoles texte.
    b.ends_with(b"\n") && !b.starts_with(b"HTTP/")
}

/// Ports où le client doit parler en premier (inutile d'attendre une bannière).
fn client_speaks_first(port: u16) -> bool {
    matches!(crate::services::name(port), Some("HTTP" | "HTTPS"))
        || matches!(port, 53 | 135 | 139 | 445 | 3389 | 5432 | 6379 | 1433 | 2375 | 5985 | 9200 | 27017)
}

/// Identifie le service d'un port TCP ouvert.
pub fn identify(ip: IpAddr, port: u16, timeout: Duration) -> ServiceInfo {
    let mut info = ServiceInfo::default();
    // 1. Le service s'annonce-t-il ?
    if !client_speaks_first(port) {
        if let Some(mut s) = connect(ip, port, timeout) {
            let b = read_some(&mut s, 2048, Duration::from_millis(1500));
            if !b.is_empty() {
                info.banner = first_line(&b);
                if from_banner(&b, &mut info) {
                    return info;
                }
            }
        }
    }
    // 2. Sondes actives selon le port, puis génériques (HTTP, TLS).
    let known: &[Probe] = match port {
        445 | 139 => &[probe_smb],
        3389 => &[probe_rdp],
        5432 => &[probe_postgres],
        6379 => &[probe_redis],
        _ => &[],
    };
    for p in known {
        if p(ip, port, timeout, &mut info) {
            return info;
        }
    }
    if probe_http(ip, port, timeout, &mut info) || probe_tls(ip, port, timeout, &mut info) {
        return info;
    }
    info
}

fn first_line(b: &[u8]) -> Option<String> {
    // Réponse binaire (protocole inconnu) : rien de lisible à afficher.
    let printable = b.iter().filter(|c| c.is_ascii_graphic() || **c == b' ' || **c == b'\r' || **c == b'\n' || **c == b'\t').count();
    if printable * 10 < b.len() * 8 {
        return None;
    }
    let t = String::from_utf8_lossy(b);
    let l = t.lines().map(str::trim).find(|l| !l.is_empty())?;
    let clean: String = l.chars().map(|c| if c.is_control() { ' ' } else { c }).take(160).collect();
    (!clean.trim().is_empty()).then(|| clean.trim().to_string())
}

fn set(info: &mut ServiceInfo, proto: &str, product: Option<&str>, version: Option<&str>) {
    info.protocol = Some(proto.to_string());
    if let Some(p) = product.filter(|p| !p.is_empty()) {
        info.product = Some(p.to_string());
    }
    if let Some(v) = version.filter(|v| !v.is_empty()) {
        info.version = Some(v.to_string());
    }
}

/// Premier « mot » ressemblant à un numéro de version après `after`.
fn version_after<'a>(s: &'a str, after: &str) -> Option<&'a str> {
    let i = s.to_ascii_lowercase().find(&after.to_ascii_lowercase())? + after.len();
    let rest = s[i..].trim_start_matches([' ', '/', '_', '-', 'v', 'V', '(']);
    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')).unwrap_or(rest.len());
    let v = rest[..end].trim_end_matches(['.', '-']);
    v.chars().next().filter(|c| c.is_ascii_digit()).map(|_| v)
}

fn os_hint(s: &str, info: &mut ServiceInfo) {
    let l = s.to_ascii_lowercase();
    for (k, name) in [
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("centos", "CentOS"),
        ("red hat", "Red Hat"),
        ("fedora", "Fedora"),
        ("raspbian", "Raspbian"),
        ("freebsd", "FreeBSD"),
        ("win64", "Windows"),
        ("win32", "Windows"),
        ("microsoft", "Windows"),
    ] {
        if l.contains(k) {
            let h = format!("système : {name}");
            if !info.extra.contains(&h) {
                info.extra.push(h);
            }
            return;
        }
    }
}

/// Reconnaît un service à ce qu'il annonce. Renvoie `true` si identifié.
pub fn from_banner(b: &[u8], info: &mut ServiceInfo) -> bool {
    if b.first() == Some(&0xff) && b.len() >= 3 && (251..=254).contains(&b[1]) {
        set(info, "Telnet", None, None);
        return true;
    }
    // MySQL / MariaDB : paquet de poignée de main binaire.
    if b.len() > 5 && b[3] == 0 && (b[4] == 0x0a || b[4] == 0xff) {
        if b[4] == 0x0a {
            let v: Vec<u8> = b[5..].iter().take_while(|c| **c != 0).copied().collect();
            let v = String::from_utf8_lossy(&v).to_string();
            let product = if v.to_ascii_lowercase().contains("mariadb") { "MariaDB" } else { "MySQL" };
            let ver = v.split('-').find(|p| p.starts_with(|c: char| c.is_ascii_digit()) && !p.starts_with("5.5.5")).unwrap_or(&v).to_string();
            set(info, "MySQL", Some(product), Some(&ver));
            os_hint(&v, info);
        } else {
            set(info, "MySQL", Some("MySQL/MariaDB"), None);
            info.extra.push("connexions refusées depuis cette adresse".into());
        }
        return true;
    }
    let t = String::from_utf8_lossy(b);
    let line = t.lines().next().unwrap_or("").trim();
    if let Some(rest) = line.strip_prefix("SSH-") {
        // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
        let soft = rest.split_once('-').map(|x| x.1).unwrap_or(rest);
        let (prod, comment) = soft.split_once(' ').unwrap_or((soft, ""));
        let (name, ver) = prod.split_once('_').unwrap_or((prod, ""));
        set(info, "SSH", Some(name), Some(ver));
        if rest.starts_with("1.") {
            info.weakness = Some("SSH version 1 (obsolète, non sûr)".into());
        }
        os_hint(comment, info);
        return true;
    }
    if let Some(rest) = line.strip_prefix("RFB ") {
        set(info, "VNC", None, Some(rest.trim()));
        return true;
    }
    if line.starts_with("+OK") {
        set(info, "POP3", None, None);
        for p in ["Dovecot", "Cyrus", "Courier", "Microsoft Exchange"] {
            if line.contains(p) {
                info.product = Some(p.into());
            }
        }
        os_hint(line, info);
        return true;
    }
    if line.starts_with("* OK") {
        set(info, "IMAP", None, None);
        for p in ["Dovecot", "Cyrus", "Courier", "Microsoft Exchange"] {
            if line.contains(p) {
                info.product = Some(p.into());
            }
        }
        os_hint(line, info);
        return true;
    }
    if line.starts_with("220") {
        let l = line.to_ascii_lowercase();
        let smtp = l.contains("smtp") || l.contains("esmtp") || l.contains("postfix") || l.contains("exim") || l.contains("sendmail");
        let products: &[(&str, &str)] = &[
            ("vsftpd", "vsftpd"),
            ("proftpd", "ProFTPD"),
            ("pure-ftpd", "Pure-FTPd"),
            ("filezilla", "FileZilla Server"),
            ("microsoft ftp", "Microsoft FTP Service"),
            ("postfix", "Postfix"),
            ("exim", "Exim"),
            ("sendmail", "Sendmail"),
            ("microsoft esmtp", "Microsoft Exchange"),
            ("opensmtpd", "OpenSMTPD"),
        ];
        set(info, if smtp { "SMTP" } else { "FTP" }, None, None);
        for (k, name) in products {
            if l.contains(k) {
                info.product = Some((*name).into());
                info.version = version_after(line, k).map(str::to_string);
            }
        }
        os_hint(line, info);
        if !smtp {
            info.weakness = Some("FTP : identifiants envoyés en clair".into());
        }
        return true;
    }
    if line.starts_with("HTTP/") {
        http_details(&t, info);
        return true;
    }
    false
}

pub(crate) fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().take_while(|l| !l.trim().is_empty()).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn http_details(text: &str, info: &mut ServiceInfo) {
    set(info, "HTTP", None, None);
    info.banner = text.lines().next().map(|l| l.trim().to_string());
    if let Some(server) = header(text, "Server") {
        // « Apache/2.4.58 (Ubuntu) », « nginx/1.25.3 », « Microsoft-IIS/10.0 »
        let first = server.split_whitespace().next().unwrap_or(server);
        let (name, ver) = first.split_once('/').unwrap_or((first, ""));
        let name = match name {
            "Microsoft-IIS" => "Microsoft IIS",
            "Microsoft-HTTPAPI" => "Microsoft HTTPAPI (service Windows)",
            n => n,
        };
        info.product = Some(name.to_string());
        if !ver.is_empty() {
            info.version = Some(ver.to_string());
        }
        os_hint(server, info);
        if server.contains("Microsoft") {
            os_hint("microsoft", info);
        }
    }
    if let Some(p) = header(text, "X-Powered-By") {
        info.extra.push(format!("propulsé par {p}"));
    }
    if let Some(a) = header(text, "WWW-Authenticate") {
        info.extra.push(format!("authentification : {}", a.split_whitespace().next().unwrap_or(a)));
    }
    let low = text.to_ascii_lowercase();
    if let (Some(a), Some(b)) = (low.find("<title>"), low.find("</title>")) {
        if b > a + 7 {
            let title: String = text[a + 7..b].split_whitespace().collect::<Vec<_>>().join(" ").chars().take(80).collect();
            if !title.is_empty() {
                info.extra.push(format!("titre : {title}"));
            }
        }
    }
}

fn probe_http(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    let host = match ip {
        IpAddr::V6(a) => format!("[{a}]"),
        IpAddr::V4(a) => a.to_string(),
    };
    let req = format!("GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Nguba\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let b = read_some(&mut s, 16 * 1024, IO_TIMEOUT);
    if b.starts_with(b"HTTP/") {
        http_details(&String::from_utf8_lossy(&b), info);
        return true;
    }
    if !b.is_empty() && info.banner.is_none() {
        info.banner = first_line(&b);
        return from_banner(&b, info);
    }
    false
}

// --------------------------------------------------------------- TLS ----

/// ClientHello TLS 1.2 minimal (suites courantes), sans nom de serveur.
fn client_hello() -> Vec<u8> {
    let suites: &[u16] = &[0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
    let mut body = vec![0x03, 0x03];
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
    body.extend((0..32).map(|i| (seed >> (i % 16 * 8)) as u8 ^ (i as u8).wrapping_mul(37)));
    body.push(0); // pas d'identifiant de session
    body.extend(((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend(s.to_be_bytes());
    }
    body.extend([1, 0]); // compression : aucune
    let mut ext = Vec::new();
    // supported_groups : x25519, secp256r1, secp384r1
    ext.extend([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats : uncompressed
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms
    let sigs: &[u16] = &[0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0201];
    ext.extend([0x00, 0x0d]);
    ext.extend(((sigs.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend(((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        ext.extend(s.to_be_bytes());
    }
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn tls_version(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        v => format!("0x{v:04x}"),
    }
}

fn probe_tls(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    if s.write_all(&client_hello()).is_err() {
        return false;
    }
    let data = read_tls_records(&mut s);
    match parse_tls(&data) {
        Some(t) => {
            if info.protocol.is_none() {
                set(info, "TLS", None, None);
            }
            if matches!(t.version.as_str(), "SSL 3.0" | "TLS 1.0" | "TLS 1.1") {
                info.weakness = Some(format!("{} accepté (obsolète)", t.version));
            }
            info.tls = Some(t);
            true
        }
        None => false,
    }
}

/// Lit les enregistrements TLS jusqu'au certificat (ou 64 Ko).
fn read_tls_records(s: &mut TcpStream) -> Vec<u8> {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while out.len() < 64 * 1024 && start.elapsed() < Duration::from_secs(3) {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
        if tls_has_done(&out) {
            break;
        }
    }
    out
}

/// Vrai quand on a reçu ServerHelloDone, une alerte, ou un ServerHello TLS 1.3.
fn tls_has_done(b: &[u8]) -> bool {
    let mut i = 0;
    while i + 5 <= b.len() {
        let len = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        if b[i] == 0x15 {
            return true;
        }
        if i + 5 + len > b.len() {
            return false;
        }
        if b[i] == 0x16 && b[i + 5..i + 5 + len].contains(&0x0e) {
            // Approximatif mais suffisant : on vérifie ensuite proprement.
            let hs = handshakes(&b[..i + 5 + len]);
            if hs.iter().any(|(t, _)| *t == 14) {
                return true;
            }
        }
        if b[i] == 0x14 || b[i] == 0x17 {
            return true; // TLS 1.3 : la suite est chiffrée
        }
        i += 5 + len;
    }
    false
}

/// Messages de handshake (type, contenu) des enregistrements en clair.
fn handshakes(b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut stream = Vec::new();
    let mut i = 0;
    while i + 5 <= b.len() {
        let len = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        let end = (i + 5 + len).min(b.len());
        if b[i] == 0x16 {
            stream.extend_from_slice(&b[i + 5..end]);
        }
        i += 5 + len;
    }
    let mut out = Vec::new();
    let mut j = 0;
    while j + 4 <= stream.len() {
        let len = u32::from_be_bytes([0, stream[j + 1], stream[j + 2], stream[j + 3]]) as usize;
        let end = (j + 4 + len).min(stream.len());
        out.push((stream[j], stream[j + 4..end].to_vec()));
        j += 4 + len;
    }
    out
}

pub fn parse_tls(b: &[u8]) -> Option<TlsInfo> {
    if b.len() < 6 || b[0] != 0x16 {
        return None;
    }
    let hs = handshakes(b);
    let (_, hello) = hs.iter().find(|(t, _)| *t == 2)?;
    if hello.len() < 2 {
        return None;
    }
    let mut version = u16::from_be_bytes([hello[0], hello[1]]);
    // TLS 1.3 : vraie version dans l'extension supported_versions (43).
    if hello.len() > 38 {
        let sid = hello[34] as usize;
        let mut k = 35 + sid + 3;
        if k + 2 <= hello.len() {
            let elen = u16::from_be_bytes([hello[k], hello[k + 1]]) as usize;
            k += 2;
            let end = (k + elen).min(hello.len());
            while k + 4 <= end {
                let t = u16::from_be_bytes([hello[k], hello[k + 1]]);
                let l = u16::from_be_bytes([hello[k + 2], hello[k + 3]]) as usize;
                if t == 43 && l == 2 && k + 6 <= end {
                    version = u16::from_be_bytes([hello[k + 4], hello[k + 5]]);
                }
                k += 4 + l;
            }
        }
    }
    let mut t = TlsInfo { version: tls_version(version), ..Default::default() };
    if let Some((_, cert)) = hs.iter().find(|(t, _)| *t == 11) {
        // certificate_list<3> puis cert<3> : premier certificat DER.
        if cert.len() > 6 {
            let l = u32::from_be_bytes([0, cert[3], cert[4], cert[5]]) as usize;
            let der = &cert[6..(6 + l).min(cert.len())];
            let cns = der_strings_after(der, &[0x55, 0x04, 0x03]);
            t.issuer = cns.first().cloned();
            t.subject = cns.get(1).cloned().or_else(|| cns.first().cloned());
            t.self_signed = cns.len() >= 2 && cns[0] == cns[1];
            t.not_after = der_times(der).get(1).cloned();
        }
    }
    Some(t)
}

/// Valeurs texte qui suivent un OID donné (ex. CN = 2.5.4.3), dans l'ordre.
fn der_strings_after(der: &[u8], oid: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let pat: Vec<u8> = [&[0x06, oid.len() as u8][..], oid].concat();
    let mut i = 0;
    while i + pat.len() + 2 <= der.len() {
        if der[i..].starts_with(&pat) {
            let j = i + pat.len();
            let tag = der[j];
            let len = der[j + 1] as usize;
            if matches!(tag, 0x0c | 0x13 | 0x16 | 0x14 | 0x1e) && len < 0x80 && j + 2 + len <= der.len() {
                out.push(String::from_utf8_lossy(&der[j + 2..j + 2 + len]).to_string());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// Dates (UTCTime / GeneralizedTime) du certificat : début puis fin de validité.
fn der_times(der: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 < der.len() && out.len() < 2 {
        let (tag, len) = (der[i], der[i + 1] as usize);
        if (tag == 0x17 && len == 13 || tag == 0x18 && len == 15) && i + 2 + len <= der.len() {
            let s = String::from_utf8_lossy(&der[i + 2..i + 2 + len]).to_string();
            if s.ends_with('Z') && s[..len - 1].chars().all(|c| c.is_ascii_digit()) {
                let (y, rest) = if tag == 0x17 {
                    let yy: u32 = s[..2].parse().unwrap_or(0);
                    (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
                } else {
                    (s[..4].parse().unwrap_or(0), &s[4..])
                };
                out.push(format!("{y:04}-{}-{}", &rest[..2], &rest[2..4]));
                i += 2 + len;
                continue;
            }
        }
        i += 1;
    }
    out
}

// --------------------------------------------------------------- SMB ----

fn probe_smb(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    let dialects: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
    let mut smb = vec![0xfe, b'S', b'M', b'B', 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    smb.extend([0u8; 48]); // reste de l'en-tête SMB2 (64 octets)
    smb.extend([36, 0, dialects.len() as u8, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    smb.extend(b"NgubaClientGuid!"); // ClientGuid (16 octets)
    smb.extend([0u8; 8]);
    for d in dialects {
        smb.extend(d.to_le_bytes());
    }
    let mut pkt = vec![0u8];
    pkt.extend(&(smb.len() as u32).to_be_bytes()[1..]);
    pkt.extend(smb);
    if s.write_all(&pkt).is_err() {
        return false;
    }
    let b = read_some(&mut s, 4096, IO_TIMEOUT);
    // 4 (NetBIOS) + 64 (en-tête) + corps
    if b.len() < 4 + 64 + 8 || &b[4..8] != b"\xfeSMB" {
        if b.len() > 8 && &b[4..8] == b"\xffSMB" {
            set(info, "SMB", Some("SMB 1"), None);
            info.weakness = Some("SMB version 1 (obsolète, exploité par WannaCry)".into());
            return true;
        }
        return false;
    }
    let body = &b[68..];
    let mode = u16::from_le_bytes([body[2], body[3]]);
    let dialect = u16::from_le_bytes([body[4], body[5]]);
    let d = match dialect {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2 ou plus",
        _ => "?",
    };
    set(info, "SMB", Some("Partage de fichiers SMB"), Some(d));
    if mode & 0x2 == 0 {
        info.weakness = Some("signature SMB non exigée (attaques par relais possibles)".into());
    } else {
        info.extra.push("signature exigée".into());
    }
    true
}

// --------------------------------------------------------------- RDP ----

fn probe_rdp(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    // X.224 Connection Request + RDP_NEG_REQ (TLS | CredSSP)
    let req = [0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x03, 0, 0, 0];
    if s.write_all(&req).is_err() {
        return false;
    }
    let b = read_some(&mut s, 64, IO_TIMEOUT);
    if b.len() < 11 || b[0] != 0x03 || b[5] != 0xd0 {
        return false;
    }
    set(info, "RDP", Some("Bureau à distance"), None);
    if b.len() >= 19 && b[11] == 0x02 {
        let proto = u32::from_le_bytes([b[15], b[16], b[17], b[18]]);
        if proto & 0x2 != 0 || proto & 0x8 != 0 {
            info.extra.push("authentification réseau (NLA) exigée".into());
        } else {
            info.weakness = Some("NLA non exigée : écran de connexion exposé".into());
        }
    } else if b.len() >= 12 && b[11] == 0x03 {
        info.extra.push("négociation refusée".into());
    }
    os_hint("microsoft", info);
    true
}

// ------------------------------------------------------ bases de données --

fn probe_postgres(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    if s.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).is_err() {
        return false;
    }
    let mut one = [0u8; 1];
    match s.read(&mut one) {
        Ok(1) if one[0] == b'S' || one[0] == b'N' => {
            set(info, "PostgreSQL", Some("PostgreSQL"), None);
            info.extra.push(if one[0] == b'S' { "TLS disponible".into() } else { "sans TLS".into() });
            true
        }
        _ => false,
    }
}

fn probe_redis(ip: IpAddr, port: u16, timeout: Duration, info: &mut ServiceInfo) -> bool {
    let Some(mut s) = connect(ip, port, timeout) else { return false };
    if s.write_all(b"PING\r\n").is_err() {
        return false;
    }
    let b = read_some(&mut s, 256, IO_TIMEOUT);
    if b.starts_with(b"+PONG") {
        set(info, "Redis", Some("Redis"), None);
        info.weakness = Some("Redis répond sans mot de passe".into());
        true
    } else if b.starts_with(b"-NOAUTH") || b.starts_with(b"-DENIED") {
        set(info, "Redis", Some("Redis"), None);
        info.extra.push("mot de passe exigé".into());
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> ServiceInfo {
        let mut i = ServiceInfo::default();
        assert!(from_banner(s.as_bytes(), &mut i), "non reconnu : {s}");
        i
    }

    #[test]
    fn banners() {
        let i = b("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n");
        assert_eq!((i.protocol.as_deref(), i.product.as_deref(), i.version.as_deref()), (Some("SSH"), Some("OpenSSH"), Some("9.6p1")));
        assert!(i.extra.contains(&"système : Ubuntu".to_string()));
        let i = b("220 (vsFTPd 3.0.5)\r\n");
        assert_eq!((i.product.as_deref(), i.version.as_deref()), (Some("vsftpd"), Some("3.0.5")));
        let i = b("220 mail.example.org ESMTP Postfix (Debian/GNU)\r\n");
        assert_eq!((i.protocol.as_deref(), i.product.as_deref()), (Some("SMTP"), Some("Postfix")));
        let i = b("HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n<html><title> Accueil  du NAS </title>");
        assert_eq!((i.product.as_deref(), i.version.as_deref()), (Some("Apache"), Some("2.4.58")));
        assert!(i.extra.contains(&"titre : Accueil du NAS".to_string()));
        let i = b("HTTP/1.1 404 Not Found\r\nServer: Microsoft-IIS/10.0\r\n\r\n");
        assert_eq!(i.product.as_deref(), Some("Microsoft IIS"));
        assert!(i.extra.contains(&"système : Windows".to_string()));
        let i = b("RFB 003.008\n");
        assert_eq!(i.protocol.as_deref(), Some("VNC"));
        let mut my = vec![0x4a, 0, 0, 0, 0x0a];
        my.extend(b"8.0.36-0ubuntu0.22.04.1\0rest");
        let mut i = ServiceInfo::default();
        assert!(from_banner(&my, &mut i));
        assert_eq!((i.product.as_deref(), i.version.as_deref()), (Some("MySQL"), Some("8.0.36")));
    }

    #[test]
    fn binary_answers_are_not_shown() {
        assert_eq!(first_line(&[0x83, 0, 0, 1, 0x8f]), None);
        assert_eq!(first_line(b"220 ready\r\n").as_deref(), Some("220 ready"));
    }

    #[test]
    fn version_parsing() {
        assert_eq!(version_after("ProFTPD 1.3.8 Server", "proftpd"), Some("1.3.8"));
        assert_eq!(version_after("Exim 4.97", "exim"), Some("4.97"));
        assert_eq!(version_after("Postfix", "postfix"), None);
    }

    #[test]
    fn identifies_local_http_server() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n\r\n<title>Routeur</title>");
            }
        });
        let i = identify("127.0.0.1".parse().unwrap(), port, Duration::from_secs(1));
        assert_eq!(i.protocol.as_deref(), Some("HTTP"));
        assert_eq!((i.product.as_deref(), i.version.as_deref()), (Some("nginx"), Some("1.25.3")));
        assert!(i.extra.contains(&"titre : Routeur".to_string()));
    }

    #[test]
    fn tls_server_hello_and_certificate() {
        // ServerHello TLS 1.2 + Certificate minimal avec deux CN et deux dates.
        let mut cert = Vec::new();
        cert.extend([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x07]);
        cert.extend(b"Mon AC1");
        cert.extend([0x17, 13]);
        cert.extend(b"250101000000Z");
        cert.extend([0x17, 13]);
        cert.extend(b"270301120000Z");
        cert.extend([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b]);
        cert.extend(b"nas.maison1");
        let mut certmsg = Vec::new();
        certmsg.extend(&((cert.len() + 3) as u32).to_be_bytes()[1..]);
        certmsg.extend(&(cert.len() as u32).to_be_bytes()[1..]);
        certmsg.extend(&cert);
        let mut hello = vec![0x03, 0x03];
        hello.extend([0u8; 32]);
        hello.extend([0, 0xc0, 0x2f, 0]);
        let mut hs = vec![2];
        hs.extend(&(hello.len() as u32).to_be_bytes()[1..]);
        hs.extend(&hello);
        hs.push(11);
        hs.extend(&(certmsg.len() as u32).to_be_bytes()[1..]);
        hs.extend(&certmsg);
        let mut rec = vec![0x16, 3, 3];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        let t = parse_tls(&rec).unwrap();
        assert_eq!(t.version, "TLS 1.2");
        assert_eq!(t.issuer.as_deref(), Some("Mon AC1"));
        assert_eq!(t.subject.as_deref(), Some("nas.maison1"));
        assert_eq!(t.not_after.as_deref(), Some("2027-03-01"));
        assert!(!t.self_signed);
        assert!(client_hello().len() > 60);
    }
}

/// Tests d'intrusion : bannières et poignées de main TLS piégées renvoyées
/// par un appareil hostile pendant un scan.
#[cfg(test)]
mod fuzz {
    use super::*;

    #[test]
    fn hostile_banners_never_crash() {
        let mut x: u64 = 0xdead_beef_cafe_f00d;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seeds: [&[u8]; 6] = [
            b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n",
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n",
            b"220 ProFTPD 1.3.5 Server ready.\r\n",
            b"\x16\x03\x03\x00\x31\x02\x00\x00\x2d\x03\x03",
            b"<img src=x onerror=alert(1)></script>\r\n",
            b"",
        ];
        for i in 0..40_000 {
            let s = seeds[i % seeds.len()];
            let mut d = s.to_vec();
            let extra = (next() % 64) as usize;
            for _ in 0..extra {
                d.push(next() as u8);
            }
            if !d.is_empty() {
                let k = (next() as usize) % d.len();
                d[k] = next() as u8;
            }
            let mut info = ServiceInfo::default();
            let _ = from_banner(&d, &mut info);
            let _ = parse_tls(&d);
        }
    }
}

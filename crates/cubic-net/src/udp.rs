//! Scan UDP des ports courants. Chaque port reçoit une requête de son propre
//! protocole (sinon un service UDP reste muet) :
//! - réponse reçue → `open` (avec détails : version DNS, nom NetBIOS...)
//! - « port injoignable » renvoyé par la machine → `closed`
//! - silence → `open|filtered` (ouvert mais muet, ou bloqué par un pare-feu)

use serde::Serialize;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const TOP_UDP: &[u16] = &[53, 69, 123, 137, 161, 500, 1434, 1900, 5060, 5353, 11211];

#[derive(Debug, Clone, Serialize)]
pub struct UdpPort {
    pub port: u16,
    /// `open`, `closed` ou `open|filtered`.
    pub state: &'static str,
    pub service: Option<String>,
    pub detail: Option<String>,
    pub weakness: Option<String>,
}

fn dns_version_query() -> Vec<u8> {
    let mut q = vec![0x43, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend(b"\x07version\x04bind\x00");
    q.extend([0, 16, 0, 3]); // TXT, CHAOS
    q
}

fn nbstat_query() -> Vec<u8> {
    let mut q = vec![0x43, 0x44, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K'];
    q.extend([b'A'; 30]);
    q.extend([0, 0, 0x21, 0, 1]);
    q
}

fn snmp_sysdescr_query() -> Vec<u8> {
    let mut q = vec![0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06];
    q.extend(b"public");
    q.extend([0xa0, 0x1c, 0x02, 0x04, 0x43, 0x44, 0x45, 0x46, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);
    q.extend([0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00]);
    q
}

fn mdns_query() -> Vec<u8> {
    let mut q = vec![0x43, 0x44, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend(b"\x09_services\x07_dns-sd\x04_udp\x05local\x00");
    q.extend([0, 12, 0x80, 1]); // PTR, IN, réponse unicast demandée
    q
}

/// Requête adaptée au port (ou datagramme vide).
pub fn payload(port: u16, ip: IpAddr) -> Vec<u8> {
    match port {
        53 => dns_version_query(),
        69 => b"\x00\x01cubic-defender-test\x00octet\x00".to_vec(),
        123 => {
            let mut p = vec![0u8; 48];
            p[0] = 0x1b;
            p
        }
        137 => nbstat_query(),
        161 => snmp_sysdescr_query(),
        1434 => vec![0x02],
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        5060 => format!(
            "OPTIONS sip:{ip} SIP/2.0\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bKcubic\r\nFrom: <sip:cubic@cubic>;tag=1\r\nTo: <sip:{ip}>\r\nCall-ID: cubic-defender\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 1\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes(),
        5353 => mdns_query(),
        11211 => b"\x00\x01\x00\x00\x00\x01\x00\x00version\r\n".to_vec(),
        _ => Vec::new(),
    }
}

/// Interprète la réponse : (service, détail, faiblesse).
pub fn interpret(port: u16, r: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let s = |x: &str| Some(x.to_string());
    match port {
        53 => {
            let rcode = r.get(3).map(|b| b & 0x0f).unwrap_or(0);
            let txt = if rcode == 0 { dns_txt(r) } else { None };
            (s("DNS"), txt.map(|t| format!("version annoncée : {t}")), None)
        }
        69 => (s("TFTP"), None, s("TFTP : transfert de fichiers sans authentification")),
        123 => {
            let stratum = r.get(1).copied().unwrap_or(0);
            (s("NTP"), Some(format!("strate {stratum}")), None)
        }
        137 => (s("NetBIOS"), netbios_names(r), None),
        161 => (s("SNMP"), snmp_string(r).map(|d| d.chars().take(160).collect()), s("SNMP répond à la communauté par défaut « public »")),
        1434 => {
            let t = String::from_utf8_lossy(r.get(3..).unwrap_or(&[])).to_string();
            let name = field_after(&t, "InstanceName;");
            let ver = field_after(&t, "Version;");
            (s("SQL Server Browser"), Some(format!("instance {} version {}", name.unwrap_or("?".into()), ver.unwrap_or("?".into()))), None)
        }
        1900 | 5060 => {
            let t = String::from_utf8_lossy(r);
            let server = t.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                matches!(k.trim().to_ascii_lowercase().as_str(), "server" | "user-agent").then(|| v.trim().to_string())
            });
            (s(if port == 1900 { "UPnP (SSDP)" } else { "SIP" }), server, if port == 1900 { s("UPnP exposé : peut ouvrir des ports sur la box") } else { None })
        }
        5353 => (s("mDNS"), None, None),
        11211 => (s("Memcached"), first_text(r), s("Memcached accessible en UDP (amplification possible)")),
        _ => (crate::services::name(port).map(str::to_string), first_text(r), None),
    }
}

fn first_text(r: &[u8]) -> Option<String> {
    let t: String = String::from_utf8_lossy(r).chars().filter(|c| !c.is_control()).take(120).collect();
    (t.trim().len() >= 3).then(|| t.trim().to_string())
}

fn field_after(t: &str, key: &str) -> Option<String> {
    let i = t.find(key)? + key.len();
    Some(t[i..].split(';').next()?.to_string())
}

/// Premier enregistrement TXT d'une réponse DNS.
fn dns_txt(r: &[u8]) -> Option<String> {
    let an = u16::from_be_bytes([*r.get(6)?, *r.get(7)?]);
    if an == 0 {
        return None;
    }
    // Saute la question.
    let mut i = 12;
    while *r.get(i)? != 0 {
        i += 1 + *r.get(i)? as usize;
    }
    i += 5;
    // Réponse : nom (souvent compressé), type, classe, ttl, longueur.
    if *r.get(i)? & 0xc0 == 0xc0 {
        i += 2;
    } else {
        while *r.get(i)? != 0 {
            i += 1 + *r.get(i)? as usize;
        }
        i += 1;
    }
    i += 10;
    let l = *r.get(i)? as usize;
    Some(String::from_utf8_lossy(r.get(i + 1..i + 1 + l)?).to_string())
}

/// Noms NetBIOS d'une réponse NBSTAT : « POSTE (groupe GROUPE) ».
fn netbios_names(r: &[u8]) -> Option<String> {
    let n = *r.get(56)? as usize;
    let mut host = None;
    let mut group = None;
    for k in 0..n {
        let e = r.get(57 + k * 18..57 + k * 18 + 18)?;
        let name = String::from_utf8_lossy(&e[..15]).trim().to_string();
        let suffix = e[15];
        let is_group = e[16] & 0x80 != 0;
        if suffix == 0 && !is_group && host.is_none() {
            host = Some(name);
        } else if suffix == 0 && is_group && group.is_none() {
            group = Some(name);
        }
    }
    match (host, group) {
        (Some(h), Some(g)) => Some(format!("{h} (groupe {g})")),
        (Some(h), None) => Some(h),
        (None, Some(g)) => Some(format!("groupe {g}")),
        _ => None,
    }
}

/// Valeur texte qui suit l'OID sysDescr dans une réponse SNMP.
fn snmp_string(r: &[u8]) -> Option<String> {
    let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let i = r.windows(oid.len()).position(|w| w == oid)? + oid.len();
    if *r.get(i)? != 0x04 {
        return None;
    }
    let (len, start) = match *r.get(i + 1)? {
        l if l < 0x80 => (l as usize, i + 2),
        0x81 => (*r.get(i + 2)? as usize, i + 3),
        0x82 => (u16::from_be_bytes([*r.get(i + 2)?, *r.get(i + 3)?]) as usize, i + 4),
        _ => return None,
    };
    Some(String::from_utf8_lossy(r.get(start..start + len)?).trim().to_string())
}

/// Sonde un port UDP (2 envois, `wait` chacun).
pub fn probe(ip: IpAddr, port: u16, wait: Duration) -> UdpPort {
    let bind: SocketAddr = if ip.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let mut out = UdpPort { port, state: "open|filtered", service: crate::services::name(port).map(str::to_string), detail: None, weakness: None };
    let Ok(sock) = UdpSocket::bind(bind) else { return out };
    if sock.connect((ip, port)).is_err() {
        return out;
    }
    let _ = sock.set_read_timeout(Some(wait));
    let data = payload(port, ip);
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        if sock.send(&data).is_err() {
            break;
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                let (service, detail, weakness) = interpret(port, &buf[..n]);
                out.state = "open";
                out.service = service.or(out.service);
                out.detail = detail;
                out.weakness = weakness;
                return out;
            }
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused) => {
                out.state = "closed";
                return out;
            }
            Err(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_and_closed() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((_, from)) = srv.recv_from(&mut b) {
                let _ = srv.send_to(b"hello from udp", from);
            }
        });
        let r = probe("127.0.0.1".parse().unwrap(), port, Duration::from_millis(500));
        assert_eq!(r.state, "open");
        assert_eq!(r.detail.as_deref(), Some("hello from udp"));
        let free = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fport = free.local_addr().unwrap().port();
        drop(free);
        let r = probe("127.0.0.1".parse().unwrap(), fport, Duration::from_millis(300));
        assert_eq!(r.state, "closed");
    }

    #[test]
    fn parsers() {
        // Réponse NBSTAT : en-tête + nom + 2 noms.
        let mut r = vec![0u8; 56];
        r.push(2);
        let mut e1 = b"PC-BUREAU      ".to_vec();
        e1.extend([0x00, 0x04, 0x00]);
        let mut e2 = b"WORKGROUP      ".to_vec();
        e2.extend([0x00, 0x84, 0x00]);
        r.extend(e1);
        r.extend(e2);
        assert_eq!(netbios_names(&r).as_deref(), Some("PC-BUREAU (groupe WORKGROUP)"));
        let mut s = vec![0x30, 0x30];
        s.extend([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x04, 0x05]);
        s.extend(b"Linux");
        assert_eq!(snmp_string(&s).as_deref(), Some("Linux"));
        assert_eq!(snmp_sysdescr_query().len(), 43);
        assert_eq!(nbstat_query().len(), 50);
        // DNS : réponse TXT avec nom compressé.
        let mut d = vec![0x43, 0x44, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        d.extend(b"\x07version\x04bind\x00");
        d.extend([0, 16, 0, 3, 0xc0, 0x0c, 0, 16, 0, 3, 0, 0, 0, 0, 0, 7, 6]);
        d.extend(b"9.18.1");
        assert_eq!(dns_txt(&d).as_deref(), Some("9.18.1"));
    }
}

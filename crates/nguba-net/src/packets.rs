//! Lecture et analyse des paquets capturés (fichiers pcapng / pcap).
//!
//! Le décodage est fait ici, en Rust (Ethernet, ARP, IPv4, IPv6, TCP, UDP,
//! DNS, TLS, HTTP) : aucune bibliothèque de capture n'est nécessaire.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ------------------------------------------------------------ fichiers ----

/// Un paquet lu dans un fichier : type de lien (1 = Ethernet), horodatage (µs), données.
pub struct Frame<'a> {
    pub linktype: u16,
    pub ts_us: u64,
    pub data: &'a [u8],
}

/// Parcourt un fichier pcapng ou pcap. Renvoie une erreur si le format est inconnu.
pub fn read_frames(file: &[u8], mut f: impl FnMut(Frame)) -> Result<(), String> {
    if file.len() < 24 {
        return Err("fichier de capture vide ou tronqué".into());
    }
    let magic = u32::from_le_bytes([file[0], file[1], file[2], file[3]]);
    match magic {
        0x0A0D0D0A => read_pcapng(file, &mut f),
        0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1 => read_pcap(file, &mut f),
        _ => Err("format de capture inconnu (ni pcapng ni pcap)".into()),
    }
}

fn read_pcap(b: &[u8], f: &mut impl FnMut(Frame)) -> Result<(), String> {
    let le = matches!(b[0..4], [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]);
    let nano = matches!(b[0..4], [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d]);
    let u32at = |i: usize| -> u32 {
        let a = [b[i], b[i + 1], b[i + 2], b[i + 3]];
        if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    };
    let linktype = u32at(20) as u16;
    let mut i = 24;
    while i + 16 <= b.len() {
        let (sec, frac, cap) = (u32at(i) as u64, u32at(i + 4) as u64, u32at(i + 8) as usize);
        let end = i + 16 + cap;
        if end > b.len() {
            break;
        }
        let ts_us = sec * 1_000_000 + if nano { frac / 1000 } else { frac };
        f(Frame { linktype, ts_us, data: &b[i + 16..end] });
        i = end;
    }
    Ok(())
}

fn read_pcapng(b: &[u8], f: &mut impl FnMut(Frame)) -> Result<(), String> {
    let mut le = true;
    let mut ifaces: Vec<(u16, u64)> = Vec::new(); // (type de lien, unités par seconde)
    let mut i = 0;
    while i + 12 <= b.len() {
        let raw_type = u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        if raw_type == 0x0A0D0D0A {
            le = b[i + 8..i + 12] == [0x4d, 0x3c, 0x2b, 0x1a];
            ifaces.clear();
        }
        let rd = |j: usize| -> u32 {
            let a = [b[j], b[j + 1], b[j + 2], b[j + 3]];
            if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
        };
        let btype = rd(i);
        let blen = rd(i + 4) as usize;
        if blen < 12 || i + blen > b.len() {
            break;
        }
        let body = &b[i + 8..i + blen - 4];
        match btype {
            1 if body.len() >= 8 => {
                let lt = if le { u16::from_le_bytes([body[0], body[1]]) } else { u16::from_be_bytes([body[0], body[1]]) };
                // Option if_tsresol (9) : résolution des horodatages.
                let mut res = 1_000_000u64;
                let mut k = 8;
                while k + 4 <= body.len() {
                    let code = if le { u16::from_le_bytes([body[k], body[k + 1]]) } else { u16::from_be_bytes([body[k], body[k + 1]]) };
                    let len = if le { u16::from_le_bytes([body[k + 2], body[k + 3]]) } else { u16::from_be_bytes([body[k + 2], body[k + 3]]) } as usize;
                    if code == 0 {
                        break;
                    }
                    if code == 9 && len >= 1 && k + 4 < body.len() {
                        let v = body[k + 4];
                        res = if v & 0x80 == 0 { 10u64.saturating_pow(v as u32) } else { 1u64 << (v & 0x7f).min(63) };
                    }
                    k += 4 + len.div_ceil(4) * 4;
                }
                ifaces.push((lt, res.max(1)));
            }
            6 if body.len() >= 20 => {
                let iface = rd(i + 8) as usize;
                let ts = ((rd(i + 12) as u64) << 32) | rd(i + 16) as u64;
                let cap = rd(i + 20) as usize;
                let (lt, res) = ifaces.get(iface).copied().unwrap_or((1, 1_000_000));
                if 20 + cap <= body.len() {
                    let ts_us = if res == 1_000_000 { ts } else { (ts as u128 * 1_000_000 / res as u128) as u64 };
                    f(Frame { linktype: lt, ts_us, data: &body[20..20 + cap] });
                }
            }
            3 if body.len() >= 4 => {
                let (lt, _) = ifaces.first().copied().unwrap_or((1, 1_000_000));
                f(Frame { linktype: lt, ts_us: 0, data: &body[4..] });
            }
            _ => {}
        }
        i += blen;
    }
    Ok(())
}

// ------------------------------------------------------------ décodage ----

#[derive(Debug, Clone, PartialEq)]
pub enum Transport<'a> {
    Tcp { sport: u16, dport: u16, flags: u8, payload: &'a [u8] },
    Udp { sport: u16, dport: u16, payload: &'a [u8] },
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Packet<'a> {
    Arp { op: u16, sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr },
    Ip { src: IpAddr, dst: IpAddr, len: usize, t: Transport<'a> },
    Other,
}

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;

/// Décode une trame selon son type de lien (Ethernet, Linux SLL, IP brut, boucle locale).
pub fn decode(linktype: u16, d: &[u8]) -> Packet<'_> {
    let (ethertype, rest) = match linktype {
        1 => {
            if d.len() < 14 {
                return Packet::Other;
            }
            let mut et = u16::from_be_bytes([d[12], d[13]]);
            let mut off = 14;
            while (et == 0x8100 || et == 0x88a8) && d.len() >= off + 4 {
                et = u16::from_be_bytes([d[off + 2], d[off + 3]]);
                off += 4;
            }
            (et, &d[off..])
        }
        113 if d.len() >= 16 => (u16::from_be_bytes([d[14], d[15]]), &d[16..]),
        276 if d.len() >= 20 => (u16::from_be_bytes([d[0], d[1]]), &d[20..]),
        0 | 108 if d.len() >= 4 => (if d[4..].first().is_some_and(|v| v >> 4 == 6) { 0x86dd } else { 0x0800 }, &d[4..]),
        12 | 101 | 228 | 229 => (if d.first().is_some_and(|v| v >> 4 == 6) { 0x86dd } else { 0x0800 }, d),
        _ => return Packet::Other,
    };
    match ethertype {
        0x0806 if rest.len() >= 28 => {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&rest[8..14]);
            Packet::Arp {
                op: u16::from_be_bytes([rest[6], rest[7]]),
                sender_mac: mac,
                sender_ip: Ipv4Addr::new(rest[14], rest[15], rest[16], rest[17]),
                target_ip: Ipv4Addr::new(rest[24], rest[25], rest[26], rest[27]),
            }
        }
        0x0800 if rest.len() >= 20 && rest[0] >> 4 == 4 => {
            let ihl = ((rest[0] & 0x0f) as usize * 4).max(20);
            let total = (u16::from_be_bytes([rest[2], rest[3]]) as usize).clamp(ihl, rest.len().max(ihl));
            let proto = rest[9];
            let src = IpAddr::V4(Ipv4Addr::new(rest[12], rest[13], rest[14], rest[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(rest[16], rest[17], rest[18], rest[19]));
            let frag_off = u16::from_be_bytes([rest[6], rest[7]]) & 0x1fff;
            let body = rest.get(ihl..total.min(rest.len())).unwrap_or(&[]);
            let t = if frag_off != 0 { Transport::Other(proto) } else { transport(proto, body) };
            Packet::Ip { src, dst, len: total, t }
        }
        0x86dd if rest.len() >= 40 && rest[0] >> 4 == 6 => {
            let mut a = [0u8; 16];
            let mut b = [0u8; 16];
            a.copy_from_slice(&rest[8..24]);
            b.copy_from_slice(&rest[24..40]);
            let plen = u16::from_be_bytes([rest[4], rest[5]]) as usize;
            let body = &rest[40..(40 + plen).min(rest.len())];
            Packet::Ip { src: IpAddr::V6(Ipv6Addr::from(a)), dst: IpAddr::V6(Ipv6Addr::from(b)), len: 40 + plen, t: transport(rest[6], body) }
        }
        _ => Packet::Other,
    }
}

fn transport(proto: u8, b: &[u8]) -> Transport<'_> {
    match proto {
        6 if b.len() >= 20 => {
            let off = ((b[12] >> 4) as usize * 4).clamp(20, b.len());
            Transport::Tcp { sport: u16::from_be_bytes([b[0], b[1]]), dport: u16::from_be_bytes([b[2], b[3]]), flags: b[13], payload: &b[off..] }
        }
        17 if b.len() >= 8 => Transport::Udp { sport: u16::from_be_bytes([b[0], b[1]]), dport: u16::from_be_bytes([b[2], b[3]]), payload: &b[8..] },
        1 | 58 => Transport::Icmp,
        p => Transport::Other(p),
    }
}

/// Nom demandé dans une requête DNS (QR = 0).
pub fn dns_query_name(p: &[u8]) -> Option<String> {
    if p.len() < 13 || p[2] & 0x80 != 0 || u16::from_be_bytes([p[4], p[5]]) == 0 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    while let Some(&l) = p.get(i) {
        if l == 0 || l & 0xc0 != 0 || labels.len() > 40 {
            break;
        }
        let s = p.get(i + 1..i + 1 + l as usize)?;
        labels.push(String::from_utf8_lossy(s).to_ascii_lowercase());
        i += 1 + l as usize;
        // Un nom DNS valide fait au plus 253 caractères : au-delà, paquet piégé.
        if labels.iter().map(|x| x.len() + 1).sum::<usize>() > 254 {
            return None;
        }
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

/// Nom de serveur (SNI) d'un ClientHello TLS.
pub fn tls_sni(p: &[u8]) -> Option<String> {
    if p.len() < 43 || p[0] != 0x16 || p[1] != 0x03 || p[5] != 0x01 {
        return None;
    }
    let mut i = 9 + 2 + 32; // en-têtes + version + aléa
    let sid = *p.get(i)? as usize;
    i += 1 + sid;
    let cs = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 2 + cs;
    let cm = *p.get(i)? as usize;
    i += 1 + cm;
    let elen = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]) as usize;
    i += 2;
    let end = (i + elen).min(p.len());
    while i + 4 <= end {
        let t = u16::from_be_bytes([p[i], p[i + 1]]);
        let l = u16::from_be_bytes([p[i + 2], p[i + 3]]) as usize;
        if t == 0 && i + 9 <= end {
            let nl = u16::from_be_bytes([p[i + 7], p[i + 8]]) as usize;
            let name = p.get(i + 9..i + 9 + nl)?;
            return Some(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
        i += 4 + l;
    }
    None
}

/// En-tête Host d'une requête HTTP en clair.
pub fn http_host(p: &[u8]) -> Option<String> {
    let methods: [&[u8]; 6] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS "];
    if !methods.iter().any(|m| p.starts_with(m)) {
        return None;
    }
    let t = String::from_utf8_lossy(&p[..p.len().min(2048)]);
    t.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("host").then(|| v.trim().to_ascii_lowercase())
    })
}

/// Résumé d'un paquet pour l'affichage en direct.
#[derive(Debug, Clone, Serialize)]
pub struct LivePacket {
    pub seq: u64,
    /// Millisecondes depuis le début de la capture.
    pub ms: u64,
    pub src: String,
    pub dst: String,
    pub proto: &'static str,
    pub sport: u16,
    pub dport: u16,
    pub len: usize,
    /// Nom de site (TLS SNI, HTTP Host), nom DNS demandé, drapeaux TCP...
    pub info: String,
}

fn tcp_flags(f: u8) -> String {
    let mut v = Vec::new();
    for (bit, n) in [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH")] {
        if f & bit != 0 {
            v.push(n);
        }
    }
    v.join(",")
}

/// Décrit une trame en une ligne (ou `None` si elle n'est pas IP/ARP).
pub fn describe(linktype: u16, d: &[u8]) -> Option<(String, String, &'static str, u16, u16, usize, String)> {
    match decode(linktype, d) {
        Packet::Arp { op, sender_ip, target_ip, .. } => Some((
            sender_ip.to_string(),
            target_ip.to_string(),
            "ARP",
            0,
            0,
            d.len(),
            if op == 1 { format!("qui a {target_ip} ?") } else { format!("{sender_ip} est ici") },
        )),
        Packet::Ip { src, dst, len, t } => {
            let (proto, sp, dp, info) = match t {
                Transport::Tcp { sport, dport, flags, payload } => {
                    let port = sport.min(dport);
                    let info = tls_sni(payload)
                        .map(|n| format!("HTTPS → {n}"))
                        .or_else(|| http_host(payload).map(|n| format!("HTTP → {n}")))
                        .unwrap_or_else(|| {
                            let f = tcp_flags(flags);
                            if payload.is_empty() { f } else { format!("{f} · {} o", payload.len()) }
                        });
                    (app_name("TCP", port), sport, dport, info)
                }
                Transport::Udp { sport, dport, payload } => {
                    let port = sport.min(dport);
                    let info = if dport == 53 { dns_query_name(payload).map(|n| format!("requête {n}")).unwrap_or_default() } else { String::new() };
                    (app_name("UDP", port), sport, dport, info)
                }
                Transport::Icmp => ("ICMP", 0, 0, String::new()),
                Transport::Other(p) => ("autre", 0, 0, format!("protocole {p}")),
            };
            Some((src.to_string(), dst.to_string(), proto, sp, dp, len, info))
        }
        Packet::Other => None,
    }
}

// ------------------------------------------------------------- analyse ----

#[derive(Debug, Clone, Serialize)]
pub struct Count {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostStat {
    pub ip: IpAddr,
    pub packets: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub public: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Conversation {
    pub a: IpAddr,
    pub b: IpAddr,
    pub proto: &'static str,
    /// Port du service (le plus petit des deux, en général).
    pub port: u16,
    pub service: Option<String>,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    /// `port_scan`, `arp_spoof`, `cleartext_credentials`, `telnet`...
    pub kind: &'static str,
    /// `élevée`, `moyenne`, `info`.
    pub severity: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Analysis {
    pub packets: u64,
    pub bytes: u64,
    pub duplicates: u64,
    pub seconds: f64,
    pub protocols: Vec<Count>,
    pub hosts: Vec<HostStat>,
    pub conversations: Vec<Conversation>,
    pub dns: Vec<Count>,
    pub tls_sites: Vec<Count>,
    pub http_sites: Vec<Count>,
    pub alerts: Vec<Alert>,
    /// Relations entre appareils du réseau local (ARP, découverte de services, DHCP...).
    pub relations: crate::relations::Relations,
}

#[derive(Default, Clone)]
pub struct Analyzer {
    packets: u64,
    bytes: u64,
    dups: u64,
    first_ts: Option<u64>,
    last_ts: u64,
    recent: std::collections::VecDeque<u64>,
    protocols: HashMap<&'static str, u64>,
    hosts: HashMap<IpAddr, (u64, u64, u64)>,
    convs: HashMap<(IpAddr, IpAddr, &'static str, u16), (u64, u64)>,
    dns: HashMap<String, u64>,
    sni: HashMap<String, u64>,
    http: HashMap<String, u64>,
    syn_ports: HashMap<(IpAddr, IpAddr), HashSet<u16>>,
    syn_hosts: HashMap<IpAddr, HashSet<IpAddr>>,
    arp: HashMap<Ipv4Addr, HashSet<[u8; 6]>>,
    cleartext: BTreeMap<(String, IpAddr, IpAddr), u64>,
    relations: crate::relations::RelationMap,
}

fn app_name(proto: &str, port: u16) -> &'static str {
    match (proto, port) {
        ("UDP", 53) | ("TCP", 53) => "DNS",
        ("UDP", 5353) => "mDNS",
        ("UDP", 5355) => "LLMNR",
        ("UDP", 137..=138) | ("TCP", 139) => "NetBIOS",
        ("UDP", 67..=68) => "DHCP",
        ("UDP", 123) => "NTP",
        ("UDP", 1900) => "SSDP",
        ("UDP", 443) => "QUIC (HTTP/3)",
        ("TCP", 443) | ("TCP", 8443) => "HTTPS",
        ("TCP", 80) | ("TCP", 8080) => "HTTP",
        ("TCP", 445) => "SMB",
        ("TCP", 3389) => "RDP",
        ("TCP", 22) => "SSH",
        ("TCP", 21) => "FTP",
        ("TCP", 23) => "Telnet",
        ("TCP", 25) | ("TCP", 587) | ("TCP", 465) => "SMTP",
        ("TCP", 110) => "POP3",
        ("TCP", 143) => "IMAP",
        ("TCP", _) => "TCP (autre)",
        ("UDP", _) => "UDP (autre)",
        _ => "autre",
    }
}

impl Analyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, fr: &Frame) {
        // Doublons : un même paquet vu à plusieurs étages de la pile réseau.
        let h = {
            use std::hash::{Hash, Hasher};
            let mut s = std::collections::hash_map::DefaultHasher::new();
            fr.data.hash(&mut s);
            s.finish()
        };
        if self.recent.contains(&h) {
            self.dups += 1;
            return;
        }
        self.recent.push_back(h);
        if self.recent.len() > 64 {
            self.recent.pop_front();
        }
        self.packets += 1;
        self.bytes += fr.data.len() as u64;
        if fr.ts_us > 0 {
            self.first_ts.get_or_insert(fr.ts_us);
            self.last_ts = self.last_ts.max(fr.ts_us);
        }
        self.relations.feed(fr.linktype, fr.data, fr.ts_us);
        match decode(fr.linktype, fr.data) {
            Packet::Arp { op, sender_mac, sender_ip, .. } => {
                *self.protocols.entry("ARP").or_default() += 1;
                if op == 2 && !sender_ip.is_unspecified() {
                    self.arp.entry(sender_ip).or_default().insert(sender_mac);
                }
            }
            Packet::Ip { src, dst, len, t } => {
                let len = len as u64;
                let e = self.hosts.entry(src).or_default();
                e.0 += 1;
                e.1 += len;
                let e = self.hosts.entry(dst).or_default();
                e.0 += 1;
                e.2 += len;
                let (proto, sp, dp) = match &t {
                    Transport::Tcp { sport, dport, .. } => ("TCP", *sport, *dport),
                    Transport::Udp { sport, dport, .. } => ("UDP", *sport, *dport),
                    Transport::Icmp => ("ICMP", 0, 0),
                    Transport::Other(_) => ("autre", 0, 0),
                };
                let port = if sp == 0 { dp } else if dp == 0 { sp } else { sp.min(dp) };
                let app = if proto == "ICMP" { "ICMP" } else { app_name(proto, port) };
                *self.protocols.entry(app).or_default() += 1;
                let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
                let c = self.convs.entry((a, b, proto, port)).or_default();
                c.0 += 1;
                c.1 += len;
                match t {
                    Transport::Udp { dport: 53, payload, .. } => {
                        if let Some(n) = dns_query_name(payload) {
                            *self.dns.entry(n).or_default() += 1;
                        }
                    }
                    Transport::Tcp { dport, flags, payload, .. } => {
                        if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
                            self.syn_ports.entry((src, dst)).or_default().insert(dport);
                            self.syn_hosts.entry(src).or_default().insert(dst);
                        }
                        if let Some(n) = tls_sni(payload) {
                            *self.sni.entry(n).or_default() += 1;
                        } else if let Some(n) = http_host(payload) {
                            *self.http.entry(n).or_default() += 1;
                        }
                        let kind = cleartext_kind(dport, payload);
                        if let Some(k) = kind {
                            *self.cleartext.entry((k.to_string(), src, dst)).or_default() += 1;
                        }
                    }
                    _ => {}
                }
            }
            Packet::Other => {
                *self.protocols.entry("autre").or_default() += 1;
            }
        }
    }

    /// Analyse partielle, sans arrêter l'analyseur (affichage en direct).
    pub fn snapshot(&self) -> Analysis {
        self.clone().finish()
    }

    pub fn packets(&self) -> u64 {
        self.packets
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn finish(self) -> Analysis {
        fn top(m: HashMap<String, u64>, n: usize) -> Vec<Count> {
            let mut v: Vec<Count> = m.into_iter().map(|(name, count)| Count { name, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
            v.truncate(n);
            v
        }
        let mut alerts = Vec::new();
        for ((src, dst), ports) in &self.syn_ports {
            if ports.len() >= 25 {
                alerts.push(Alert {
                    kind: "port_scan",
                    severity: "élevée",
                    text: format!("{src} a tenté des connexions vers {} ports différents de {dst} (balayage de ports)", ports.len()),
                });
            }
        }
        for (src, dsts) in &self.syn_hosts {
            if dsts.len() >= 50 {
                alerts.push(Alert {
                    kind: "host_sweep",
                    severity: "moyenne",
                    text: format!("{src} a tenté des connexions vers {} machines différentes (balayage du réseau)", dsts.len()),
                });
            }
        }
        for (ip, macs) in &self.arp {
            if macs.len() >= 2 {
                let list: Vec<String> = macs.iter().map(|m| m.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")).collect();
                alerts.push(Alert {
                    kind: "arp_spoof",
                    severity: "élevée",
                    text: format!("{ip} est annoncée par plusieurs cartes réseau ({}) : usurpation ARP possible (interception du trafic)", list.join(", ")),
                });
            }
        }
        for ((kind, src, dst), n) in &self.cleartext {
            let (sev, what) = match kind.as_str() {
                "telnet" => ("moyenne", "session Telnet (tout circule en clair)".to_string()),
                k => ("élevée", format!("identifiants {k} envoyés en clair")),
            };
            alerts.push(Alert { kind: "cleartext_credentials", severity: sev, text: format!("{what} de {src} vers {dst} ({n} paquet(s))") });
        }
        alerts.sort_by_key(|a| if a.severity == "élevée" { 0 } else { 1 });

        let mut hosts: Vec<HostStat> = self
            .hosts
            .into_iter()
            .map(|(ip, (p, s, r))| HostStat { ip, packets: p, bytes_sent: s, bytes_received: r, public: crate::connections::is_public(ip) })
            .collect();
        hosts.sort_by_key(|h| std::cmp::Reverse(h.bytes_sent + h.bytes_received));
        hosts.truncate(300);
        let mut conversations: Vec<Conversation> = self
            .convs
            .into_iter()
            .map(|((a, b, proto, port), (packets, bytes))| Conversation {
                a,
                b,
                proto,
                port,
                service: (proto != "ICMP" && proto != "autre").then(|| app_name(proto, port).to_string()),
                packets,
                bytes,
            })
            .collect();
        conversations.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        conversations.truncate(40);
        let protocols = top(self.protocols.into_iter().map(|(k, v)| (k.to_string(), v)).collect(), 30);
        Analysis {
            packets: self.packets,
            bytes: self.bytes,
            duplicates: self.dups,
            seconds: self.first_ts.map(|f| (self.last_ts.saturating_sub(f)) as f64 / 1e6).unwrap_or(0.0),
            protocols,
            hosts,
            conversations,
            dns: top(self.dns, 60),
            tls_sites: top(self.sni, 60),
            http_sites: top(self.http, 40),
            alerts,
            relations: self.relations.snapshot(),
        }
    }
}

/// Identifiants en clair repérés dans une charge utile (jamais conservés).
fn cleartext_kind(dport: u16, p: &[u8]) -> Option<&'static str> {
    if p.is_empty() {
        return None;
    }
    let starts = |s: &[u8]| p.len() >= s.len() && p[..s.len()].eq_ignore_ascii_case(s);
    match dport {
        21 if starts(b"PASS ") => Some("FTP"),
        110 if starts(b"PASS ") => Some("POP3"),
        143 if p.windows(7).any(|w| w.eq_ignore_ascii_case(b" LOGIN ")) => Some("IMAP"),
        23 => Some("telnet"),
        _ if http_host(p).is_some() && p.windows(21).any(|w| w.eq_ignore_ascii_case(b"authorization: basic ")) => Some("HTTP (Basic)"),
        _ => None,
    }
}

/// Analyse complète d'un fichier de capture.
pub fn analyze_file(bytes: &[u8]) -> Result<Analysis, String> {
    let mut a = Analyzer::new();
    read_frames(bytes, |f| a.feed(&f))?;
    Ok(a.finish())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn eth_ipv4_tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
        let total = 20 + 20 + payload.len();
        f.extend([0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, 6, 0, 0]);
        f.extend(src);
        f.extend(dst);
        f.extend(sport.to_be_bytes());
        f.extend(dport.to_be_bytes());
        f.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        f.extend(payload);
        f
    }

    pub fn eth_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
        let total = 20 + 8 + payload.len();
        f.extend([0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, 17, 0, 0]);
        f.extend(src);
        f.extend(dst);
        f.extend(sport.to_be_bytes());
        f.extend(dport.to_be_bytes());
        f.extend((8 + payload.len() as u16).to_be_bytes());
        f.extend([0, 0]);
        f.extend(payload);
        f
    }

    fn arp_reply(ip: [u8; 4], mac: [u8; 6]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend(mac);
        f.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
        f.extend(mac);
        f.extend(ip);
        f.extend([0u8; 6]);
        f.extend([192, 168, 1, 50]);
        f
    }

    /// Fichier pcapng minimal (SHB + IDB Ethernet + EPB).
    pub fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let block = |out: &mut Vec<u8>, t: u32, body: &[u8]| {
            let pad = (4 - body.len() % 4) % 4;
            let len = (12 + body.len() + pad) as u32;
            out.extend(t.to_le_bytes());
            out.extend(len.to_le_bytes());
            out.extend(body);
            out.extend(vec![0u8; pad]);
            out.extend(len.to_le_bytes());
        };
        block(&mut out, 0x0A0D0D0A, &[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        block(&mut out, 1, &[1, 0, 0, 0, 0, 0, 0, 0]);
        for (k, f) in frames.iter().enumerate() {
            let ts: u64 = 1_700_000_000_000_000 + k as u64 * 10_000;
            let mut b = vec![0u8; 4];
            b.extend(((ts >> 32) as u32).to_le_bytes());
            b.extend((ts as u32).to_le_bytes());
            b.extend((f.len() as u32).to_le_bytes());
            b.extend((f.len() as u32).to_le_bytes());
            b.extend(f);
            block(&mut out, 6, &b);
        }
        out
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let mut ext = vec![0, 0];
        let n = name.as_bytes();
        ext.extend(((n.len() + 5) as u16).to_be_bytes());
        ext.extend(((n.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend((n.len() as u16).to_be_bytes());
        ext.extend(n);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut r = vec![0x16, 3, 1];
        r.extend((hs.len() as u16).to_be_bytes());
        r.extend(hs);
        r
    }

    #[test]
    fn full_analysis() {
        let me = [192, 168, 1, 10];
        let mut frames = Vec::new();
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(b"\x07example\x03com\x00\x00\x01\x00\x01");
        frames.push(eth_ipv4_udp(me, [192, 168, 1, 1], 50000, 53, &q));
        frames.push(eth_ipv4_tcp(me, [93, 184, 216, 34], 50001, 443, 0x18, &client_hello("www.example.com")));
        frames.push(eth_ipv4_tcp(me, [192, 168, 1, 20], 50002, 80, 0x18, b"GET / HTTP/1.1\r\nHost: nas.local\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n"));
        frames.push(eth_ipv4_tcp(me, [192, 168, 1, 20], 50003, 21, 0x18, b"PASS secret\r\n"));
        // Le même paquet vu deux fois (doublon pktmon).
        frames.push(frames[1].clone());
        // Balayage de 30 ports.
        for p in 1..=30u16 {
            frames.push(eth_ipv4_tcp([192, 168, 1, 66], me, 40000, p, TCP_SYN, b""));
        }
        frames.push(arp_reply([192, 168, 1, 1], [0xaa, 0, 0, 0, 0, 1]));
        frames.push(arp_reply([192, 168, 1, 1], [0xbb, 0, 0, 0, 0, 2]));
        let a = analyze_file(&pcapng(&frames)).unwrap();
        assert_eq!(a.duplicates, 1);
        assert_eq!(a.packets, frames.len() as u64 - 1);
        assert_eq!(a.dns[0].name, "example.com");
        assert_eq!(a.tls_sites[0].name, "www.example.com");
        assert_eq!(a.http_sites[0].name, "nas.local");
        let kinds: Vec<&str> = a.alerts.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&"port_scan"), "{kinds:?}");
        assert!(kinds.contains(&"arp_spoof"));
        assert_eq!(kinds.iter().filter(|k| **k == "cleartext_credentials").count(), 2);
        assert!(!a.alerts.iter().any(|x| x.text.contains("secret") || x.text.contains("YWRtaW4")), "jamais de mot de passe dans le rapport");
        assert!(a.hosts.iter().any(|h| h.public && h.ip.to_string() == "93.184.216.34"));
        assert!(a.seconds > 0.0);
    }

    #[test]
    fn classic_pcap_and_garbage() {
        let f = eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, b"x");
        let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
        pcap.extend(1u32.to_le_bytes());
        pcap.extend(0u32.to_le_bytes());
        pcap.extend((f.len() as u32).to_le_bytes());
        pcap.extend((f.len() as u32).to_le_bytes());
        pcap.extend(&f);
        assert_eq!(analyze_file(&pcap).unwrap().packets, 1);
        assert!(analyze_file(b"pas une capture du tout, vraiment pas").is_err());
        // Trames tronquées : pas de panique.
        for n in 0..f.len() {
            let _ = decode(1, &f[..n]);
        }
    }
}

/// Tests d'intrusion : fichiers de capture piégés (appareil hostile A4).
/// Mutation déterministe d'une capture valide : l'analyse ne doit jamais
/// paniquer ni boucler, quel que soit le contenu.
#[cfg(test)]
mod fuzz {
    use super::tests::{eth_ipv4_tcp, eth_ipv4_udp, pcapng};
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    fn seed() -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["www", "exemple", "cm"] {
            dns.push(l.len() as u8);
            dns.extend(l.as_bytes());
        }
        dns.extend([0, 0, 1, 0, 1]);
        let mut tls = vec![0x16, 3, 1, 0, 60, 1, 0, 0, 56, 3, 3];
        tls.extend([9u8; 32]);
        tls.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 13, 0, 0, 0, 9, 0, 7, 0, 0, 4, b'a', b'.', b'c', b'm']);
        pcapng(&[
            eth_ipv4_udp([192, 168, 1, 2], [8, 8, 8, 8], 5353, 53, &dns),
            eth_ipv4_tcp([192, 168, 1, 2], [1, 2, 3, 4], 50000, 443, 0x18, &tls),
            eth_ipv4_tcp([192, 168, 1, 2], [1, 2, 3, 4], 50001, 80, 0x18, b"GET / HTTP/1.1\r\nHost: exemple.cm\r\n\r\n"),
        ])
    }

    fn mutate(r: &mut Rng, base: &[u8]) -> Vec<u8> {
        let mut d = base.to_vec();
        for _ in 0..1 + r.below(8) {
            if d.is_empty() {
                break;
            }
            let i = r.below(d.len());
            match r.below(6) {
                0 => d[i] ^= 1 << r.below(8),
                1 => d[i] = 0xff,
                2 => d[i] = 0,
                3 => d.truncate(i),
                4 => {
                    // Champ de longueur sur 32 bits mis à une valeur extrême.
                    let v: u32 = [0, 1, 0xffff_ffff, 0x7fff_ffff, 0x8000_0000, 12][r.below(6)];
                    let end = (i + 4).min(d.len());
                    let n = end - i;
                    d[i..end].copy_from_slice(&v.to_le_bytes()[..n]);
                }
                _ => {
                    let j = r.below(d.len());
                    let chunk: Vec<u8> = d[j..(j + 16).min(d.len())].to_vec();
                    let at = r.below(d.len());
                    d.splice(at..at, chunk);
                }
            }
        }
        d
    }

    #[test]
    fn mutated_captures_never_crash() {
        let base = seed();
        assert!(analyze_file(&base).is_ok());
        let mut r = Rng(0x5eed_1234_abcd_ef01);
        for _ in 0..30_000 {
            let d = mutate(&mut r, &base);
            let _ = analyze_file(&d);
            let _ = read_frames(&d, |_| {});
        }
    }

    #[test]
    fn random_bytes_and_packets_never_crash() {
        let mut r = Rng(42);
        for _ in 0..30_000 {
            let n = r.below(300);
            let d: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
            let _ = analyze_file(&d);
            for lt in [0u16, 1, 101, 113, 228, 0xffff] {
                let _ = decode(lt, &d);
                let _ = describe(lt, &d);
            }
            let _ = dns_query_name(&d);
            let _ = tls_sni(&d);
            let _ = http_host(&d);
        }
    }

    #[test]
    fn dns_compression_loop_terminates() {
        // Nom DNS qui pointe sur lui-même (boucle de compression).
        let mut p = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend([0xc0, 12, 0, 1, 0, 1]);
        let _ = dns_query_name(&p);
        let huge: Vec<u8> = std::iter::repeat_n([63u8].into_iter().chain([b'a'; 63]), 200).flatten().collect();
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(huge);
        if let Some(n) = dns_query_name(&q) {
            assert!(n.len() <= 300, "nom de {} caractères accepté", n.len());
        }
    }
}

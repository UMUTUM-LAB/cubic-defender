//! Relations **entre les appareils** du réseau local, déduites passivement
//! des paquets capturés (rien n'est envoyé).
//!
//! Sur un réseau commuté, l'ordinateur ne voit pas le trafic direct entre
//! deux autres appareils. Il reçoit en revanche les messages diffusés à tout
//! le réseau, qui en disent long :
//!
//! - **ARP** « qui a 192.168.1.20 ? dites-le à 192.168.1.15 » : l'appareil .15
//!   s'apprête à parler à .20 ;
//! - **mDNS / SSDP** (découverte de services) : un téléphone cherche
//!   « _googlecast._tcp », le téléviseur répond qu'il le propose ;
//! - **DHCP** : quel serveur distribue les adresses, nom et type de chaque client ;
//! - **NetBIOS / LLMNR** : qui cherche un nom de machine, qui y répond ;
//! - les échanges directs **visibles** (ceux de cet ordinateur, ou tout le
//!   trafic sur un Wi-Fi ouvert ou un concentrateur).
//!
//! Chaque relation garde son type, le nombre d'observations, la première et
//! la dernière fois, et un détail (port, service cherché...).

use crate::packets::{decode, Packet, Transport};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

const MAX_NODES: usize = 2048;
const MAX_EDGES: usize = 8192;
const MAX_SET: usize = 24;

#[derive(Debug, Clone, Default, Serialize)]
pub struct NodeInfo {
    pub ip: String,
    pub mac: Option<String>,
    /// Noms appris (mDNS, NetBIOS, LLMNR, DHCP).
    pub names: BTreeSet<String>,
    /// Services annoncés (mDNS `_ipp._tcp`, SSDP `urn:...:MediaRenderer`...).
    pub services: BTreeSet<String>,
    /// Services recherchés par cet appareil.
    pub looking_for: BTreeSet<String>,
    /// Logiciel annoncé (en-tête SERVER de SSDP, classe DHCP).
    pub software: BTreeSet<String>,
    /// Rôles déduits : `serveur DHCP`, `routeur`, `imprimante`...
    pub roles: BTreeSet<String>,
    pub packets: u64,
    pub first_us: u64,
    pub last_us: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Relation {
    /// Initiateur (celui qui cherche ou qui contacte).
    pub a: String,
    pub b: String,
    /// `arp`, `flux`, `decouverte`, `dhcp`, `nom`.
    pub kind: &'static str,
    pub count: u64,
    pub first_us: u64,
    pub last_us: u64,
    /// Ports, services ou noms concernés.
    pub details: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Relations {
    pub nodes: Vec<NodeInfo>,
    pub edges: Vec<Relation>,
}

#[derive(Debug, Clone, Default)]
pub struct RelationMap {
    nodes: BTreeMap<Ipv4Addr, NodeInfo>,
    edges: BTreeMap<(Ipv4Addr, Ipv4Addr, &'static str), Relation>,
    /// Service mDNS/SSDP -> appareils qui le proposent.
    providers: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    /// Service -> appareils qui le cherchent.
    seekers: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    /// Nom (NetBIOS/LLMNR/mDNS) -> appareils qui l'ont cherché.
    name_queries: BTreeMap<String, BTreeSet<Ipv4Addr>>,
}

/// Adresse d'un appareil du réseau local (privée ou lien local, ni diffusion ni multidiffusion).
pub fn is_local_device(ip: Ipv4Addr) -> bool {
    (ip.is_private() || ip.is_link_local()) && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_unspecified() && ip.octets()[3] != 255
}

fn mac_str(m: &[u8]) -> String {
    m.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

fn push_limited(set: &mut BTreeSet<String>, v: String) {
    if !v.is_empty() && (set.len() < MAX_SET || set.contains(&v)) {
        set.insert(v);
    }
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect::<String>().trim().to_string()
}

impl RelationMap {
    pub fn new() -> Self {
        Self::default()
    }

    fn node(&mut self, ip: Ipv4Addr, ts: u64) -> Option<&mut NodeInfo> {
        if !is_local_device(ip) {
            return None;
        }
        if !self.nodes.contains_key(&ip) && self.nodes.len() >= MAX_NODES {
            return None;
        }
        let n = self.nodes.entry(ip).or_insert_with(|| NodeInfo { ip: ip.to_string(), first_us: ts, ..Default::default() });
        n.packets += 1;
        n.last_us = n.last_us.max(ts);
        Some(n)
    }

    fn edge(&mut self, a: Ipv4Addr, b: Ipv4Addr, kind: &'static str, detail: Option<String>, ts: u64) {
        if a == b || !is_local_device(a) || !is_local_device(b) {
            return;
        }
        // Échanges directs : une seule relation par paire, dans l'ordre des adresses.
        let (a, b) = if kind == "flux" && b < a { (b, a) } else { (a, b) };
        let key = (a, b, kind);
        if !self.edges.contains_key(&key) && self.edges.len() >= MAX_EDGES {
            return;
        }
        let e = self.edges.entry(key).or_insert_with(|| Relation {
            a: a.to_string(),
            b: b.to_string(),
            kind,
            count: 0,
            first_us: ts,
            last_us: ts,
            details: BTreeSet::new(),
        });
        e.count += 1;
        e.last_us = e.last_us.max(ts);
        if let Some(d) = detail {
            push_limited(&mut e.details, d);
        }
    }

    /// Analyse une trame.
    pub fn feed(&mut self, linktype: u16, data: &[u8], ts_us: u64) {
        match decode(linktype, data) {
            Packet::Arp { op, sender_mac, sender_ip, target_ip } => {
                if sender_ip.is_unspecified() {
                    return; // sonde de conflit d'adresse
                }
                if let Some(n) = self.node(sender_ip, ts_us) {
                    n.mac = Some(mac_str(&sender_mac));
                }
                // Requête : l'émetteur veut parler à la cible (annonce gratuite exclue).
                if op == 1 && sender_ip != target_ip {
                    self.edge(sender_ip, target_ip, "arp", None, ts_us);
                }
            }
            Packet::Ip { src: IpAddr::V4(src), dst: IpAddr::V4(dst), t, .. } => {
                let src_mac = (linktype == 1 && data.len() >= 12).then(|| mac_str(&data[6..12]));
                if let Some(n) = self.node(src, ts_us) {
                    if n.mac.is_none() {
                        n.mac = src_mac;
                    }
                }
                match t {
                    Transport::Udp { sport, dport, payload } => {
                        match (sport, dport) {
                            (5353, _) | (_, 5353) => self.mdns(src, payload, ts_us),
                            (_, 1900) | (1900, _) => self.ssdp(src, dst, payload, ts_us),
                            (67, 68) | (68, 67) => self.dhcp(src, payload, ts_us),
                            (_, 137) | (137, _) => self.netbios(src, dst, payload, ts_us),
                            (_, 5355) | (5355, _) => self.llmnr(src, dst, sport, payload, ts_us),
                            _ => {}
                        }
                        if is_local_device(dst) {
                            self.edge(src, dst, "flux", Some(format!("{}/udp", sport.min(dport))), ts_us);
                        }
                    }
                    Transport::Tcp { sport, dport, .. } => {
                        if is_local_device(dst) {
                            self.edge(src, dst, "flux", Some(format!("{}/tcp", sport.min(dport))), ts_us);
                        }
                    }
                    _ => {
                        if is_local_device(dst) {
                            self.edge(src, dst, "flux", None, ts_us);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn link_service(&mut self, service: &str, ts: u64) {
        let seekers: Vec<Ipv4Addr> = self.seekers.get(service).map(|s| s.iter().copied().collect()).unwrap_or_default();
        let providers: Vec<Ipv4Addr> = self.providers.get(service).map(|s| s.iter().copied().collect()).unwrap_or_default();
        for s in &seekers {
            for p in &providers {
                self.edge(*s, *p, "decouverte", Some(service.to_string()), ts);
            }
        }
    }

    fn seek(&mut self, who: Ipv4Addr, service: String, ts: u64) {
        if let Some(n) = self.node(who, ts) {
            push_limited(&mut n.looking_for, service.clone());
        }
        let set = self.seekers.entry(service.clone()).or_default();
        if set.len() < 256 && set.insert(who) {
            self.link_service(&service, ts);
        }
    }

    fn provide(&mut self, who: Ipv4Addr, service: String, ts: u64) {
        if let Some(n) = self.node(who, ts) {
            push_limited(&mut n.services, service.clone());
        }
        let set = self.providers.entry(service.clone()).or_default();
        if set.len() < 256 && set.insert(who) {
            self.link_service(&service, ts);
        }
    }

    fn mdns(&mut self, src: Ipv4Addr, p: &[u8], ts: u64) {
        let Some(msg) = parse_dns(p) else { return };
        if !msg.response {
            for q in msg.questions {
                if let Some(svc) = service_of(&q) {
                    self.seek(src, svc, ts);
                } else if q.ends_with(".local") {
                    self.name_queries.entry(q.to_lowercase()).or_default().insert(src);
                }
            }
            return;
        }
        for (name, rtype, target) in msg.answers {
            match rtype {
                12 => {
                    // PTR _ipp._tcp.local -> Imprimante._ipp._tcp.local
                    if let Some(svc) = service_of(&name) {
                        self.provide(src, svc, ts);
                        if let Some(inst) = target.as_deref().and_then(|t| t.split("._").next()) {
                            if !inst.is_empty() && !inst.starts_with('_') {
                                if let Some(n) = self.node(src, ts) {
                                    push_limited(&mut n.names, clean(inst));
                                }
                            }
                        }
                    }
                }
                1 | 28 if name.ends_with(".local") => {
                    let host = name.trim_end_matches(".local").to_string();
                    if let Some(n) = self.node(src, ts) {
                        push_limited(&mut n.names, clean(&host));
                    }
                    let askers: Vec<Ipv4Addr> = self.name_queries.get(&name.to_lowercase()).map(|s| s.iter().copied().collect()).unwrap_or_default();
                    for a in askers {
                        self.edge(a, src, "nom", Some(name.clone()), ts);
                    }
                }
                _ => {}
            }
        }
    }

    fn ssdp(&mut self, src: Ipv4Addr, dst: Ipv4Addr, p: &[u8], ts: u64) {
        let text = String::from_utf8_lossy(&p[..p.len().min(2048)]);
        let mut lines = text.lines();
        let first = lines.next().unwrap_or("").to_ascii_uppercase();
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.insert(k.trim().to_ascii_uppercase(), clean(v));
            }
        }
        if let Some(s) = headers.get("SERVER") {
            let s = s.clone();
            if let Some(n) = self.node(src, ts) {
                push_limited(&mut n.software, s);
            }
        }
        if first.starts_with("M-SEARCH") {
            if let Some(st) = headers.get("ST").cloned() {
                if st == "ssdp:all" {
                    let all: Vec<String> = self.providers.keys().filter(|k| k.contains(':')).cloned().collect();
                    for svc in all {
                        self.seek(src, svc, ts);
                    }
                } else {
                    self.seek(src, short_ssdp(&st), ts);
                }
            }
        } else if first.starts_with("NOTIFY") || first.starts_with("HTTP/1.1 200") {
            let t = headers.get("NT").or_else(|| headers.get("ST")).cloned();
            if let Some(t) = t {
                if !t.starts_with("uuid:") {
                    let svc = short_ssdp(&t);
                    if svc.contains("InternetGatewayDevice") || svc.contains("WANIPConnection") {
                        if let Some(n) = self.node(src, ts) {
                            n.roles.insert("routeur (UPnP)".into());
                        }
                    }
                    self.provide(src, svc.clone(), ts);
                    // Réponse directe à une recherche : relation explicite.
                    if first.starts_with("HTTP/1.1 200") && is_local_device(dst) {
                        self.edge(dst, src, "decouverte", Some(svc), ts);
                    }
                }
            }
        }
    }

    fn dhcp(&mut self, src: Ipv4Addr, p: &[u8], ts: u64) {
        if p.len() < 240 || p[236..240] != [99, 130, 83, 99] {
            return;
        }
        let op = p[0];
        let yiaddr = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
        let ciaddr = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
        let chaddr = mac_str(&p[28..34]);
        let (mut server, mut host, mut vendor, mut requested, mut msg_type) = (None, None, None, None, 0u8);
        let mut i = 240;
        while i + 1 < p.len() {
            let code = p[i];
            if code == 255 {
                break;
            }
            if code == 0 {
                i += 1;
                continue;
            }
            let len = p[i + 1] as usize;
            let Some(v) = p.get(i + 2..i + 2 + len) else { break };
            match (code, len) {
                (53, 1) => msg_type = v[0],
                (54, 4) => server = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
                (50, 4) => requested = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
                (12, _) => host = Some(clean(&String::from_utf8_lossy(v))),
                (60, _) => vendor = Some(clean(&String::from_utf8_lossy(v))),
                _ => {}
            }
            i += 2 + len;
        }
        let client_ip = [yiaddr, ciaddr, requested.unwrap_or(Ipv4Addr::UNSPECIFIED)].into_iter().find(|ip| is_local_device(*ip));
        if op == 2 {
            // Réponse du serveur.
            let srv = server.unwrap_or(src);
            if let Some(n) = self.node(srv, ts) {
                n.roles.insert("serveur DHCP".into());
            }
            if let Some(c) = client_ip {
                if let Some(n) = self.node(c, ts) {
                    n.mac.get_or_insert(chaddr);
                }
                if matches!(msg_type, 2 | 5) {
                    self.edge(c, srv, "dhcp", Some("adresse attribuée".into()), ts);
                }
            }
        } else if let Some(c) = client_ip {
            if let Some(n) = self.node(c, ts) {
                n.mac.get_or_insert(chaddr);
                if let Some(h) = host {
                    push_limited(&mut n.names, h);
                }
                if let Some(v) = vendor {
                    push_limited(&mut n.software, format!("DHCP : {v}"));
                }
            }
            if let Some(s) = server.filter(|s| is_local_device(*s)) {
                self.edge(c, s, "dhcp", Some("demande d'adresse".into()), ts);
            }
        }
    }

    fn netbios(&mut self, src: Ipv4Addr, dst: Ipv4Addr, p: &[u8], ts: u64) {
        if p.len() < 12 + 34 {
            return;
        }
        let response = p[2] & 0x80 != 0;
        let Some(name) = netbios_name(&p[12..]) else { return };
        if !response {
            self.name_queries.entry(format!("nb:{name}")).or_default().insert(src);
        } else {
            if let Some(n) = self.node(src, ts) {
                push_limited(&mut n.names, name.clone());
            }
            if is_local_device(dst) {
                self.edge(dst, src, "nom", Some(format!("NetBIOS {name}")), ts);
            }
            let askers: Vec<Ipv4Addr> = self.name_queries.get(&format!("nb:{name}")).map(|s| s.iter().copied().collect()).unwrap_or_default();
            for a in askers {
                self.edge(a, src, "nom", Some(format!("NetBIOS {name}")), ts);
            }
        }
    }

    fn llmnr(&mut self, src: Ipv4Addr, dst: Ipv4Addr, sport: u16, p: &[u8], ts: u64) {
        let Some(msg) = parse_dns(p) else { return };
        if msg.response && sport == 5355 {
            for (name, _, _) in &msg.answers {
                if let Some(n) = self.node(src, ts) {
                    push_limited(&mut n.names, clean(name));
                }
                if is_local_device(dst) {
                    self.edge(dst, src, "nom", Some(format!("LLMNR {name}")), ts);
                }
            }
        }
    }

    /// Ajoute un appareil connu par ailleurs (découverte active, table ARP).
    pub fn add_known(&mut self, ip: Ipv4Addr, mac: Option<&str>, name: Option<&str>) {
        if let Some(n) = self.node(ip, 0) {
            n.packets -= 1;
            if let Some(m) = mac {
                n.mac.get_or_insert_with(|| m.to_string());
            }
            if let Some(nm) = name {
                push_limited(&mut n.names, nm.to_string());
            }
        }
    }

    pub fn snapshot(&self) -> Relations {
        let mut edges: Vec<Relation> = self.edges.values().cloned().collect();
        edges.sort_by_key(|a| std::cmp::Reverse(a.count));
        Relations { nodes: self.nodes.values().cloned().collect(), edges }
    }
}

/// `Nom._ipp._tcp.local` ou `_ipp._tcp.local` -> `_ipp._tcp`.
fn service_of(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let i = parts.iter().position(|p| p.starts_with('_') && *p != "_sub")?;
    let rest: Vec<&str> = parts[i..].iter().copied().filter(|p| *p != "local").collect();
    let svc = rest.iter().rev().take(2).rev().copied().collect::<Vec<_>>().join(".");
    (svc.contains("._tcp") || svc.contains("._udp")).then_some(svc)
}

/// `urn:schemas-upnp-org:device:MediaRenderer:1` -> `upnp:MediaRenderer`.
fn short_ssdp(t: &str) -> String {
    let parts: Vec<&str> = t.split(':').collect();
    if t.starts_with("urn:") && parts.len() >= 4 {
        format!("upnp:{}", parts[3])
    } else {
        clean(t)
    }
}

struct DnsMsg {
    response: bool,
    questions: Vec<String>,
    /// (nom, type, cible pour PTR)
    answers: Vec<(String, u16, Option<String>)>,
}

fn read_name(p: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut jumped = false;
    let mut end = 0;
    for _ in 0..64 {
        let len = *p.get(i)? as usize;
        if len == 0 {
            if !jumped {
                end = i + 1;
            }
            return Some((out, end));
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *p.get(i + 1)? as usize;
            if !jumped {
                end = i + 2;
            }
            jumped = true;
            if ptr >= p.len() {
                return None;
            }
            i = ptr;
            continue;
        }
        let label = p.get(i + 1..i + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
        if out.len() > 255 {
            return None;
        }
        i += 1 + len;
    }
    None
}

fn parse_dns(p: &[u8]) -> Option<DnsMsg> {
    if p.len() < 12 {
        return None;
    }
    let response = p[2] & 0x80 != 0;
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let an = u16::from_be_bytes([p[6], p[7]]) as usize + u16::from_be_bytes([p[8], p[9]]) as usize + u16::from_be_bytes([p[10], p[11]]) as usize;
    let mut i = 12;
    let mut questions = Vec::new();
    for _ in 0..qd.min(32) {
        let (n, next) = read_name(p, i)?;
        i = next + 4;
        questions.push(n);
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(64) {
        let Some((n, next)) = read_name(p, i) else { break };
        let Some(h) = p.get(next..next + 10) else { break };
        let rtype = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > p.len() {
            break;
        }
        let target = if rtype == 12 { read_name(p, rdata).map(|x| x.0) } else { None };
        answers.push((n, rtype, target));
        i = rdata + rdlen;
    }
    Some(DnsMsg { response, questions, answers })
}

/// Nom NetBIOS encodé (32 caractères « demi-octet + A »).
fn netbios_name(p: &[u8]) -> Option<String> {
    if p.first() != Some(&32) || p.len() < 33 {
        return None;
    }
    let mut out = Vec::new();
    for k in 0..16 {
        let (h, l) = (p[1 + 2 * k].wrapping_sub(b'A'), p[2 + 2 * k].wrapping_sub(b'A'));
        if h > 15 || l > 15 {
            return None;
        }
        out.push((h << 4) | l);
    }
    let name = String::from_utf8_lossy(&out[..15]).trim_end().to_string();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_graphic() || c == ' ') && name != "*").then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(src_mac: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn arp_request(sender: [u8; 4], mac: [u8; 6], target: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0, 1, 8, 0, 6, 4, 0, 1];
        b.extend_from_slice(&mac);
        b.extend_from_slice(&sender);
        b.extend_from_slice(&[0; 6]);
        b.extend_from_slice(&target);
        eth(mac, 0x0806, &b)
    }

    fn udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        crate::packets::tests::eth_ipv4_udp(src, dst, sport, dport, payload)
    }

    fn dns_name(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn mdns_query(name: &str) -> Vec<u8> {
        let mut p = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend(dns_name(name));
        p.extend_from_slice(&[0, 12, 0, 1]);
        p
    }

    fn mdns_ptr_answer(service: &str, instance: &str) -> Vec<u8> {
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend(dns_name(service));
        let target = dns_name(&format!("{instance}.{service}"));
        p.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120]);
        p.extend_from_slice(&(target.len() as u16).to_be_bytes());
        p.extend(target);
        p
    }

    #[test]
    fn arp_request_reveals_who_talks_to_whom() {
        let mut m = RelationMap::new();
        m.feed(1, &arp_request([192, 168, 1, 15], [2, 0, 0, 0, 0, 15], [192, 168, 1, 20]), 10);
        m.feed(1, &arp_request([192, 168, 1, 15], [2, 0, 0, 0, 0, 15], [192, 168, 1, 20]), 20);
        // Annonce gratuite et sonde : pas de relation.
        m.feed(1, &arp_request([192, 168, 1, 30], [2, 0, 0, 0, 0, 30], [192, 168, 1, 30]), 30);
        m.feed(1, &arp_request([0, 0, 0, 0], [2, 0, 0, 0, 0, 31], [192, 168, 1, 31]), 30);
        let r = m.snapshot();
        assert_eq!(r.edges.len(), 1, "{:?}", r.edges);
        let e = &r.edges[0];
        assert_eq!((e.a.as_str(), e.b.as_str(), e.kind, e.count), ("192.168.1.15", "192.168.1.20", "arp", 2));
        let n = r.nodes.iter().find(|n| n.ip == "192.168.1.15").unwrap();
        assert_eq!(n.mac.as_deref(), Some("02:00:00:00:00:0F"));
    }

    #[test]
    fn mdns_links_seeker_to_provider() {
        let mut m = RelationMap::new();
        m.feed(1, &udp([192, 168, 1, 40], [224, 0, 0, 251], 5353, 5353, &mdns_query("_googlecast._tcp.local")), 1);
        m.feed(1, &udp([192, 168, 1, 50], [224, 0, 0, 251], 5353, 5353, &mdns_ptr_answer("_googlecast._tcp.local", "Salon-TV")), 2);
        let r = m.snapshot();
        let e = r.edges.iter().find(|e| e.kind == "decouverte").expect("relation de découverte");
        assert_eq!((e.a.as_str(), e.b.as_str()), ("192.168.1.40", "192.168.1.50"));
        assert!(e.details.contains("_googlecast._tcp"));
        let tv = r.nodes.iter().find(|n| n.ip == "192.168.1.50").unwrap();
        assert!(tv.services.contains("_googlecast._tcp"));
        assert!(tv.names.contains("Salon-TV"));
        // Pas de relation « flux » vers une adresse de multidiffusion.
        assert!(!r.edges.iter().any(|e| e.kind == "flux"));
    }

    #[test]
    fn ssdp_and_unicast_flows() {
        let mut m = RelationMap::new();
        let notify = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: Linux/3.4 UPnP/1.0 Box/2.0\r\n\r\n";
        m.feed(1, &udp([192, 168, 1, 1], [239, 255, 255, 250], 1900, 1900, notify), 1);
        let search = b"M-SEARCH * HTTP/1.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nMAN: \"ssdp:discover\"\r\n\r\n";
        m.feed(1, &udp([192, 168, 1, 60], [239, 255, 255, 250], 50000, 1900, search), 2);
        m.feed(1, &crate::packets::tests::eth_ipv4_tcp([192, 168, 1, 60], [192, 168, 1, 70], 50001, 445, 0x02, b""), 3);
        m.feed(1, &crate::packets::tests::eth_ipv4_tcp([192, 168, 1, 70], [192, 168, 1, 60], 445, 50001, 0x12, b""), 4);
        let r = m.snapshot();
        let gw = r.nodes.iter().find(|n| n.ip == "192.168.1.1").unwrap();
        assert!(gw.roles.contains("routeur (UPnP)"), "{gw:?}");
        assert!(gw.software.iter().any(|s| s.contains("Box/2.0")));
        assert!(r.edges.iter().any(|e| e.kind == "decouverte" && e.a == "192.168.1.60" && e.b == "192.168.1.1"));
        let flows: Vec<_> = r.edges.iter().filter(|e| e.kind == "flux").collect();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].count, 2);
        assert!(flows[0].details.contains("445/tcp"));
    }

    #[test]
    fn hostile_packets_do_not_panic() {
        let mut m = RelationMap::new();
        let mut x: u32 = 99;
        for len in 0..400 {
            let payload: Vec<u8> = (0..len).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            for port in [5353u16, 1900, 67, 137, 5355] {
                m.feed(1, &udp([192, 168, 1, 2], [192, 168, 1, 3], port, port, &payload), 1);
            }
        }
        // Boucle de compression DNS.
        let mut p = vec![0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&[0xC0, 12]);
        m.feed(1, &udp([192, 168, 1, 2], [224, 0, 0, 251], 5353, 5353, &p), 1);
    }
}

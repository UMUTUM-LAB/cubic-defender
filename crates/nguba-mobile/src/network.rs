//! Protection réseau : lecture des questions DNS reçues par le VPN local,
//! fabrication des réponses, et sécurité du Wi-Fi.
//!
//! Le VPN ne voit passer que les questions « quelle est l'adresse de ce
//! serveur ? », jamais le contenu des connexions.

use crate::indicators::{Indicators, Kind, Known};
use crate::sites::Sites;
use serde::{Deserialize, Serialize};

const UDP: u8 = 17;
const TCP: u8 = 6;
const DNS_PORT: u16 = 53;
/// Plus grande réponse DNS acceptée dans un paquet du tunnel.
const MAX_ANSWER: usize = 8000;

/// « Ce nom n'existe pas » : réponse à une question bloquée.
pub const NXDOMAIN: u8 = 3;
/// « Réessayez » : aucun serveur n'a répondu.
pub const SERVFAIL: u8 = 2;

/// Paquet IPv4 découpé.
struct Packet<'a> {
    protocol: u8,
    src: [u8; 4],
    dst: [u8; 4],
    /// En-tête TCP ou UDP et suite.
    payload: &'a [u8],
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

fn parse(p: &[u8]) -> Option<Packet<'_>> {
    let first = *p.first()?;
    let (header, total) = ((first & 15) as usize * 4, u16_at(p, 2)? as usize);
    // IPv4 entier seulement : une question DNS n'est jamais fragmentée ici.
    if first >> 4 != 4 || header < 20 || total < header || total > p.len() || u16_at(p, 6)? & 0x3fff != 0 {
        return None;
    }
    Some(Packet { protocol: p[9], src: p[12..16].try_into().ok()?, dst: p[16..20].try_into().ok()?, payload: &p[header..total] })
}

/// Contenu DNS d'un paquet UDP vers le port 53, avec le port de l'application.
fn dns_payload<'a>(p: &Packet<'a>) -> Option<(u16, &'a [u8])> {
    let len = u16_at(p.payload, 4)? as usize;
    (p.protocol == UDP && u16_at(p.payload, 2)? == DNS_PORT && len >= 8).then_some(())?;
    Some((u16_at(p.payload, 0)?, p.payload.get(8..len)?))
}

/// Nom demandé, type, et fin de la question dans le message.
fn question(dns: &[u8]) -> Option<(String, u16, usize)> {
    // Une question (bit QR à 0), une seule.
    if *dns.get(2)? & 0x80 != 0 || u16_at(dns, 4)? != 1 {
        return None;
    }
    let (mut i, mut name) = (12, String::new());
    loop {
        let n = *dns.get(i)? as usize;
        i += 1;
        if n == 0 {
            break;
        }
        // Une question ne contient pas de renvoi (compression).
        if n > 63 || name.len() + n > 254 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(dns.get(i..i + n)?.iter().map(|&c| if c.is_ascii_graphic() { c.to_ascii_lowercase() as char } else { '?' }));
        i += n;
    }
    Some((name, u16_at(dns, i)?, i + 4)).filter(|q| q.2 <= dns.len())
}

/// Question posée par une application.
#[derive(Debug, Serialize, PartialEq)]
pub struct Query {
    pub port: u16,
    pub name: String,
    pub qtype: u16,
    /// Début et fin du message DNS dans le paquet.
    pub start: usize,
    pub end: usize,
    pub block: bool,
    /// Serveur de publicité ou de suivi : bloqué seulement si l'utilisateur l'a demandé.
    pub ad: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known: Option<KnownServer>,
}

/// Début du nom de famille d'un site qui imite une marque.
pub const FAKE: &str = "Imitation : ";

/// Serveur d'une famille connue.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct KnownServer {
    pub family: String,
    /// `espion`, `maliciel`, `suivi` ou `arnaque`.
    pub kind: String,
    /// « du logiciel espion X ».
    pub du: String,
}

impl From<&Known> for KnownServer {
    fn from(k: &Known) -> Self {
        Self { family: k.name.clone(), kind: k.kind().into(), du: k.du() }
    }
}

/// Lit un paquet du tunnel ; `None` si ce n'est pas une question DNS.
pub fn query(packet: &[u8], known: &Indicators, sites: &Sites, ads: &Sites) -> Option<Query> {
    let p = parse(packet)?;
    let (port, dns) = dns_payload(&p)?;
    let (name, qtype, _) = question(dns)?;
    let start = (packet[0] & 15) as usize * 4 + 8;
    let k = known.domain(&name);
    let scam = k.is_none() && sites.contains(&name);
    let fake = if k.is_none() && !scam { crate::message::fake(&name) } else { None };
    Some(Query {
        port,
        qtype,
        start,
        end: start + dns.len(),
        // Un outil de suivi honnête peut être voulu : on prévient sans couper.
        ad: k.is_none() && !scam && fake.is_none() && ads.contains(&name),
        block: scam || fake.is_some() || k.is_some_and(|k| k.kind != Kind::Tracker),
        known: k.map(Into::into).or_else(|| scam.then(|| KnownServer { family: "Site d'arnaque".into(), kind: "arnaque".into(), du: "d'un site d'arnaque connu".into() }))
            .or_else(|| fake.map(|b| KnownServer { family: format!("{FAKE}{b}"), kind: "arnaque".into(), du: format!("d'un site qui imite {b}") })),
        name,
    })
}

fn sum(b: &[u8]) -> u32 {
    b.chunks(2).map(|c| u32::from(c[0]) << 8 | c.get(1).map_or(0, |x| u32::from(*x))).sum()
}

fn checksum(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Paquet IPv4 en retour : `body` (en-tête TCP ou UDP compris) a sa somme de
/// contrôle à zéro à la position `at`.
fn reply_ip(p: &Packet, mut body: Vec<u8>, at: usize) -> Vec<u8> {
    let c = checksum(sum(&p.src) + sum(&p.dst) + u32::from(p.protocol) + body.len() as u32 + sum(&body));
    // En UDP, zéro voudrait dire « pas de somme de contrôle ».
    let c = if c == 0 && p.protocol == UDP { 0xffff } else { c };
    body[at..at + 2].copy_from_slice(&c.to_be_bytes());
    let mut out = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, p.protocol, 0, 0];
    out[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    out.extend(p.dst);
    out.extend(p.src);
    let c = checksum(sum(&out));
    out[10..12].copy_from_slice(&c.to_be_bytes());
    out.extend(body);
    out
}

fn reply_udp(p: &Packet, dns: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + dns.len());
    b.extend(&p.payload[2..4]);
    b.extend(&p.payload[..2]);
    b.extend(((8 + dns.len()) as u16).to_be_bytes());
    b.extend([0, 0]);
    b.extend(dns);
    reply_ip(p, b, 6)
}

/// Réponse sans adresse, avec le code [`NXDOMAIN`] ou [`SERVFAIL`].
pub fn refuse(packet: &[u8], code: u8) -> Option<Vec<u8>> {
    let p = parse(packet)?;
    let (_, dns) = dns_payload(&p)?;
    Some(reply_udp(&p, &empty(dns, code, 0)?))
}

/// La question recopiée, marquée comme réponse vide.
fn empty(dns: &[u8], code: u8, flags: u8) -> Option<Vec<u8>> {
    let end = question(dns)?.2;
    let mut r = dns[..end].to_vec();
    r[2] = 0x80 | (dns[2] & 0x79) | flags;
    r[3] = 0x80 | code;
    r[6..12].fill(0);
    Some(r)
}

/// Remet à l'application la réponse d'un vrai serveur.
pub fn answer(packet: &[u8], reply: &[u8]) -> Option<Vec<u8>> {
    let p = parse(packet)?;
    let (_, dns) = dns_payload(&p)?;
    if reply.len() < 12 || reply[2] & 0x80 == 0 {
        return None;
    }
    if reply.len() > MAX_ANSWER {
        return Some(reply_udp(&p, &empty(dns, 0, 2)?));
    }
    let mut r = reply.to_vec();
    r[..2].copy_from_slice(&dns[..2]);
    Some(reply_udp(&p, &r))
}

/// Refus immédiat d'une connexion TCP au serveur DNS du tunnel (DNS chiffré,
/// que nous n'offrons pas) : sans lui, le téléphone attendrait pour rien.
pub fn reset(packet: &[u8]) -> Option<Vec<u8>> {
    let p = parse(packet)?;
    let t = p.payload;
    let flags = *t.get(13)?;
    if p.protocol != TCP || t.len() < 20 || flags & 4 != 0 {
        return None;
    }
    let mut b = Vec::with_capacity(20);
    b.extend(&t[2..4]);
    b.extend(&t[..2]);
    if flags & 16 != 0 {
        b.extend(&t[8..12]);
        b.extend([0; 4]);
        b.extend([0x50, 4]);
    } else {
        b.extend([0; 4]);
        let data = t.len().saturating_sub((t[12] >> 4) as usize * 4) as u32 + u32::from(flags & 2 != 0) + u32::from(flags & 1);
        b.extend(u32_at(t, 4)?.wrapping_add(data).to_be_bytes());
        b.extend([0x50, 0x14]);
    }
    b.extend([0; 6]);
    Some(reply_ip(&p, b, 16))
}

/* ---------- Wi-Fi ---------- */

/// Réseau utilisé. `None` : Android ne le dit pas.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Link {
    /// `wifi`, `mobile`, `autre` ou vide sans connexion.
    pub transport: String,
    /// `ouvert`, `wep` ou `protege`.
    pub security: Option<String>,
    /// Page de connexion à passer (hôtel, café).
    pub captive: bool,
    /// Relais imposé par le réseau, qui voit passer les connexions.
    pub proxy: Option<String>,
    pub user_cas: Option<u32>,
    /// Un autre VPN est actif.
    pub other_vpn: bool,
    /// Résultat du test du réseau, s'il a été fait.
    pub probe: Option<Probe>,
}

/// Essais faits sur le réseau : un réseau honnête ne change rien en chemin.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Probe {
    /// Émetteurs des certificats que le téléphone refuse, un par site essayé. Un
    /// certificat refusé pour sa seule date n'est pas là (horloge déréglée).
    pub forged: Vec<String>,
    /// Vrais sites que le réseau envoie vers une adresse privée.
    pub hijacked: Vec<String>,
    /// Une page non chiffrée est arrivée changée.
    pub altered: bool,
    /// Sites joints normalement.
    pub good: u32,
}

/// Détournement relevé par le test. Une page de connexion (hôtel, café) détourne
/// aussi tout avant l'inscription : ce n'est pas un piège.
fn hijack(l: &Link) -> Option<LinkVerdict> {
    let p = l.probe.as_ref()?;
    let v = |level, title: &str, detail: String| Some(LinkVerdict { level, title: title.into(), detail });
    let bad = !p.forged.is_empty() || !p.hijacked.is_empty() || p.altered;
    if bad && (l.captive || p.good == 0 && p.altered) {
        return v("info", "Ce réseau attend une inscription", "Il retient toutes vos connexions jusqu'à ce que vous passiez sa page d'accueil. N'y tapez jamais un mot de passe que vous utilisez ailleurs, puis refaites le test.".into());
    }
    if let Some(e) = p.forged.first() {
        let e = if e.is_empty() { String::new() } else { format!(" (faux certificat au nom de « {} »)", e.chars().take(80).collect::<String>()) };
        return v("danger", "Ce réseau ouvre vos connexions chiffrées", format!("Quelqu'un se place entre vous et les sites{e}. Quittez ce réseau tout de suite, et n'acceptez aucun avertissement de certificat. Seul un réseau d'entreprise ou d'école peut le faire en vous l'ayant dit."));
    }
    if let Some(h) = p.hijacked.first() {
        return v("danger", "Ce réseau envoie de fausses adresses", format!("Il mène {h} vers un appareil du réseau au lieu du vrai site. Quittez-le : une fausse page de banque pourrait s'afficher à la place de la vraie."));
    }
    if p.altered {
        return v("attention", "Ce réseau modifie des pages", "Une page non chiffrée est arrivée changée. Utilisez seulement des sites en « https » ici, et évitez la banque et le mobile money.".into());
    }
    None
}

#[derive(Debug, Serialize, PartialEq)]
pub struct LinkVerdict {
    /// `ok`, `info`, `attention` ou `danger`.
    pub level: &'static str,
    pub title: String,
    pub detail: String,
}

pub fn link(l: &Link) -> LinkVerdict {
    let v = |level, title: &str, detail: &str| LinkVerdict { level, title: title.into(), detail: detail.into() };
    if let Some(h) = hijack(l) {
        return h;
    }
    let proxy = l.proxy.as_deref().filter(|p| !p.is_empty());
    let wifi = l.transport == "wifi";
    let weak = wifi && matches!(l.security.as_deref(), Some("ouvert" | "wep"));
    if let Some(p) = proxy {
        let d = format!("Vos connexions passent par {p}. Si ce n'est ni vous ni votre entreprise qui l'avez réglé, retirez ce relais dans les réglages du réseau.");
        // Avec un certificat ajouté, le relais peut aussi lire les connexions chiffrées.
        return v(if l.user_cas.unwrap_or(0) > 0 || weak { "danger" } else { "attention" }, "Un relais (proxy) voit passer vos connexions", &d);
    }
    if l.transport.is_empty() {
        return v("info", "Aucune connexion", "Le téléphone n'est relié à aucun réseau.");
    }
    if weak && l.security.as_deref() == Some("wep") {
        return v("attention", "Wi-Fi mal protégé (WEP)", "Cette protection se casse en quelques minutes. Évitez la banque et le mobile money ici, et passez votre box en WPA2 ou WPA3.");
    }
    if weak {
        let d = "Ce réseau n'a pas de mot de passe : une personne proche peut voir quels sites vous visitez, ou imiter ce réseau. Pour la banque et le mobile money, préférez les données mobiles.";
        return v("attention", "Wi-Fi ouvert, sans mot de passe", d);
    }
    if l.other_vpn {
        return v("info", "Un autre VPN est actif", "Vos connexions passent par lui. Android n'accepte qu'un VPN à la fois.");
    }
    if !wifi {
        let t = if l.transport == "mobile" { "Données mobiles" } else { "Connexion par câble ou partagée" };
        return v("ok", t, if l.transport == "mobile" { "Plus sûres qu'un Wi-Fi public." } else { "" });
    }
    match l.security.as_deref() {
        Some(_) if l.captive => v("info", "Wi-Fi protégé, avec une page de connexion", "Ne donnez jamais sur cette page un mot de passe que vous utilisez ailleurs."),
        Some(_) => v("ok", "Wi-Fi protégé par un mot de passe", "Les autres personnes connectées au même réseau restent à surveiller : ne partagez pas son mot de passe avec des inconnus."),
        None => v("info", "Wi-Fi : protection inconnue", "Cette version d'Android ne dit pas si le réseau a un mot de passe. Regardez dans les réglages Wi-Fi : un cadenas doit apparaître à côté de son nom."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut d = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            d.push(l.len() as u8);
            d.extend(l.bytes());
        }
        d.push(0);
        d.extend(qtype.to_be_bytes());
        d.extend([0, 1]);
        d
    }

    fn packet(protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 111, 222, 1, 10, 111, 222, 2];
        p[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
        p.extend(body);
        p
    }

    fn udp(dns: &[u8]) -> Vec<u8> {
        let mut b = vec![0x9c, 0x40, 0, 53];
        b.extend(((8 + dns.len()) as u16).to_be_bytes());
        b.extend([0, 0]);
        b.extend(dns);
        packet(UDP, &b)
    }

    /// Sommes de contrôle justes, adresses et ports inversés.
    fn check(r: &[u8]) -> Packet<'_> {
        assert_eq!(checksum(sum(&r[..20])), 0);
        let p = parse(r).unwrap();
        assert_eq!((p.src, p.dst), ([10, 111, 222, 2], [10, 111, 222, 1]));
        assert_eq!(checksum(sum(&p.src) + sum(&p.dst) + u32::from(p.protocol) + p.payload.len() as u32 + sum(p.payload)), 0);
        p
    }

    #[test]
    fn reads_and_judges_questions() {
        let (i, s, a) = (Indicators::embedded(), Sites::embedded(), Sites::ads());
        let q = query(&udp(&dns_query("Www.Example.com", 28)), &i, &s, &a).unwrap();
        assert_eq!((q.port, q.name.as_str(), q.qtype, q.block, &q.known), (40000, "www.example.com", 28, false, &None));
        assert_eq!((q.start, q.end), (28, 28 + 33));
        let q = query(&udp(&dns_query("cp.spystealth.com", 1)), &i, &s, &a).unwrap();
        assert!(q.block);
        assert_eq!(q.known.unwrap().family, "SpyStealth");
        let q = query(&udp(&dns_query("www.mon-espace-orange.info", 1)), &i, &s, &a).unwrap();
        assert!(!q.ad);
        assert_eq!((q.block, q.known.unwrap().kind.as_str()), (true, "arnaque"));
        let q = query(&udp(&dns_query("googleads.g.doubleclick.net", 1)), &i, &s, &a).unwrap();
        assert_eq!((q.block, q.ad, q.known), (false, true, None));
    }

    #[test]
    fn broken_packets_are_ignored() {
        let (i, s, a) = (Indicators::embedded(), Sites::embedded(), Sites::ads());
        let good = udp(&dns_query("a.example", 1));
        for n in 0..good.len() {
            assert!(query(&good[..n], &i, &s, &a).is_none(), "{n}");
        }
        // Octets modifiés un à un : jamais de panique.
        for n in 0..good.len() {
            for v in [0, 1, 0x3f, 0x40, 0xc0, 0xff] {
                let mut p = good.clone();
                p[n] = v;
                let _ = (query(&p, &i, &s, &a), refuse(&p, NXDOMAIN), answer(&p, &[0x80; 40]), reset(&p));
            }
        }
        assert!(reset(&good).is_none());
    }

    #[test]
    fn answers() {
        let p = udp(&dns_query("cp.spystealth.com", 1));
        let r = refuse(&p, NXDOMAIN).unwrap();
        let k = check(&r);
        assert_eq!(k.payload[..4], [0, 53, 0x9c, 0x40]);
        let d = &k.payload[8..];
        assert_eq!((d[0], d[1], d[2] & 0x80, d[3] & 15, u16_at(d, 4), u16_at(d, 6)), (0xab, 0xcd, 0x80, 3, Some(1), Some(0)));
        // Réponse d'un vrai serveur : remise telle quelle, avec le bon numéro.
        let mut up = dns_query("cp.spystealth.com", 1);
        up[..4].copy_from_slice(&[9, 9, 0x81, 0x80]);
        up.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let r = answer(&p, &up).unwrap();
        let d = &check(&r).payload[8..];
        assert_eq!((&d[..2], &d[2..]), (&[0xab, 0xcd][..], &up[2..]));
        // Trop longue : annoncée comme tronquée.
        up.resize(9000, 0);
        let r = answer(&p, &up).unwrap();
        assert_eq!(check(&r).payload[10] & 2, 2);
        assert!(answer(&p, &[0; 5]).is_none());
    }

    #[test]
    fn encrypted_dns_is_refused_at_once() {
        let syn = |flags| {
            let mut t = vec![0x9c, 0x40, 3, 85, 0, 0, 0, 9, 0, 0, 0, 7, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0];
            t[12] = 0x50;
            packet(TCP, &t)
        };
        let r = reset(&syn(2)).unwrap();
        let k = check(&r);
        assert_eq!((u16_at(k.payload, 0), u32_at(k.payload, 8), k.payload[13]), (Some(853), Some(10), 0x14));
        assert_eq!(u32_at(check(&reset(&syn(16)).unwrap()).payload, 4), Some(7));
        assert!(reset(&syn(4)).is_none());
    }

    #[test]
    fn wifi() {
        let l = |transport: &str, security: Option<&str>| Link { transport: transport.into(), security: security.map(Into::into), ..Default::default() };
        assert_eq!(link(&l("wifi", Some("ouvert"))).level, "attention");
        assert_eq!(link(&l("wifi", Some("wep"))).level, "attention");
        assert_eq!(link(&l("wifi", Some("protege"))).level, "ok");
        assert_eq!(link(&l("wifi", None)).level, "info");
        assert_eq!(link(&l("mobile", None)).level, "ok");
        let p = |cas| link(&Link { proxy: Some("192.0.2.1:8080".into()), user_cas: Some(cas), ..l("wifi", Some("protege")) }).level;
        assert_eq!((p(0), p(1)), ("attention", "danger"));
    }

    #[test]
    fn trapped_networks() {
        let r = |captive, probe| link(&Link { transport: "wifi".into(), security: Some("protege".into()), captive, probe: Some(probe), ..Default::default() });
        let forged = || Probe { forged: vec!["Faux".into()], good: 1, ..Default::default() };
        assert_eq!(r(false, forged()).level, "danger");
        assert!(r(false, forged()).detail.contains("« Faux »"));
        assert_eq!(r(true, forged()).level, "info");
        assert_eq!(r(false, Probe { hijacked: vec!["a.com".into()], ..Default::default() }).level, "danger");
        assert_eq!(r(false, Probe { altered: true, good: 2, ..Default::default() }).level, "attention");
        assert_eq!(r(false, Probe { altered: true, forged: vec![String::new()], ..Default::default() }).level, "info");
        assert_eq!(r(false, Probe::default()).level, "ok");
    }
}

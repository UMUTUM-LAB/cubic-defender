//! Carte mondiale des menaces : où se trouvent les machines avec lesquelles
//! cet ordinateur communique, et lesquelles figurent sur des listes de blocage.
//!
//! Données : connexions actives et/ou dernière capture de paquets.
//! Rien n'est envoyé sur Internet pour construire la carte.

use crate::Osint;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Une observation d'une adresse distante.
#[derive(Debug, Clone)]
pub struct Observation {
    pub ip: IpAddr,
    /// `connexion` ou `capture`.
    pub source: &'static str,
    pub process: Option<String>,
    pub port: Option<u16>,
    pub connections: u64,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub blocklists: Vec<crate::ListHit>,
    pub sources: Vec<&'static str>,
    pub processes: Vec<String>,
    pub ports: Vec<u16>,
    pub connections: u64,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CountryStat {
    pub code: String,
    pub endpoints: u64,
    pub connections: u64,
    pub packets: u64,
    pub bytes: u64,
    /// Adresses de ce pays présentes sur une liste de blocage.
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MapAlert {
    pub severity: &'static str,
    pub ip: IpAddr,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatMap {
    pub generated: u64,
    pub home: Option<String>,
    pub countries: Vec<CountryStat>,
    pub endpoints: Vec<Endpoint>,
    pub alerts: Vec<MapAlert>,
    /// Adresses publiques dont le pays est inconnu.
    pub unknown: u64,
    /// Capture analysée (fichier), si demandé.
    pub capture_file: Option<String>,
    pub capture_error: Option<String>,
    pub connections_seen: usize,
}

/// Limite d'adresses détaillées renvoyées à l'interface.
pub const MAX_ENDPOINTS: usize = 400;

pub fn build(osint: &Osint, obs: &[Observation]) -> ThreatMap {
    let mut by_ip: HashMap<IpAddr, Endpoint> = HashMap::new();
    for o in obs {
        if !cubic_net::connections::is_public(o.ip) {
            continue;
        }
        let e = by_ip.entry(o.ip).or_insert_with(|| {
            let i = osint.lookup(o.ip);
            Endpoint {
                ip: o.ip,
                country: i.country,
                asn: i.asn,
                org: i.org,
                blocklists: i.blocklists,
                sources: Vec::new(),
                processes: Vec::new(),
                ports: Vec::new(),
                connections: 0,
                packets: 0,
                bytes: 0,
            }
        });
        if !e.sources.contains(&o.source) {
            e.sources.push(o.source);
        }
        if let Some(p) = &o.process {
            if !e.processes.contains(p) {
                e.processes.push(p.clone());
            }
        }
        if let Some(p) = o.port {
            if !e.ports.contains(&p) {
                e.ports.push(p);
            }
        }
        e.connections += o.connections;
        e.packets += o.packets;
        e.bytes += o.bytes;
    }
    let mut countries: BTreeMap<String, CountryStat> = BTreeMap::new();
    let mut unknown = 0;
    let mut alerts = Vec::new();
    for e in by_ip.values() {
        let blocked = !e.blocklists.is_empty();
        match &e.country {
            Some(c) => {
                let s = countries.entry(c.clone()).or_insert_with(|| CountryStat { code: c.clone(), ..Default::default() });
                s.endpoints += 1;
                s.connections += e.connections;
                s.packets += e.packets;
                s.bytes += e.bytes;
                s.blocked += blocked as u64;
            }
            None => unknown += 1,
        }
        if blocked {
            let lists: Vec<String> = e.blocklists.iter().map(|h| format!("{} ({})", h.list, h.meaning)).collect();
            let who = if e.processes.is_empty() { String::new() } else { format!(" par {}", e.processes.join(", ")) };
            let whr = match (&e.country, &e.org) {
                (Some(c), Some(o)) => format!(" [{c}, {o}]"),
                (Some(c), None) => format!(" [{c}]"),
                _ => String::new(),
            };
            alerts.push(MapAlert {
                severity: "élevée",
                ip: e.ip,
                text: format!("Communication{who} avec {}{whr}, listée par {}", e.ip, lists.join(", ")),
            });
        }
    }
    let mut endpoints: Vec<Endpoint> = by_ip.into_values().collect();
    for e in &mut endpoints {
        e.ports.sort_unstable();
        e.processes.sort();
    }
    endpoints.sort_by(|a, b| {
        b.blocklists.is_empty().cmp(&a.blocklists.is_empty()).reverse()
            .then((b.connections, b.bytes).cmp(&(a.connections, a.bytes)))
            .then(a.ip.cmp(&b.ip))
    });
    endpoints.truncate(MAX_ENDPOINTS);
    let mut countries: Vec<CountryStat> = countries.into_values().collect();
    countries.sort_by(|a, b| (b.blocked, b.endpoints, b.bytes).cmp(&(a.blocked, a.endpoints, a.bytes)).then(a.code.cmp(&b.code)));
    ThreatMap {
        generated: crate::now_secs(),
        home: osint.status().home.clone(),
        countries,
        endpoints,
        alerts,
        unknown,
        capture_file: None,
        capture_error: None,
        connections_seen: 0,
    }
}

/// Observations tirées des connexions actives (écoutes exclues).
pub fn from_connections(conns: &[cubic_net::connections::Connection]) -> Vec<Observation> {
    conns
        .iter()
        .filter(|c| c.state != "listen")
        .filter_map(|c| {
            Some(Observation {
                ip: c.remote_ip?,
                source: "connexion",
                process: c.process.clone(),
                port: c.remote_port,
                connections: 1,
                packets: 0,
                bytes: 0,
            })
        })
        .collect()
}

/// Observations tirées d'une analyse de capture.
pub fn from_capture(a: &cubic_net::packets::Analysis) -> Vec<Observation> {
    let mut ports: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
    for c in &a.conversations {
        ports.entry(c.a).or_default().insert(c.port);
        ports.entry(c.b).or_default().insert(c.port);
    }
    let mut out = Vec::new();
    for h in a.hosts.iter().filter(|h| h.public) {
        let ps: Vec<u16> = ports.get(&h.ip).map(|s| s.iter().copied().collect()).unwrap_or_default();
        out.push(Observation {
            ip: h.ip,
            source: "capture",
            process: None,
            port: ps.first().copied(),
            connections: 0,
            packets: h.packets,
            bytes: h.bytes_sent + h.bytes_received,
        });
        for p in ps.into_iter().skip(1) {
            out.push(Observation { ip: h.ip, source: "capture", process: None, port: Some(p), connections: 0, packets: 0, bytes: 0 });
        }
    }
    out
}

/// Capture la plus récente (.pcapng) du dossier des captures.
pub fn latest_capture(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "pcapng" || x == "pcap"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .max()
        .map(|(_, p)| p)
}

/// Options de construction de la carte.
#[derive(Debug, Clone, Default)]
pub struct MapRequest {
    pub connections: bool,
    /// Capture à inclure : `Some(None)` = la plus récente, `Some(Some(f))` = ce fichier.
    pub capture: Option<Option<PathBuf>>,
}

/// Construit la carte à partir des sources demandées.
pub fn collect(osint: &Osint, req: &MapRequest) -> ThreatMap {
    let mut obs = Vec::new();
    let mut seen = 0;
    if req.connections {
        let conns = cubic_net::connections::list();
        seen = conns.len();
        obs.extend(from_connections(&conns));
    }
    let mut capture_file = None;
    let mut capture_error = None;
    if let Some(choice) = &req.capture {
        let file = choice.clone().or_else(|| latest_capture(&cubic_net::capture::default_dir()));
        match file {
            Some(f) => {
                capture_file = Some(f.display().to_string());
                match std::fs::read(&f).map_err(|e| e.to_string()).and_then(|b| cubic_net::packets::analyze_file(&b)) {
                    Ok(a) => obs.extend(from_capture(&a)),
                    Err(e) => capture_error = Some(format!("capture illisible : {e}")),
                }
            }
            None => capture_error = Some("aucune capture enregistrée pour l'instant".into()),
        }
    }
    let mut m = build(osint, &obs);
    m.capture_file = capture_file;
    m.capture_error = capture_error;
    m.connections_seen = seen;
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_by_country_and_flags_blocklisted() {
        let dir = std::env::temp_dir().join(format!("cubic-osint-map-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(crate::CUSTOM_DIR)).unwrap();
        std::fs::write(dir.join(crate::CUSTOM_DIR).join("labo.txt"), "41.202.219.1\n").unwrap();
        let o = Osint::load(&dir);
        let ob = |ip: &str, p: Option<&str>| Observation {
            ip: ip.parse().unwrap(),
            source: "connexion",
            process: p.map(Into::into),
            port: Some(443),
            connections: 1,
            packets: 0,
            bytes: 0,
        };
        let m = build(&o, &[ob("193.51.24.1", Some("a.exe")), ob("193.51.24.2", Some("b.exe")), ob("41.202.219.1", Some("evil.exe")), ob("192.168.1.1", None)]);
        assert_eq!(m.endpoints.len(), 3, "l'adresse privée est ignorée");
        assert_eq!(m.endpoints[0].ip.to_string(), "41.202.219.1", "les adresses listées d'abord");
        assert_eq!(m.countries[0].code, "CM");
        assert_eq!(m.countries[0].blocked, 1);
        let fr = m.countries.iter().find(|c| c.code == "FR").unwrap();
        assert_eq!((fr.endpoints, fr.connections), (2, 2));
        assert_eq!(m.alerts.len(), 1);
        assert!(m.alerts[0].text.contains("evil.exe") && m.alerts[0].text.contains("labo"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

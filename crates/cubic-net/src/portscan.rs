//! Scan de ports par connexion complète (pas de paquets forgés : aucun droit
//! administrateur ni pilote requis), puis identification des services
//! ([`crate::fingerprint`]), scan UDP ([`crate::udp`]) et estimation du
//! système ([`crate::osguess`]).

use crate::fingerprint::{self, TlsInfo};
use crate::udp::{self, UdpPort};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    /// Délai de connexion par port.
    pub timeout: Duration,
    /// Connexions simultanées.
    pub workers: usize,
    /// Identifier services et versions (sinon simple bannière).
    pub versions: bool,
    /// Vérifications de sécurité sur les services ouverts ([`crate::checks`]).
    pub checks: bool,
    /// Pause entre deux sondes d'un même fil (scan discret), en millisecondes.
    pub delay_ms: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            ports: crate::services::TOP_PORTS.to_vec(),
            udp_ports: Vec::new(),
            timeout: Duration::from_millis(800),
            workers: 128,
            versions: true,
            checks: true,
            delay_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenPort {
    pub port: u16,
    /// Service : celui identifié, sinon le nom usuel du port.
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub extra: Vec<String>,
    pub tls: Option<TlsInfo>,
    /// Remarque de sécurité liée au port (service sensible).
    pub risk: Option<String>,
    /// Faiblesse constatée par la sonde.
    pub weakness: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostPorts {
    pub ip: IpAddr,
    pub open: Vec<OpenPort>,
    pub udp: Vec<UdpPort>,
    pub ttl: Option<u8>,
    pub os: Option<crate::osguess::OsGuess>,
    /// Constats des vérifications de sécurité, du plus grave au moins grave.
    pub findings: Vec<crate::checks::Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// Profil utilisé (rapide, standard, complet, discret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Différences avec le scan précédent de la même cible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<crate::history::Diff>,
    pub hosts: Vec<HostPorts>,
    pub probes: u64,
    pub seconds: f64,
    pub cancelled: bool,
}

/// Exécute `f` sur chaque élément avec `workers` fils, en s'arrêtant si `cancel`.
fn parallel<T: Sync, R: Send>(items: &[T], workers: usize, cancel: &AtomicBool, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers.clamp(1, 512).min(items.len().max(1)) {
            s.spawn(|| loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(it) = items.get(i) else { return };
                let r = f(it);
                out.lock().unwrap().push(r);
            });
        }
    });
    out.into_inner().unwrap()
}

/// Lance le scan. `progress(fait, total)` est appelé régulièrement.
pub fn scan(targets: &[IpAddr], opts: &ScanOptions, cancel: &AtomicBool, progress: impl Fn(u64, u64) + Sync) -> ScanReport {
    let start = std::time::Instant::now();
    let jobs: Vec<(IpAddr, u16)> = targets.iter().flat_map(|ip| opts.ports.iter().map(move |p| (*ip, *p))).collect();
    let udp_jobs: Vec<(IpAddr, u16)> = targets.iter().flat_map(|ip| opts.udp_ports.iter().map(move |p| (*ip, *p))).collect();
    let total = (jobs.len() + udp_jobs.len()) as u64;
    let done = AtomicU64::new(0);
    let tick = || {
        let d = done.fetch_add(1, Ordering::Relaxed) + 1;
        if d.is_multiple_of(32) || d == total {
            progress(d, total);
        }
    };

    // 1. Connexions TCP.
    let mut open: Vec<(IpAddr, u16)> = parallel(&jobs, opts.workers, cancel, |(ip, port)| {
        if opts.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(opts.delay_ms));
        }
        let ok = TcpStream::connect_timeout(&SocketAddr::new(*ip, *port), opts.timeout).is_ok();
        tick();
        ok.then_some((*ip, *port))
    })
    .into_iter()
    .flatten()
    .collect();
    open.sort();

    // 2. Identification des services ouverts.
    let mut ports: Vec<(IpAddr, OpenPort)> = parallel(&open, 32, cancel, |(ip, port)| {
        let info = if opts.versions {
            fingerprint::identify(*ip, *port, opts.timeout.max(Duration::from_millis(1500)))
        } else {
            Default::default()
        };
        (
            *ip,
            OpenPort {
                port: *port,
                service: info.protocol.clone().or_else(|| crate::services::name(*port).map(str::to_string)),
                product: info.product,
                version: info.version,
                banner: info.banner,
                extra: info.extra,
                tls: info.tls,
                risk: crate::services::risk(*port).map(str::to_string),
                weakness: info.weakness,
            },
        )
    });
    ports.sort_by_key(|(ip, p)| (*ip, p.port));

    // 3. UDP (moins de fils : les réponses « port injoignable » sont limitées en débit).
    let mut udps: Vec<(IpAddr, UdpPort)> = parallel(&udp_jobs, 16, cancel, |(ip, port)| {
        let r = udp::probe(*ip, *port, Duration::from_millis(1200));
        tick();
        (*ip, r)
    });
    udps.sort_by_key(|(ip, u)| (*ip, u.port));

    // 4. Regroupement par machine, TTL et estimation du système.
    let mut hosts: Vec<HostPorts> = Vec::new();
    for ip in targets {
        let open: Vec<OpenPort> = ports.iter().filter(|(i, _)| i == ip).map(|(_, p)| p.clone()).collect();
        let udp: Vec<UdpPort> = udps.iter().filter(|(i, _)| i == ip).map(|(_, u)| u.clone()).collect();
        if open.is_empty() && !udp.iter().any(|u| u.state == "open") {
            continue;
        }
        hosts.push(HostPorts { ip: *ip, open, udp, ttl: None, os: None, findings: Vec::new() });
    }
    let ttls: Vec<(IpAddr, Option<u8>)> = parallel(&hosts.iter().map(|h| h.ip).collect::<Vec<_>>(), 32, cancel, |ip| {
        (*ip, crate::discover::ping(*ip, 800).map(|(_, t)| t).filter(|t| *t > 0))
    });
    for h in hosts.iter_mut() {
        h.ttl = ttls.iter().find(|(ip, _)| *ip == h.ip).and_then(|(_, t)| *t);
        let tcp: Vec<u16> = h.open.iter().map(|o| o.port).collect();
        let udp_open: Vec<u16> = h.udp.iter().filter(|u| u.state == "open").map(|u| u.port).collect();
        let hints: Vec<String> = h
            .open
            .iter()
            .flat_map(|o| o.extra.iter().cloned().chain(o.product.clone()).chain(o.banner.clone()))
            .chain(h.udp.iter().filter_map(|u| u.detail.clone()))
            .collect();
        h.os = crate::osguess::guess(h.ttl, &tcp, &udp_open, &hints);
    }
    // 5. Vérifications de sécurité (en parallèle par machine).
    if opts.checks && !cancel.load(Ordering::Relaxed) {
        let now = crate::now_secs();
        let found: Vec<(IpAddr, Vec<crate::checks::Finding>)> = parallel(&hosts, 16, cancel, |h| {
            (h.ip, crate::checks::run(h.ip, &h.open, &h.udp, opts.timeout.max(Duration::from_millis(1500)), now))
        });
        for h in hosts.iter_mut() {
            if let Some((_, f)) = found.iter().find(|(ip, _)| *ip == h.ip) {
                h.findings = f.clone();
            }
        }
    }
    ScanReport { profile: None, diff: None, hosts, probes: done.load(Ordering::Relaxed), seconds: start.elapsed().as_secs_f64(), cancelled: cancel.load(Ordering::Relaxed) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn finds_open_port_and_identifies_it() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.write_all(b"SSH-2.0-OpenSSH_9.6 test\r\n");
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let opts = ScanOptions { ports: vec![port, closed_port], ..Default::default() };
        let r = scan(&["127.0.0.1".parse().unwrap()], &opts, &AtomicBool::new(false), |_, _| {});
        assert_eq!(r.probes, 2);
        assert_eq!(r.hosts.len(), 1);
        let o = &r.hosts[0].open;
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].port, port);
        assert_eq!(o[0].service.as_deref(), Some("SSH"));
        assert_eq!((o[0].product.as_deref(), o[0].version.as_deref()), (Some("OpenSSH"), Some("9.6")));
    }

    #[test]
    fn cancel_stops_early() {
        let cancel = AtomicBool::new(true);
        let opts = ScanOptions { ports: (1..=2000).collect(), ..Default::default() };
        let r = scan(&["127.0.0.1".parse().unwrap()], &opts, &cancel, |_, _| {});
        assert!(r.cancelled);
        assert_eq!(r.probes, 0);
    }
}

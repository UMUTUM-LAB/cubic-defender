//! Scan de ports TCP par connexion complète (pas de paquets forgés : aucun
//! droit administrateur ni pilote requis), avec lecture de la bannière.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub ports: Vec<u16>,
    /// Délai de connexion par port.
    pub timeout: Duration,
    /// Connexions simultanées.
    pub workers: usize,
    pub banners: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self { ports: crate::services::TOP_PORTS.to_vec(), timeout: Duration::from_millis(800), workers: 128, banners: true }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: Option<String>,
    pub banner: Option<String>,
    /// Remarque de sécurité si le port est sensible.
    pub risk: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostPorts {
    pub ip: IpAddr,
    pub open: Vec<OpenPort>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub hosts: Vec<HostPorts>,
    pub probes: u64,
    pub seconds: f64,
    pub cancelled: bool,
}

/// Lance le scan. `progress(fait, total)` est appelé régulièrement.
pub fn scan(targets: &[IpAddr], opts: &ScanOptions, cancel: &AtomicBool, progress: impl Fn(u64, u64) + Sync) -> ScanReport {
    let start = std::time::Instant::now();
    let total = (targets.len() * opts.ports.len()) as u64;
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let found: Mutex<Vec<(IpAddr, OpenPort)>> = Mutex::new(Vec::new());
    let workers = opts.workers.clamp(1, 512).min(total.max(1) as usize);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i as u64 >= total {
                    return;
                }
                let ip = targets[i / opts.ports.len()];
                let port = opts.ports[i % opts.ports.len()];
                if let Some(p) = probe(ip, port, opts) {
                    found.lock().unwrap().push((ip, p));
                }
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                if d.is_multiple_of(64) || d == total {
                    progress(d, total);
                }
            });
        }
    });
    let mut hosts: Vec<HostPorts> = Vec::new();
    let mut all = found.into_inner().unwrap();
    all.sort_by_key(|a| (a.0, a.1.port));
    for (ip, p) in all {
        match hosts.last_mut() {
            Some(h) if h.ip == ip => h.open.push(p),
            _ => hosts.push(HostPorts { ip, open: vec![p] }),
        }
    }
    ScanReport { hosts, probes: done.load(Ordering::Relaxed), seconds: start.elapsed().as_secs_f64(), cancelled: cancel.load(Ordering::Relaxed) }
}

fn probe(ip: IpAddr, port: u16, opts: &ScanOptions) -> Option<OpenPort> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), opts.timeout).ok()?;
    let banner = if opts.banners { grab_banner(&mut stream, ip, port) } else { None };
    Some(OpenPort {
        port,
        service: crate::services::name(port).map(str::to_string),
        banner,
        risk: crate::services::risk(port).map(str::to_string),
    })
}

const TLS_PORTS: &[u16] = &[443, 465, 636, 990, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443];

fn grab_banner(stream: &mut TcpStream, ip: IpAddr, port: u16) -> Option<String> {
    if TLS_PORTS.contains(&port) {
        return None;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
    let mut buf = [0u8; 512];
    // Beaucoup de services (SSH, FTP, SMTP...) parlent en premier.
    let mut n = stream.read(&mut buf).unwrap_or(0);
    if n == 0 && (crate::services::name(port) == Some("HTTP") || port >= 8000) {
        let host = match ip {
            IpAddr::V6(a) => format!("[{a}]"),
            IpAddr::V4(a) => a.to_string(),
        };
        let req = format!("HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: CubicDefender\r\n\r\n");
        if stream.write_all(req.as_bytes()).is_ok() {
            n = stream.read(&mut buf).unwrap_or(0);
        }
    }
    summarize(&buf[..n])
}

/// Garde l'essentiel d'une réponse : première ligne + en-tête `Server:`.
fn summarize(b: &[u8]) -> Option<String> {
    if b.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(b);
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?.to_string();
    let server = text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("server").then(|| v.trim().to_string())
    });
    let s = match server {
        Some(sv) if first.starts_with("HTTP/") => format!("{first} · {sv}"),
        _ => first,
    };
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(160).collect();
    (!clean.trim().is_empty()).then_some(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_open_port_and_banner() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.write_all(b"SSH-2.0-OpenSSH_9.6 test\r\n");
            }
        });
        // Un port fermé à côté.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let opts = ScanOptions { ports: vec![port, closed_port], ..Default::default() };
        let r = scan(&["127.0.0.1".parse().unwrap()], &opts, &AtomicBool::new(false), |_, _| {});
        assert_eq!(r.probes, 2);
        assert_eq!(r.hosts.len(), 1);
        assert_eq!(r.hosts[0].open.len(), 1);
        assert_eq!(r.hosts[0].open[0].port, port);
        assert_eq!(r.hosts[0].open[0].banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6 test"));
    }

    #[test]
    fn http_summary() {
        let s = summarize(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(s, "HTTP/1.1 200 OK · nginx/1.25");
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

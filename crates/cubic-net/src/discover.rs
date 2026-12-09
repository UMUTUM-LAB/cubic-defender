//! Découverte du réseau local : cartes réseau, passerelle, appareils voisins.
//!
//! Méthode : un ping (ICMP) vers chaque adresse du réseau ciblé ; même si
//! l'appareil ne répond pas au ping, Windows a dû demander son adresse MAC
//! (ARP), il apparaît donc ensuite dans la table des voisins.

use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct IfAddr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub mac: Option<String>,
    pub addrs: Vec<IfAddr>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub up: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Neighbor {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub interface: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Host {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    /// Temps de réponse au ping, si l'appareil a répondu.
    pub rtt_ms: Option<u32>,
    /// TTL de la réponse au ping (indice du système).
    pub ttl: Option<u8>,
    /// Système estimé (à partir du TTL seulement ; le scan de ports affine).
    pub os: Option<crate::osguess::OsGuess>,
    pub is_gateway: bool,
    /// Cet ordinateur.
    pub is_self: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverReport {
    pub hosts: Vec<Host>,
    pub probed: u64,
    pub seconds: f64,
    pub cancelled: bool,
    /// Adresses des appareils jamais vus auparavant.
    #[serde(default)]
    pub new_devices: Vec<String>,
    /// Différences avec la découverte précédente de la même cible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<crate::history::Diff>,
}

/// Au-delà, une adresse MAC partagée est une réponse ARP par procuration.
const PROXY_ARP_THRESHOLD: usize = 8;

/// Réseaux IPv4 des cartes actives (hors boucle locale), ex. `192.168.1.0/24`.
pub fn local_networks() -> Vec<ipnet::IpNet> {
    let mut v: Vec<ipnet::IpNet> = interfaces()
        .into_iter()
        .filter(|i| i.up)
        .flat_map(|i| i.addrs)
        .filter(|a| a.ip.is_ipv4() && !a.ip.is_loopback() && !is_link_local(a.ip))
        .filter_map(|a| ipnet::IpNet::new(a.ip, a.prefix.max(20)).ok().map(|n| n.trunc()))
        .collect();
    v.sort();
    v.dedup();
    v
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub fn fmt_mac(b: &[u8]) -> Option<String> {
    if b.is_empty() || b.iter().all(|x| *x == 0) || b.iter().all(|x| *x == 0xff) {
        return None;
    }
    Some(b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":"))
}

/// Découvre les appareils parmi `targets` (déjà vérifiées dans le périmètre).
pub fn discover(targets: &[IpAddr], cancel: &AtomicBool, progress: impl Fn(u64, u64) + Sync) -> DiscoverReport {
    let start = std::time::Instant::now();
    let total = targets.len() as u64;
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let rtts: Mutex<BTreeMap<IpAddr, (u32, u8)>> = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..64.min(targets.len().max(1)) {
            s.spawn(|| loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(ip) = targets.get(i) else { return };
                if let Some(r) = ping(*ip, 700) {
                    rtts.lock().unwrap().insert(*ip, r);
                }
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                if d.is_multiple_of(8) || d == total {
                    progress(d, total);
                }
            });
        }
    });
    let rtts = rtts.into_inner().unwrap();
    let set: std::collections::HashSet<IpAddr> = targets.iter().copied().collect();
    let ifs = interfaces();
    let gateways: Vec<IpAddr> = ifs.iter().flat_map(|i| i.gateways.clone()).collect();
    let mine: Vec<(IpAddr, Option<String>)> =
        ifs.iter().flat_map(|i| i.addrs.iter().map(|a| (a.ip, i.mac.clone()))).collect();

    let mut hosts: BTreeMap<IpAddr, Host> = BTreeMap::new();
    let mut add = |ip: IpAddr, mac: Option<String>, rtt: Option<(u32, u8)>| {
        let h = hosts.entry(ip).or_insert(Host {
            ip,
            mac: None,
            hostname: None,
            rtt_ms: None,
            ttl: None,
            os: None,
            is_gateway: gateways.contains(&ip),
            is_self: mine.iter().any(|(m, _)| *m == ip),
        });
        if mac.is_some() {
            h.mac = mac;
        }
        if let Some((r, t)) = rtt {
            h.rtt_ms = Some(r);
            if t > 0 {
                h.ttl = Some(t);
                h.os = crate::osguess::guess(Some(t), &[], &[], &[]);
            }
        }
    };
    for (ip, rtt) in &rtts {
        add(*ip, None, Some(*rtt));
    }
    for n in neighbors() {
        if set.contains(&n.ip) && n.mac.is_some() {
            add(n.ip, n.mac, None);
        }
    }
    for (ip, mac) in &mine {
        if set.contains(ip) {
            add(*ip, mac.clone(), Some((0, 0)));
        }
    }
    // Réponse ARP « par procuration » (réseaux virtuels, certains routeurs) :
    // une même adresse MAC répond pour des dizaines d'adresses. Ces entrées ne
    // prouvent pas qu'un appareil existe : on ne garde que celles qui ont
    // répondu au ping, plus la passerelle.
    let mut per_mac: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for h in hosts.values() {
        if let Some(m) = &h.mac {
            *per_mac.entry(m.clone()).or_default() += 1;
        }
    }
    hosts.retain(|_, h| {
        let shared = h.mac.as_ref().is_some_and(|m| per_mac[m] > PROXY_ARP_THRESHOLD);
        !shared || h.rtt_ms.is_some() || h.is_gateway || h.is_self
    });
    // Noms (DNS inverse / NetBIOS), en parallèle.
    let mut list: Vec<Host> = hosts.into_values().collect();
    if !cancel.load(Ordering::Relaxed) {
        std::thread::scope(|s| {
            for h in list.iter_mut() {
                s.spawn(move || h.hostname = reverse_dns(h.ip));
            }
        });
    }
    DiscoverReport { hosts: list, probed: done.load(Ordering::Relaxed), seconds: start.elapsed().as_secs_f64(), cancelled: cancel.load(Ordering::Relaxed), new_devices: Vec::new(), diff: None }
}

// ----------------------------------------------------------------- Windows --

#[cfg(windows)]
pub use win::{interfaces, neighbors, ping, reverse_dns};

#[cfg(windows)]
mod win {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::*;

    unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family {
            AF_INET => {
                let a = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(a.sin_addr.S_un.S_addr.to_ne_bytes())))
            }
            AF_INET6 => {
                let a = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }

    unsafe fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    pub fn interfaces() -> Vec<Interface> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut size: u32 = 32 * 1024;
        let mut buf: Vec<u64> = Vec::new();
        let mut ok = false;
        for _ in 0..4 {
            buf = vec![0u64; size as usize / 8 + 1];
            let r = unsafe {
                GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size)
            };
            if r == 0 {
                ok = true;
                break;
            }
            if r != ERROR_BUFFER_OVERFLOW {
                break;
            }
        }
        let mut out = Vec::new();
        if !ok {
            return out;
        }
        unsafe {
            let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !a.is_null() {
                let ad = &*a;
                if ad.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                    let mut addrs = Vec::new();
                    let mut u = ad.FirstUnicastAddress;
                    while !u.is_null() {
                        if let Some(ip) = sockaddr_ip((*u).Address.lpSockaddr) {
                            addrs.push(IfAddr { ip, prefix: (*u).OnLinkPrefixLength });
                        }
                        u = (*u).Next;
                    }
                    let mut gateways = Vec::new();
                    let mut g = ad.FirstGatewayAddress;
                    while !g.is_null() {
                        if let Some(ip) = sockaddr_ip((*g).Address.lpSockaddr) {
                            if !ip.is_unspecified() {
                                gateways.push(ip);
                            }
                        }
                        g = (*g).Next;
                    }
                    let mut dns = Vec::new();
                    let mut d = ad.FirstDnsServerAddress;
                    while !d.is_null() {
                        if let Some(ip) = sockaddr_ip((*d).Address.lpSockaddr) {
                            dns.push(ip);
                        }
                        d = (*d).Next;
                    }
                    let len = (ad.PhysicalAddressLength as usize).min(8);
                    out.push(Interface {
                        index: ad.Anonymous1.Anonymous.IfIndex,
                        name: wstr(ad.FriendlyName),
                        description: wstr(ad.Description),
                        mac: fmt_mac(&ad.PhysicalAddress[..len]),
                        addrs,
                        gateways,
                        dns,
                        up: ad.OperStatus == IfOperStatusUp,
                    });
                }
                a = ad.Next;
            }
        }
        out
    }

    pub fn neighbors() -> Vec<Neighbor> {
        let mut out = Vec::new();
        unsafe {
            let mut t: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
            if GetIpNetTable2(AF_UNSPEC, &mut t) != 0 || t.is_null() {
                return out;
            }
            let n = (*t).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), n);
            for r in rows {
                if r.State == NlnsUnreachable || r.State == NlnsIncomplete {
                    continue;
                }
                let ip = sockaddr_ip(&r.Address as *const SOCKADDR_INET as *const SOCKADDR);
                let len = (r.PhysicalAddressLength as usize).min(32);
                if let Some(ip) = ip {
                    if ip.is_multicast() || matches!(ip, IpAddr::V4(a) if a.is_broadcast() || a.octets()[3] == 255) {
                        continue;
                    }
                    out.push(Neighbor { ip, mac: fmt_mac(&r.PhysicalAddress[..len]), interface: r.InterfaceIndex });
                }
            }
            FreeMibTable(t as *const _);
        }
        out
    }

    /// Ping ICMP (IPv4) : (temps de réponse en ms, TTL). Pas besoin des droits administrateur.
    pub fn ping(ip: IpAddr, timeout_ms: u32) -> Option<(u32, u8)> {
        let IpAddr::V4(v4) = ip else { return None };
        unsafe {
            let h = IcmpCreateFile();
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let data = *b"CubicDefender-ping";
            let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + 64];
            let n = IcmpSendEcho(
                h,
                u32::from_ne_bytes(v4.octets()),
                data.as_ptr() as *const _,
                data.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr() as *mut _,
                reply.len() as u32,
                timeout_ms,
            );
            let r = if n > 0 {
                let e = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
                (e.Status == 0 && e.Address == u32::from_ne_bytes(v4.octets())).then_some((e.RoundTripTime, e.Options.Ttl))
            } else {
                None
            };
            IcmpCloseHandle(h);
            r
        }
    }

    /// Nom de l'appareil (DNS inverse, LLMNR, NetBIOS selon la configuration Windows).
    pub fn reverse_dns(ip: IpAddr) -> Option<String> {
        use std::sync::Once;
        static INIT: Once = Once::new();
        INIT.call_once(|| unsafe {
            let mut d: WSADATA = std::mem::zeroed();
            WSAStartup(0x202, &mut d);
        });
        let sa: std::net::SocketAddr = (ip, 0).into();
        let mut host = [0u16; 1025];
        let r = unsafe {
            match sa {
                std::net::SocketAddr::V4(a) => {
                    let mut s: SOCKADDR_IN = std::mem::zeroed();
                    s.sin_family = AF_INET;
                    s.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.ip().octets());
                    GetNameInfoW(&s as *const _ as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN>() as i32, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD as i32)
                }
                std::net::SocketAddr::V6(a) => {
                    let mut s: SOCKADDR_IN6 = std::mem::zeroed();
                    s.sin6_family = AF_INET6;
                    s.sin6_addr.u.Byte = a.ip().octets();
                    GetNameInfoW(&s as *const _ as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN6>() as i32, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD as i32)
                }
            }
        };
        if r != 0 {
            return None;
        }
        let n = host.iter().position(|c| *c == 0).unwrap_or(0);
        let name = String::from_utf16_lossy(&host[..n]);
        (!name.is_empty() && name != ip.to_string()).then_some(name)
    }
}

// ------------------------------------------------------- autres systèmes --

#[cfg(not(windows))]
pub fn interfaces() -> Vec<Interface> {
    Vec::new()
}

/// Linux : table ARP de /proc (utile pour les tests).
#[cfg(not(windows))]
pub fn neighbors() -> Vec<Neighbor> {
    let text = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let ip = f.first()?.parse().ok()?;
            let mac: Vec<u8> = f.get(3)?.split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
            Some(Neighbor { ip, mac: fmt_mac(&mac), interface: 0 })
        })
        .collect()
}

#[cfg(not(windows))]
pub fn ping(_ip: IpAddr, _timeout_ms: u32) -> Option<(u32, u8)> {
    None
}

#[cfg(not(windows))]
pub fn reverse_dns(_ip: IpAddr) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_format() {
        assert_eq!(fmt_mac(&[0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]).as_deref(), Some("00:1A:2B:3C:4D:5E"));
        assert_eq!(fmt_mac(&[0; 6]), None);
        assert_eq!(fmt_mac(&[0xff; 6]), None);
    }
}

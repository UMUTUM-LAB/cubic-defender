//! Traceroute : le chemin (routeurs successifs) jusqu'à une machine, par des
//! pings ICMP dont la durée de vie (TTL) augmente de 1 à chaque étape. Chaque
//! routeur qui abandonne le paquet répond « durée de vie dépassée » : on
//! apprend ainsi son adresse. IPv4 uniquement, sans droits administrateur.

use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
pub struct Hop {
    pub ttl: u8,
    /// Routeur qui a répondu (`None` : pas de réponse, « * »).
    pub ip: Option<IpAddr>,
    pub name: Option<String>,
    /// Temps de réponse des essais (ms), `None` pour un essai sans réponse.
    pub rtt_ms: Vec<Option<u32>>,
    /// Destination atteinte à cette étape.
    pub reached: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Trace {
    pub target: IpAddr,
    pub hops: Vec<Hop>,
    pub reached: bool,
    pub seconds: f64,
}

/// Réponse d'un essai : (adresse, temps, destination atteinte).
pub type Probe = Option<(IpAddr, u32, bool)>;

/// Algorithme indépendant du système (testable) : `probe(ttl)` envoie un essai.
pub fn run_with(target: IpAddr, max_hops: u8, tries: u8, mut probe: impl FnMut(u8) -> Probe, resolve: impl Fn(IpAddr) -> Option<String>) -> Trace {
    let start = std::time::Instant::now();
    let mut hops = Vec::new();
    let mut reached = false;
    let mut silent = 0;
    for ttl in 1..=max_hops.max(1) {
        let mut hop = Hop { ttl, ip: None, name: None, rtt_ms: Vec::new(), reached: false };
        for _ in 0..tries.max(1) {
            match probe(ttl) {
                Some((ip, rtt, done)) => {
                    hop.ip.get_or_insert(ip);
                    hop.rtt_ms.push(Some(rtt));
                    hop.reached |= done;
                }
                None => hop.rtt_ms.push(None),
            }
        }
        if let Some(ip) = hop.ip {
            hop.name = resolve(ip);
            silent = 0;
        } else {
            silent += 1;
        }
        reached = hop.reached;
        hops.push(hop);
        // Destination atteinte, ou 6 étapes muettes d'affilée (pare-feu) : on arrête.
        if reached || silent >= 6 {
            break;
        }
    }
    Trace { target, hops, reached, seconds: start.elapsed().as_secs_f64() }
}

#[cfg(windows)]
pub fn trace(target: IpAddr, max_hops: u8) -> Result<Trace, String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    let IpAddr::V4(v4) = target else { return Err("traceroute : IPv4 uniquement pour l'instant".into()) };
    let h = unsafe { IcmpCreateFile() };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err("ICMP indisponible".into());
    }
    let dest = u32::from_ne_bytes(v4.octets());
    let probe = |ttl: u8| -> Probe {
        let data = *b"CubicDefender-trace";
        let opt = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
        let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + 128];
        let n = unsafe { IcmpSendEcho(h, dest, data.as_ptr() as *const _, data.len() as u16, &opt, reply.as_mut_ptr() as *mut _, reply.len() as u32, 1500) };
        if n == 0 {
            return None;
        }
        let e = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
        let from = IpAddr::V4(std::net::Ipv4Addr::from(e.Address.to_ne_bytes()));
        match e.Status {
            IP_SUCCESS => Some((from, e.RoundTripTime, true)),
            IP_TTL_EXPIRED_TRANSIT => Some((from, e.RoundTripTime, false)),
            // Destination injoignable : le routeur qui le dit est la dernière étape connue.
            11002..=11005 => Some((from, e.RoundTripTime, true)),
            _ => None,
        }
    };
    let t = run_with(target, max_hops.clamp(1, 40), 2, probe, crate::discover::reverse_dns);
    unsafe { IcmpCloseHandle(h) };
    Ok(t)
}

#[cfg(not(windows))]
pub fn trace(_target: IpAddr, _max_hops: u8) -> Result<Trace, String> {
    Err("traceroute : Windows uniquement".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_at_destination_and_marks_silent_hops() {
        let target: IpAddr = "93.184.216.34".parse().unwrap();
        let routers: Vec<IpAddr> = ["192.168.1.1", "10.10.0.1"].iter().map(|s| s.parse().unwrap()).collect();
        let t = run_with(
            target,
            30,
            2,
            |ttl| match ttl {
                1 | 2 => Some((routers[ttl as usize - 1], ttl as u32 * 5, false)),
                3 => None,
                _ => Some((target, 40, true)),
            },
            |ip| (ip == routers[0]).then(|| "box".to_string()),
        );
        assert!(t.reached);
        assert_eq!(t.hops.len(), 4);
        assert_eq!(t.hops[0].name.as_deref(), Some("box"));
        assert_eq!(t.hops[2].ip, None);
        assert_eq!(t.hops[2].rtt_ms, vec![None, None]);
        assert!(t.hops[3].reached);
        let unreachable = run_with(target, 30, 1, |_| None, |_| None);
        assert!(!unreachable.reached);
        assert_eq!(unreachable.hops.len(), 6);
    }
}

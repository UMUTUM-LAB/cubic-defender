//! Relevé des observations : connexions (table TCP/UDP de Windows) et noms
//! présents dans le cache DNS de Windows (sans droits administrateur, sans
//! capture de paquets).

use crate::{ConnObs, DnsName, Observation};
use std::collections::HashMap;

/// Connexions actuelles, au format du moteur.
pub fn connections() -> Vec<ConnObs> {
    nguba_net::connections::list()
        .into_iter()
        .map(|c| ConnObs {
            exe: c.path.clone().or(c.process.clone()).unwrap_or_else(|| format!("Processus {}", c.pid)),
            name: c.process.clone().unwrap_or_else(|| format!("Processus {}", c.pid)),
            proto: c.proto.to_string(),
            local_ip: c.local_ip,
            local_port: c.local_port,
            remote: c.remote_ip,
            remote_port: c.remote_port,
            state: c.state.to_string(),
        })
        .filter(|c| !c.exe.starts_with("Processus 0"))
        .collect()
}

/// Relevés successifs : connexions à chaque appel, cache DNS une fois sur six.
#[derive(Default)]
pub struct Collector {
    tick: u64,
    /// Nom -> date de la dernière résolution relue.
    dns_seen: HashMap<String, u64>,
}

impl Collector {
    pub fn sample(&mut self, now: u64) -> Observation {
        self.tick += 1;
        let dns = if self.tick % 6 == 1 { self.dns(now) } else { Vec::new() };
        Observation { time: now, conns: connections(), dns }
    }

    fn dns(&mut self, now: u64) -> Vec<DnsName> {
        self.dns_seen.retain(|_, t| now.saturating_sub(*t) < 3600);
        // Suivi DNS par programme écrit par le service (s'il tourne).
        let map = nguba_privacy::dnsmap::DnsMap::load(&nguba_privacy::dnsmap::default_path());
        let mut out = Vec::new();
        // Noms vus par le service depuis 10 min, avec le programme demandeur
        // (y compris les noms inexistants, absents du cache de Windows).
        for (name, e) in map.names.iter().filter(|(_, e)| now.saturating_sub(e.last) < 600) {
            if self.dns_seen.get(name).is_some_and(|t| now.saturating_sub(*t) < 600) {
                continue;
            }
            self.dns_seen.insert(name.clone(), now);
            let program = e.programs.iter().max_by_key(|(_, n)| **n).map(|(p, _)| p.clone());
            out.push(DnsName { name: name.clone(), ips: e.ips.clone(), program });
            if out.len() >= 400 {
                return out;
            }
        }
        for name in dns_cache_names() {
            // Un nom déjà relu il y a moins de 10 min n'est pas relu.
            if self.dns_seen.get(&name).is_some_and(|t| now.saturating_sub(*t) < 600) {
                continue;
            }
            self.dns_seen.insert(name.clone(), now);
            let ips = dns_cached_ips(&name);
            let program = map.program_of(&name).map(str::to_string);
            out.push(DnsName { name, ips, program });
            if out.len() >= 400 {
                break;
            }
        }
        out
    }
}

#[cfg(windows)]
mod win {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::NetworkManagement::Dns::{DnsFree, DnsFreeFlat, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    struct CacheEntry {
        next: *mut CacheEntry,
        name: *mut u16,
        wtype: u16,
        data_len: u16,
        flags: u32,
    }

    type GetTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> i32;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 && n < 1024 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    /// Noms présents dans le cache DNS (fonction `DnsGetCacheDataTable` de
    /// dnsapi.dll, celle qu'utilise `ipconfig /displaydns`).
    pub fn names() -> Vec<String> {
        let mut out = Vec::new();
        // SAFETY : fonction chargée dynamiquement, liste chaînée parcourue
        // jusqu'au pointeur nul, chaque élément libéré une seule fois.
        unsafe {
            let lib = LoadLibraryW(wide("dnsapi.dll").as_ptr());
            if lib.is_null() {
                return out;
            }
            let Some(f) = GetProcAddress(lib, c"DnsGetCacheDataTable".as_ptr() as *const u8) else { return out };
            let get: GetTable = std::mem::transmute(f);
            let mut head: *mut CacheEntry = std::ptr::null_mut();
            if get(&mut head) == 0 {
                return out;
            }
            let mut cur = head;
            let mut guard = 0;
            while !cur.is_null() && guard < 20_000 {
                let e = &*cur;
                let next = e.next;
                if e.wtype == 1 || e.wtype == 28 {
                    let n = from_wide(e.name).to_ascii_lowercase();
                    if !n.is_empty() && !out.contains(&n) {
                        out.push(n);
                    }
                }
                if !e.name.is_null() {
                    DnsFree(e.name as *const _, DnsFreeFlat);
                }
                DnsFree(cur as *const _, DnsFreeFlat);
                cur = next;
                guard += 1;
            }
        }
        out
    }

    /// Adresses du cache pour un nom (aucune requête sur le réseau).
    pub fn ips(name: &str) -> Vec<IpAddr> {
        let mut out = Vec::new();
        let w = wide(name);
        for t in [1u16, 28u16] {
            // SAFETY : résultat libéré avec DnsFree(DnsFreeRecordList).
            unsafe {
                let mut res: *mut DNS_RECORDA = std::ptr::null_mut();
                if DnsQuery_W(w.as_ptr(), t, DNS_QUERY_NO_WIRE_QUERY, std::ptr::null_mut(), &mut res, std::ptr::null_mut()) != 0 || res.is_null() {
                    continue;
                }
                let mut cur = res;
                while !cur.is_null() {
                    let r = &*cur;
                    if r.wType == 1 {
                        out.push(IpAddr::V4(Ipv4Addr::from(r.Data.A.IpAddress.to_ne_bytes())));
                    } else if r.wType == 28 {
                        out.push(IpAddr::V6(Ipv6Addr::from(r.Data.AAAA.Ip6Address.IP6Byte)));
                    }
                    cur = r.pNext;
                }
                DnsFree(res as *const _, DnsFreeRecordList);
            }
        }
        out
    }
}

#[cfg(windows)]
pub fn dns_cache_names() -> Vec<String> {
    win::names()
}
#[cfg(windows)]
pub fn dns_cached_ips(name: &str) -> Vec<std::net::IpAddr> {
    win::ips(name)
}
#[cfg(not(windows))]
pub fn dns_cache_names() -> Vec<String> {
    Vec::new()
}
#[cfg(not(windows))]
pub fn dns_cached_ips(_name: &str) -> Vec<std::net::IpAddr> {
    Vec::new()
}

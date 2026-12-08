//! Connexions réseau actives de cet ordinateur, avec le programme responsable
//! (équivalent de `netstat -ano`, plus lisible).

use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
pub struct Connection {
    /// "TCP" ou "UDP".
    pub proto: &'static str,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// `established`, `listen`, `time_wait`... (UDP : `open`).
    pub state: &'static str,
    pub pid: u32,
    /// Nom de l'exécutable (ex. `chrome.exe`), si lisible.
    pub process: Option<String>,
    pub path: Option<String>,
    /// Services Windows hébergés par ce processus (ex. `Dnscache` dans svchost.exe).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Programme d'un autre compte (SYSTEM...) : chemin complet illisible sans droits administrateur.
    pub protected: bool,
    /// La machine distante est-elle sur Internet (et non sur le réseau local) ?
    pub remote_public: bool,
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast()
                || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80)
                && a.to_ipv4_mapped().map(|v| is_public(IpAddr::V4(v))).unwrap_or(true)
        }
    }
}

pub fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_received",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    }
}

#[cfg(windows)]
pub fn list() -> Vec<Connection> {
    win::list()
}

#[cfg(not(windows))]
pub fn list() -> Vec<Connection> {
    Vec::new()
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    fn port(p: u32) -> u16 {
        u16::from_be((p & 0xffff) as u16)
    }

    fn image(pid: u32) -> Option<String> {
        match pid {
            0 => return Some("Processus inactif du système".into()),
            4 => return Some("System".into()),
            _ => {}
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    /// Appelle une fonction « Get...Table » qui remplit un tampon de taille variable.
    fn table(f: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Option<Vec<u64>> {
        let mut size = 0u32;
        f(std::ptr::null_mut(), &mut size);
        for _ in 0..5 {
            size += 4096;
            let mut buf = vec![0u64; size as usize / 8 + 1];
            if f(buf.as_mut_ptr() as *mut _, &mut size) == 0 {
                return Some(buf);
            }
        }
        None
    }

    /// Nom de l'exécutable de chaque processus (sans droits particuliers).
    fn snapshot_names() -> HashMap<u32, String> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
        let mut out = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap as isize == -1 {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e);
            while ok != 0 {
                let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                out.insert(e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..n]));
                ok = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
        }
        out
    }

    /// Services Windows actifs, par processus hôte.
    fn services_by_pid() -> HashMap<u32, Vec<String>> {
        use windows_sys::Win32::System::Services::*;
        let mut out: HashMap<u32, Vec<String>> = HashMap::new();
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
            if scm.is_null() {
                return out;
            }
            let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, std::ptr::null_mut(), 0, &mut needed, &mut count, &mut resume, std::ptr::null());
            let mut buf = vec![0u64; needed as usize / 8 + 512];
            resume = 0;
            let size = (buf.len() * 8) as u32;
            if EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buf.as_mut_ptr() as *mut u8, size, &mut needed, &mut count, &mut resume, std::ptr::null()) != 0 {
                let items = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
                for s in items {
                    let pid = s.ServiceStatusProcess.dwProcessId;
                    if pid == 0 || s.lpServiceName.is_null() {
                        continue;
                    }
                    let mut n = 0;
                    while *s.lpServiceName.add(n) != 0 {
                        n += 1;
                    }
                    out.entry(pid).or_default().push(String::from_utf16_lossy(std::slice::from_raw_parts(s.lpServiceName, n)));
                }
            }
            CloseServiceHandle(scm);
        }
        out
    }

    pub fn list() -> Vec<Connection> {
        let mut out = Vec::new();
        let mut names: HashMap<u32, Option<String>> = HashMap::new();
        let snap = snapshot_names();
        let mut services = services_by_pid();
        let mut push = |out: &mut Vec<Connection>, proto, lip, lport, rip: Option<IpAddr>, rport, state, pid: u32| {
            let path = names.entry(pid).or_insert_with(|| image(pid)).clone();
            let protected = path.is_none();
            let process = path
                .as_ref()
                .map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string())
                .or_else(|| snap.get(&pid).cloned());
            let svcs = services.get_mut(&pid).map(|v| { v.sort(); v.clone() }).unwrap_or_default();
            let rip = rip.filter(|ip: &IpAddr| !ip.is_unspecified());
            out.push(Connection {
                proto,
                local_ip: lip,
                local_port: lport,
                remote_public: rip.map(is_public).unwrap_or(false),
                remote_ip: rip,
                remote_port: rip.and(rport),
                state,
                pid,
                process,
                path,
                services: svcs,
                protected,
            });
        };
        unsafe {
            if let Some(b) = table(|p, s| GetExtendedTcpTable(p, s, 1, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)) {
                let t = &*(b.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                for r in std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) {
                    push(
                        &mut out,
                        "TCP",
                        IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                        port(r.dwLocalPort),
                        Some(IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()))),
                        Some(port(r.dwRemotePort)),
                        tcp_state(r.dwState),
                        r.dwOwningPid,
                    );
                }
            }
            if let Some(b) = table(|p, s| GetExtendedTcpTable(p, s, 1, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)) {
                let t = &*(b.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                for r in std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) {
                    push(
                        &mut out,
                        "TCP",
                        IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                        port(r.dwLocalPort),
                        Some(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr))),
                        Some(port(r.dwRemotePort)),
                        tcp_state(r.dwState),
                        r.dwOwningPid,
                    );
                }
            }
            if let Some(b) = table(|p, s| GetExtendedUdpTable(p, s, 1, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)) {
                let t = &*(b.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                for r in std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) {
                    push(&mut out, "UDP", IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())), port(r.dwLocalPort), None, None, "open", r.dwOwningPid);
                }
            }
            if let Some(b) = table(|p, s| GetExtendedUdpTable(p, s, 1, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)) {
                let t = &*(b.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                for r in std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize) {
                    push(&mut out, "UDP", IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port(r.dwLocalPort), None, None, "open", r.dwOwningPid);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_or_private() {
        assert!(is_public("8.8.8.8".parse().unwrap()));
        assert!(!is_public("192.168.1.1".parse().unwrap()));
        assert!(!is_public("10.2.3.4".parse().unwrap()));
        assert!(!is_public("100.64.0.1".parse().unwrap()));
        assert!(!is_public("127.0.0.1".parse().unwrap()));
        assert!(!is_public("fe80::1".parse().unwrap()));
        assert!(is_public("2a00:1450::1".parse().unwrap()));
    }
}

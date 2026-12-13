//! Trafic réseau par programme.
//!
//! Le service écoute le fournisseur ETW Microsoft-Windows-Kernel-Network :
//! Windows y signale chaque envoi et chaque réception TCP/UDP avec le
//! processus, la taille et l'adresse distante. On cumule ces octets par
//! programme, on écrit un résumé toutes les 10 secondes dans
//! `%ProgramData%\Nguba\net-usage.json` (lu par l'interface) et on
//! lève deux alertes :
//!
//! - **premier accès à Internet** d'un programme jamais vu auparavant ;
//! - **fuite de données probable** : un programme envoie beaucoup (seuil
//!   réglable) et nettement plus qu'il ne reçoit, sur une courte période.
//!
//! Le contenu des échanges n'est jamais lu : seulement des compteurs.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;

/// Intervalle entre deux résumés.
pub const TICK_SECS: u64 = 10;
/// Points d'historique gardés par programme (10 min) et au total (1 h).
const PROGRAM_HISTORY: usize = 60;
const TOTAL_HISTORY: usize = 360;
const MAX_PROGRAMS: usize = 400;
const MAX_REMOTES: usize = 12;

/// Réglages (section `privacy` de la configuration du service).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UsageConfig {
    /// Suivi du trafic par programme activé.
    pub traffic: bool,
    /// Alerte quand un programme accède à Internet pour la première fois.
    pub new_program_alerts: bool,
    /// À la toute première mise en route, période d'apprentissage sans alerte
    /// « nouveau programme » (les programmes déjà installés).
    pub learning_secs: u64,
    /// Seuil d'envoi pour l'alerte de fuite (Mo) sur la fenêtre.
    pub exfil_threshold_mb: u64,
    /// Fenêtre glissante de l'alerte de fuite (secondes).
    pub exfil_window_secs: u64,
    /// Compte aussi le trafic local (127.0.0.1) comme « Internet » (tests).
    pub count_loopback: bool,
}

impl Default for UsageConfig {
    fn default() -> Self {
        Self { traffic: true, new_program_alerts: true, learning_secs: 600, exfil_threshold_mb: 50, exfil_window_secs: 600, count_loopback: false }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Remote {
    pub ip: String,
    pub sent: u64,
    pub recv: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Program {
    /// Chemin de l'exécutable (ou nom si le chemin est illisible).
    pub exe: String,
    pub name: String,
    /// Totaux depuis le début du suivi (tout trafic hors boucle locale).
    pub sent: u64,
    pub recv: u64,
    /// Part échangée avec Internet (hors réseau local).
    pub sent_internet: u64,
    pub recv_internet: u64,
    pub first_seen: u64,
    /// Premier échange avec Internet.
    pub first_online: Option<u64>,
    pub last_seen: u64,
    pub remotes: Vec<Remote>,
    /// Octets [envoyés, reçus] par intervalle de 10 s (10 dernières minutes).
    pub history: VecDeque<[u64; 2]>,
    /// Envoyé / reçu vers Internet par intervalle, pour la fenêtre de fuite.
    #[serde(default)]
    pub window: VecDeque<(u64, u64, u64)>,
    pub last_exfil_alert: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageFile {
    pub since: u64,
    pub updated: u64,
    pub tick_secs: u64,
    pub learning_until: u64,
    /// Total [envoyés, reçus] par intervalle (dernière heure).
    pub history: VecDeque<[u64; 2]>,
    pub programs: Vec<Program>,
}

/// Échanges observés depuis le dernier résumé, regroupés par programme et adresse.
#[derive(Debug, Default)]
pub struct Pending {
    pub flows: HashMap<(String, IpAddr), (u64, u64)>,
}

impl Pending {
    pub fn add(&mut self, exe: &str, remote: IpAddr, sent: u64, recv: u64) {
        let e = self.flows.entry((exe.to_string(), remote)).or_default();
        e.0 += sent;
        e.1 += recv;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "alert", rename_all = "snake_case")]
pub enum Alert {
    NewProgramOnline { exe: String, name: String, remote: String },
    ExfiltrationSuspected { exe: String, name: String, sent: u64, received: u64, window_secs: u64, severity: String, remotes: Vec<String> },
}

/// Logiciels de synchronisation ou de sauvegarde : envoyer beaucoup est leur métier.
const SYNC_APPS: &[&str] = &[
    "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "icloudrive.exe", "iclouddrive.exe", "megasync.exe", "nextcloud.exe",
    "owncloud.exe", "pcloud.exe", "backblaze.exe", "bztransmit.exe", "bztransmit64.exe", "syncthing.exe", "veeam.agent.exe",
    "teams.exe", "ms-teams.exe", "zoom.exe", "obs64.exe", "steam.exe", "qbittorrent.exe", "utorrent.exe", "msmpeng.exe",
];

pub fn is_internet(ip: IpAddr, count_loopback: bool) -> bool {
    if ip.is_loopback() {
        return count_loopback;
    }
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast() || o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            !(a.is_unspecified() || a.is_multicast() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80)
                && a.to_ipv4_mapped().map(|v| is_internet(IpAddr::V4(v), count_loopback)).unwrap_or(true)
        }
    }
}

pub struct Tracker {
    pub file: UsageFile,
    pub cfg: UsageConfig,
    index: HashMap<String, usize>,
}

impl Tracker {
    /// Reprend le fichier existant, ou démarre un suivi (avec apprentissage).
    pub fn load(path: &Path, cfg: UsageConfig, now: u64) -> Self {
        let file = std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<UsageFile>(&b).ok());
        let file = match file {
            Some(f) => f,
            None => UsageFile { since: now, updated: now, tick_secs: TICK_SECS, learning_until: now + cfg.learning_secs, ..Default::default() },
        };
        let mut t = Tracker { file, cfg, index: HashMap::new() };
        t.reindex();
        t
    }

    fn reindex(&mut self) {
        self.index = self.file.programs.iter().enumerate().map(|(i, p)| (p.exe.to_lowercase(), i)).collect();
    }

    pub fn learning(&self, now: u64) -> bool {
        now < self.file.learning_until
    }

    /// Intègre les échanges des 10 dernières secondes ; renvoie les alertes.
    pub fn tick(&mut self, now: u64, pending: Pending) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let mut per_prog: HashMap<String, (u64, u64, u64, u64, Option<IpAddr>)> = HashMap::new();
        let mut total = [0u64; 2];
        for ((exe, ip), (sent, recv)) in pending.flows {
            if ip.is_loopback() && !self.cfg.count_loopback {
                continue;
            }
            let internet = is_internet(ip, self.cfg.count_loopback);
            total[0] += sent;
            total[1] += recv;
            let key = exe.to_lowercase();
            let i = match self.index.get(&key) {
                Some(&i) => i,
                None => {
                    self.file.programs.push(Program { name: crate::file_name(&exe), exe: exe.clone(), first_seen: now, ..Default::default() });
                    let i = self.file.programs.len() - 1;
                    self.index.insert(key.clone(), i);
                    i
                }
            };
            let p = &mut self.file.programs[i];
            p.sent += sent;
            p.recv += recv;
            p.last_seen = now;
            let ip_s = ip.to_string();
            match p.remotes.iter_mut().find(|r| r.ip == ip_s) {
                Some(r) => {
                    r.sent += sent;
                    r.recv += recv;
                    r.last_seen = now;
                }
                None => p.remotes.push(Remote { ip: ip_s, sent, recv, last_seen: now }),
            }
            let e = per_prog.entry(key).or_default();
            e.0 += sent;
            e.1 += recv;
            if internet {
                p.sent_internet += sent;
                p.recv_internet += recv;
                e.2 += sent;
                e.3 += recv;
                if e.4.is_none() {
                    e.4 = Some(ip);
                }
            }
        }
        push_ring(&mut self.file.history, total, TOTAL_HISTORY);
        let learning = self.learning(now);
        let window = self.cfg.exfil_window_secs.max(TICK_SECS);
        let threshold = self.cfg.exfil_threshold_mb.saturating_mul(1024 * 1024).max(1);
        for p in self.file.programs.iter_mut() {
            let key = p.exe.to_lowercase();
            let (s, r, si, ri, first_ip) = per_prog.get(&key).copied().unwrap_or_default();
            if s + r > 0 || !p.history.is_empty() {
                push_ring(&mut p.history, [s, r], PROGRAM_HISTORY);
                if p.history.iter().all(|h| h[0] + h[1] == 0) {
                    p.history.clear();
                }
            }
            if si + ri > 0 {
                p.window.push_back((now, si, ri));
                if p.first_online.is_none() {
                    p.first_online = Some(now);
                    if !learning && self.cfg.new_program_alerts {
                        alerts.push(Alert::NewProgramOnline {
                            exe: p.exe.clone(),
                            name: p.name.clone(),
                            remote: first_ip.map(|i| i.to_string()).unwrap_or_default(),
                        });
                    }
                }
            }
            while p.window.front().is_some_and(|w| w.0 + window <= now) {
                p.window.pop_front();
            }
            let (ws, wr) = p.window.iter().fold((0, 0), |a, w| (a.0 + w.1, a.1 + w.2));
            let cooled = p.last_exfil_alert.is_none_or(|t| now >= t + 3600);
            if ws >= threshold && ws > 3 * wr && cooled {
                p.last_exfil_alert = Some(now);
                let sync = SYNC_APPS.contains(&p.name.to_lowercase().as_str());
                let mut remotes: Vec<&Remote> = p.remotes.iter().filter(|r| r.last_seen + window > now).collect();
                remotes.sort_by_key(|r| std::cmp::Reverse(r.sent));
                alerts.push(Alert::ExfiltrationSuspected {
                    exe: p.exe.clone(),
                    name: p.name.clone(),
                    sent: ws,
                    received: wr,
                    window_secs: window,
                    severity: if sync { "info" } else { "high" }.into(),
                    remotes: remotes.iter().take(5).map(|r| r.ip.clone()).collect(),
                });
            }
            if p.remotes.len() > MAX_REMOTES * 2 {
                p.remotes.sort_by_key(|r| std::cmp::Reverse(r.sent + r.recv));
                p.remotes.truncate(MAX_REMOTES);
            }
        }
        if self.file.programs.len() > MAX_PROGRAMS {
            self.file.programs.sort_by_key(|p| std::cmp::Reverse(p.last_seen));
            self.file.programs.truncate(MAX_PROGRAMS);
            self.reindex();
        }
        self.file.updated = now;
        alerts
    }

    /// Écrit le résumé (fichier temporaire puis renommage).
    pub fn save(&mut self, path: &Path) -> std::io::Result<()> {
        for p in self.file.programs.iter_mut() {
            p.remotes.sort_by_key(|r| std::cmp::Reverse(r.sent + r.recv));
        }
        let json = serde_json::to_vec(&self.file)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)
    }
}

fn push_ring(v: &mut VecDeque<[u64; 2]>, x: [u64; 2], max: usize) {
    v.push_back(x);
    while v.len() > max {
        v.pop_front();
    }
}

#[cfg(windows)]
pub use etw::{start, stop_session, UsageTrace};

#[cfg(windows)]
mod etw {
    use super::Pending;
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// Microsoft-Windows-Kernel-Network.
    const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
    /// Microsoft-Windows-Kernel-Process : démarrages de processus (nom de
    /// l'exécutable connu même si le programme se termine aussitôt).
    const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
    /// Microsoft-Windows-DNS-Client : requêtes DNS avec le processus demandeur.
    const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
    const SESSION: &str = "Nguba-KernelNetwork";
    /// Mots-clés IPv4 (0x10) et IPv6 (0x20).
    const KEYWORDS: u64 = 0x30;

    type Raw = HashMap<(u32, IpAddr), (u64, u64)>;

    pub struct UsageTrace {
        _trace: UserTrace,
        raw: Arc<Mutex<Raw>>,
        names: Arc<Mutex<Names>>,
        dns: Arc<Mutex<Vec<(u32, String, String)>>>,
    }

    impl UsageTrace {
        /// Requêtes DNS terminées depuis le dernier appel, avec l'exécutable demandeur.
        pub fn drain_dns(&self) -> Vec<crate::dnsmap::Query> {
            let raw = std::mem::take(&mut *self.dns.lock().unwrap());
            let mut n = self.names.lock().unwrap();
            let now = Instant::now();
            raw.into_iter()
                .map(|(pid, name, results)| {
                    let e = n.map.entry(pid).or_insert_with(|| (image_opt(pid).unwrap_or_else(|| format!("Processus {pid}")), now));
                    crate::dnsmap::Query { exe: e.0.clone(), name, ips: crate::dnsmap::parse_results(&results) }
                })
                .collect()
        }

        /// Échanges depuis le dernier appel, regroupés par exécutable. Le nom
        /// est résolu ici : l'événement de démarrage du processus (même
        /// bref) est alors presque toujours arrivé.
        pub fn drain(&self) -> Pending {
            let raw = std::mem::take(&mut *self.raw.lock().unwrap());
            let mut n = self.names.lock().unwrap();
            let now = Instant::now();
            if now.duration_since(n.last_gc).as_secs() > 120 {
                n.map.retain(|_, (_, t)| now.duration_since(*t).as_secs() < 300);
                n.last_gc = now;
            }
            let mut out = Pending::default();
            for ((pid, ip), (sent, recv)) in raw {
                let e = n.map.entry(pid).or_insert_with(|| (image_opt(pid).unwrap_or_else(|| format!("Processus {pid}")), now));
                e.1 = now;
                out.add(&e.0, ip, sent, recv);
            }
            out
        }
    }

    pub fn stop_session() {
        let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
    }

    /// Nom d'exécutable par processus, résolu à la première apparition
    /// (un programme bref, comme curl, est souvent terminé au résumé suivant).
    struct Names {
        map: HashMap<u32, (String, Instant)>,
        last_gc: Instant,
    }

    fn image_opt(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
        if pid == 4 {
            return Some("System".into());
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
                CloseHandle(h);
                if ok != 0 {
                    return Some(String::from_utf16_lossy(&buf[..len as usize]));
                }
            }
        }
        snapshot_name(pid)
    }

    fn snapshot_name(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            let mut out = None;
            while ok {
                if e.th32ProcessID == pid {
                    let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                    out = Some(String::from_utf16_lossy(&e.szExeFile[..n]));
                    break;
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            out
        }
    }

    /// Table « \Device\HarddiskVolume3 » -> « C: ».
    fn device_map() -> Vec<(String, String)> {
        use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive: Vec<u16> = format!("{}:", letter as char).encode_utf16().chain(Some(0)).collect();
            let mut buf = vec![0u16; 1024];
            let n = unsafe { QueryDosDeviceW(drive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n > 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
                out.push((String::from_utf16_lossy(&buf[..end]).to_lowercase(), format!("{}:", letter as char)));
            }
        }
        out
    }

    fn to_dos(devices: &[(String, String)], p: &str) -> String {
        let lower = p.to_lowercase();
        for (dev, drive) in devices {
            if let Some(rest) = lower.strip_prefix(dev.as_str()) {
                if rest.starts_with('\\') {
                    return format!("{drive}{}", &p[dev.len()..]);
                }
            }
        }
        p.to_string()
    }

    fn addr(p: &Parser, name: &str) -> Option<IpAddr> {
        if let Ok(a) = p.try_parse::<IpAddr>(name) {
            return Some(a);
        }
        p.try_parse::<u32>(name).ok().map(|v| IpAddr::V4(Ipv4Addr::from(v.to_ne_bytes())))
    }

    pub fn start() -> Result<UsageTrace, String> {
        stop_session();
        let own = std::process::id();
        let names = Arc::new(Mutex::new(Names { map: HashMap::new(), last_gc: Instant::now() }));
        let devices = device_map();
        let pnames = names.clone();
        let raw: Arc<Mutex<Raw>> = Arc::new(Mutex::new(HashMap::new()));
        let (craw, cnames) = (raw.clone(), names.clone());
        let proc_cb = move |record: &EventRecord, locator: &SchemaLocator| {
            if record.event_id() != 1 {
                return; // 1 = ProcessStart
            }
            let Ok(schema) = locator.event_schema(record) else { return };
            let p = Parser::create(record, &schema);
            let (Ok(pid), Ok(image)) = (p.try_parse::<u32>("ProcessID"), p.try_parse::<String>("ImageName")) else { return };
            pnames.lock().unwrap().map.insert(pid, (to_dos(&devices, &image), Instant::now()));
        };
        let cb = move |record: &EventRecord, locator: &SchemaLocator| {
            let id = record.event_id();
            let send = matches!(id, 10 | 26 | 42 | 58);
            let recv = matches!(id, 11 | 27 | 43 | 59);
            if !send && !recv {
                return;
            }
            let Ok(schema) = locator.event_schema(record) else { return };
            let p = Parser::create(record, &schema);
            let pid = p.try_parse::<u32>("PID").unwrap_or_else(|_| record.process_id());
            if pid == own || pid == 0 {
                return;
            }
            let size = p.try_parse::<u32>("size").unwrap_or(0) as u64;
            if size == 0 {
                return;
            }
            let (Some(d), s) = (addr(&p, "daddr"), addr(&p, "saddr")) else { return };
            // L'adresse distante est « daddr » ; par prudence, on préfère celle
            // qui est publique si les deux ne le sont pas toutes les deux.
            let remote = match s {
                Some(s) if super::is_internet(s, false) && !super::is_internet(d, false) => s,
                _ => d,
            };
            {
                // Nom pris tant que le processus existe encore (sinon : à la vidange).
                let mut n = cnames.lock().unwrap();
                if let std::collections::hash_map::Entry::Vacant(v) = n.map.entry(pid) {
                    if let Some(img) = image_opt(pid) {
                        v.insert((img, Instant::now()));
                    }
                }
            }
            let mut r = craw.lock().unwrap();
            let e = r.entry((pid, remote)).or_default();
            if send {
                e.0 += size;
            } else {
                e.1 += size;
            }
        };
        let dns: Arc<Mutex<Vec<(u32, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let cdns = dns.clone();
        let dnames = names.clone();
        let dns_cb = move |record: &EventRecord, locator: &SchemaLocator| {
            if record.event_id() != 3008 {
                return; // 3008 = requête terminée
            }
            let Ok(schema) = locator.event_schema(record) else { return };
            let p = Parser::create(record, &schema);
            let Ok(name) = p.try_parse::<String>("QueryName") else { return };
            if p.try_parse::<u32>("QueryStatus").unwrap_or(0) != 0 && p.try_parse::<u32>("QueryStatus").unwrap_or(0) != 9003 {
                // Échecs autres que « nom inexistant » : ignorés (les noms inexistants
                // en série sont justement un indice de nom généré par algorithme).
                return;
            }
            let pid = record.process_id();
            if pid == own || pid == 0 {
                return;
            }
            let results = p.try_parse::<String>("QueryResults").unwrap_or_default();
            {
                let mut n = dnames.lock().unwrap();
                if let std::collections::hash_map::Entry::Vacant(v) = n.map.entry(pid) {
                    if let Some(img) = image_opt(pid) {
                        v.insert((img, Instant::now()));
                    }
                }
            }
            let mut q = cdns.lock().unwrap();
            if q.len() < 20_000 {
                q.push((pid, name, results));
            }
        };
        let dns_provider = Provider::by_guid(DNS_CLIENT).any(u64::MAX).level(4).add_callback(dns_cb).build();
        let provider = Provider::by_guid(KERNEL_NETWORK).any(KEYWORDS).level(0xff).add_callback(cb).build();
        // Mot-clé 0x10 : WINEVENT_KEYWORD_PROCESS.
        let procs = Provider::by_guid(KERNEL_PROCESS).any(0x10).level(0xff).add_callback(proc_cb).build();
        let trace = UserTrace::new()
            .named(String::from(SESSION))
            .enable(provider)
            .enable(procs)
            .enable(dns_provider)
            .start_and_process()
            .map_err(|e| format!("suivi du trafic par programme indisponible : {e:?}"))?;
        Ok(UsageTrace { _trace: trace, raw, names, dns })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn counts_and_new_program_alert_after_learning() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("net-usage.json");
        let cfg = UsageConfig { learning_secs: 100, ..Default::default() };
        let mut t = Tracker::load(&f, cfg.clone(), 1000);
        assert!(t.learning(1050));
        let mut p = Pending::default();
        p.add(r"C:\Apps\old.exe", ip("140.82.112.3"), 500, 9000);
        p.add(r"C:\Apps\old.exe", ip("127.0.0.1"), 7, 7); // boucle locale ignorée
        assert!(t.tick(1010, p).is_empty(), "pas d'alerte pendant l'apprentissage");
        t.save(&f).unwrap();
        let mut t = Tracker::load(&f, cfg, 1200);
        assert!(!t.learning(1200));
        let mut p = Pending::default();
        p.add(r"C:\Apps\OLD.exe", ip("140.82.112.3"), 100, 100);
        p.add(r"C:\Apps\new.exe", ip("192.168.1.10"), 100, 100); // réseau local seulement
        assert!(t.tick(1210, p).is_empty());
        let mut p = Pending::default();
        p.add(r"C:\Apps\new.exe", ip("8.8.8.8"), 100, 100);
        let a = t.tick(1220, p);
        assert_eq!(a, vec![Alert::NewProgramOnline { exe: r"C:\Apps\new.exe".into(), name: "new.exe".into(), remote: "8.8.8.8".into() }]);
        let old = &t.file.programs[0];
        assert_eq!((old.sent, old.recv), (600, 9100));
        assert_eq!(old.remotes.len(), 1);
        let new = t.file.programs.iter().find(|p| p.name == "new.exe").unwrap();
        assert_eq!((new.sent_internet, new.sent), (100, 200));
    }

    #[test]
    fn exfiltration_alert_with_threshold_ratio_and_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("u.json");
        let cfg = UsageConfig { learning_secs: 0, exfil_threshold_mb: 1, exfil_window_secs: 60, ..Default::default() };
        let mut t = Tracker::load(&f, cfg, 0);
        let mb = 1024 * 1024;
        // Beaucoup reçu : téléchargement, pas une fuite.
        let mut p = Pending::default();
        p.add(r"C:\x\dl.exe", ip("1.1.1.1"), 2 * mb, 10 * mb);
        let a = t.tick(10, p);
        assert!(a.iter().all(|a| matches!(a, Alert::NewProgramOnline { .. })));
        // Envoi massif en deux fois.
        let mut p = Pending::default();
        p.add(r"C:\x\up.exe", ip("5.6.7.8"), mb / 2, 1000);
        t.tick(20, p);
        let mut p = Pending::default();
        p.add(r"C:\x\up.exe", ip("5.6.7.8"), mb, 1000);
        let a = t.tick(30, p);
        let ex: Vec<_> = a.iter().filter(|a| matches!(a, Alert::ExfiltrationSuspected { .. })).collect();
        assert_eq!(ex.len(), 1, "{a:?}");
        if let Alert::ExfiltrationSuspected { sent, severity, remotes, .. } = ex[0] {
            assert_eq!(*sent, mb + mb / 2);
            assert_eq!(severity, "high");
            assert_eq!(remotes, &vec!["5.6.7.8".to_string()]);
        }
        // Pas de nouvelle alerte avant une heure.
        let mut p = Pending::default();
        p.add(r"C:\x\up.exe", ip("5.6.7.8"), 3 * mb, 0);
        assert!(t.tick(40, p).is_empty());
        // Application de synchronisation : alerte d'information seulement.
        let mut p = Pending::default();
        p.add(r"C:\Users\a\OneDrive.exe", ip("13.107.42.12"), 5 * mb, 0);
        let a = t.tick(50, p);
        assert!(a.iter().any(|a| matches!(a, Alert::ExfiltrationSuspected { severity, .. } if severity == "info")), "{a:?}");
    }

    #[test]
    fn loopback_counted_only_in_test_mode() {
        assert!(!is_internet(ip("127.0.0.1"), false));
        assert!(is_internet(ip("127.0.0.1"), true));
        assert!(!is_internet(ip("10.1.2.3"), true));
        assert!(is_internet(ip("2606:4700::1111"), false));
        assert!(!is_internet(ip("fe80::1"), false));
    }
}

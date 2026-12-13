//! Suivi du trafic par programme (voir `nguba_privacy::usage`) : écoute ETW,
//! résumé toutes les 10 s dans `net-usage.json`, alertes dans le journal.

use crate::Sink;
use nguba_monitor::config::{data_dir, Config};
use nguba_monitor::{now_secs, MonitorEvent};
use nguba_privacy::usage::{self, Alert, Tracker};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub struct Traffic {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Traffic {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

pub fn usage_path() -> PathBuf {
    data_dir().join("net-usage.json")
}

pub fn start(cfg: &Config, cfg_path: Option<PathBuf>, sink: Sink) -> Option<Traffic> {
    if !cfg.privacy.traffic {
        return None;
    }
    #[cfg(windows)]
    let trace = match usage::start() {
        Ok(t) => t,
        Err(e) => {
            sink(MonitorEvent::ScanError { path: PathBuf::from("ETW Kernel-Network"), error: e });
            return None;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let path = usage_path();
    let pcfg = cfg.privacy.clone();
    let st = stop.clone();
    let thread = std::thread::Builder::new()
        .name("traffic".into())
        .spawn(move || {
            let mut tracker = Tracker::load(&path, pcfg, now_secs());
            let _ = tracker.save(&path);
            let dns_path = data_dir().join(nguba_privacy::dnsmap::FILE_NAME);
            let mut dns_map = nguba_privacy::dnsmap::DnsMap::load(&dns_path);
            let mut ticks = 0u64;
            while !st.load(Ordering::Relaxed) {
                std::thread::park_timeout(Duration::from_secs(usage::TICK_SECS));
                ticks += 1;
                // Les réglages (seuil, alertes) sont relus chaque minute.
                if ticks.is_multiple_of(6) {
                    if let Some(p) = &cfg_path {
                        tracker.cfg = Config::load_or_default(p).privacy;
                    }
                }
                #[cfg(windows)]
                let batch = trace.drain();
                #[cfg(not(windows))]
                let batch = usage::Pending::default();
                let now = now_secs();
                for a in tracker.tick(now, batch) {
                    sink(match a {
                        Alert::NewProgramOnline { exe, name, remote } => MonitorEvent::NewProgramOnline { time: now, exe, name, remote },
                        Alert::ExfiltrationSuspected { exe, name, sent, received, window_secs, severity, remotes } => {
                            MonitorEvent::ExfiltrationSuspected { time: now, exe, name, sent, received, window_secs, severity, remotes }
                        }
                    });
                }
                let _ = tracker.save(&path);
                #[cfg(windows)]
                {
                    let queries = trace.drain_dns();
                    if !queries.is_empty() || ticks.is_multiple_of(30) {
                        for q in &queries {
                            dns_map.add(q, now);
                        }
                        dns_map.prune(now, false);
                        let _ = dns_map.save(&dns_path);
                    }
                }
                #[cfg(not(windows))]
                let _ = &mut dns_map;
            }
            #[cfg(windows)]
            usage::stop_session();
        })
        .ok()?;
    Some(Traffic { stop, thread: Some(thread) })
}

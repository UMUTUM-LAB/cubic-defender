//! Analyses automatiques du service : analyse planifiée (avec rattrapage si
//! l'ordinateur était éteint) et analyse des clés USB / disques branchés.

use crate::Sink;
use nguba_engine::quarantine::Quarantine;
use nguba_engine::targets::{self, Kind};
use nguba_engine::{Engine, ScanEvent};
use nguba_monitor::config::{data_dir, Config, Schedule};
use nguba_monitor::{now_secs, MonitorEvent};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Fréquence de détection des disques branchés.
const DRIVE_POLL: Duration = Duration::from_secs(3);
/// Fréquence de relecture de la configuration et de l'échéance planifiée.
const SCHEDULE_POLL: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, Default)]
struct State {
    /// Dernière analyse planifiée (secondes Unix).
    last_run: u64,
    /// Réglage en vigueur lors de `last_run` : un nouveau réglage repart de zéro
    /// (pas d'analyse surprise juste après l'avoir changé).
    signature: String,
}

fn state_path() -> PathBuf {
    data_dir().join("schedule-state.json")
}

fn signature(s: &Schedule) -> String {
    format!("{}|{}|{}|{}|{}", s.kind, s.frequency, s.weekday, s.hour, s.minute)
}

/// Heure locale : (secondes depuis minuit, jour 1 = lundi ... 7 = dimanche).
#[cfg(windows)]
pub fn local_clock() -> (u64, u8) {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut t = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    let wd = if t.wDayOfWeek == 0 { 7 } else { t.wDayOfWeek as u8 };
    (t.wHour as u64 * 3600 + t.wMinute as u64 * 60 + t.wSecond as u64, wd)
}

#[cfg(not(windows))]
pub fn local_clock() -> (u64, u8) {
    let now = now_secs();
    // 1er janvier 1970 = jeudi (4).
    (now % 86400, (((now / 86400) + 3) % 7 + 1) as u8)
}

/// Faut-il lancer l'analyse planifiée maintenant ? Met à jour l'état si besoin.
fn schedule_due(s: &Schedule, state: &mut State, now: u64) -> bool {
    if !s.enabled || s.validate().is_err() {
        return false;
    }
    let sig = signature(s);
    if state.signature != sig {
        *state = State { last_run: now, signature: sig };
        return false;
    }
    let (secs, wd) = local_clock();
    state.last_run < s.last_slot(now, secs, wd)
}

pub struct Planner {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Planner {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

pub fn start(cfg_path: PathBuf, sink: Sink) -> Planner {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || run(cfg_path, sink, stop2));
    Planner { stop, thread: Some(thread) }
}

fn run(cfg_path: PathBuf, sink: Sink, stop: Arc<AtomicBool>) {
    let mut cfg = Config::load_or_default(&cfg_path);
    let mut known: HashSet<PathBuf> = HashSet::new();
    let _ = targets::new_drives(&mut known); // les disques déjà présents ne sont pas « branchés »
    let mut state: State = std::fs::read(state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut last_check = Instant::now();
    let mut usb_threads: Vec<JoinHandle<()>> = Vec::new();
    loop {
        std::thread::park_timeout(DRIVE_POLL);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Disques branchés.
        let fresh = targets::new_drives(&mut known);
        if cfg.usb_autoscan {
            for d in fresh {
                let (cfg, sink, stop) = (cfg.clone(), sink.clone(), stop.clone());
                usb_threads.push(std::thread::spawn(move || {
                    // Laisse Windows finir de monter le disque.
                    std::thread::sleep(Duration::from_secs(2));
                    let reason = format!("disque branché : {}", d.root.display());
                    scan(&cfg, "usb", &reason, std::slice::from_ref(&d.root), nguba_engine::default_threads(), &sink, &stop);
                }));
            }
        }
        usb_threads.retain(|t| !t.is_finished());
        // Analyse planifiée.
        if last_check.elapsed() >= SCHEDULE_POLL {
            last_check = Instant::now();
            cfg = Config::load_or_default(&cfg_path);
            let now = now_secs();
            let before = signature(&cfg.schedule) == state.signature;
            if schedule_due(&cfg.schedule, &mut state, now) {
                let kind = Kind::parse(&cfg.schedule.kind).unwrap_or(Kind::Quick);
                let t = match kind {
                    Kind::Quick => targets::quick(true),
                    Kind::Full => targets::full(),
                };
                // Priorité aux autres programmes : 2 fils seulement pour une analyse planifiée.
                scan(&cfg, kind.as_str(), "analyse planifiée", &t, 2, &sink, &stop);
                state.last_run = now_secs();
                save_state(&state);
            } else if !before {
                save_state(&state);
            }
        }
    }
    for t in usb_threads {
        let _ = t.join();
    }
}

fn save_state(s: &State) {
    if let Ok(b) = serde_json::to_vec(s) {
        let _ = std::fs::write(state_path(), b);
    }
}

/// Lance une analyse et publie ses événements (début, menaces, fin).
pub fn scan(cfg: &Config, kind: &str, reason: &str, targets: &[PathBuf], threads: usize, sink: &Sink, stop: &AtomicBool) {
    sink(MonitorEvent::ScanStarted { time: now_secs(), kind: kind.into(), reason: reason.into(), targets: targets.to_vec() });
    let start = Instant::now();
    let data = data_dir();
    let (mut scanned, mut threats, mut errors) = (0u64, 0u64, 0u64);
    match Engine::load(&data, cfg.extra_rules_dir.as_deref()) {
        Ok(mut engine) => {
            engine.set_max_file_size(cfg.max_file_size_mb.saturating_mul(1024 * 1024));
            if cfg.verdict_cache {
                engine.use_cache_file(&data.join(nguba_engine::cache::FILE_NAME));
            }
            let vault = if cfg.auto_quarantine { Quarantine::open(data.join("Quarantine")).ok() } else { None };
            let excluded = vec![data.clone()];
            engine.scan_targets(targets, &excluded, threads, stop, |ev| match ev {
                ScanEvent::Scanned(r) => {
                    scanned += 1;
                    if r.is_infected() {
                        threats += 1;
                        let held = nguba_monitor::hold_back(&r.path, &r.detections);
                        let (qid, qerr) = match &vault {
                            Some(_) if held.is_some() => (None, held),
                            Some(v) => match v.add(&r.path, &r.detections) {
                                Ok(e) => (Some(e.id), None),
                                Err(e) => (None, Some(e.to_string())),
                            },
                            None => (None, None),
                        };
                        sink(MonitorEvent::Threat {
                            time: now_secs(),
                            path: r.path,
                            sha256: r.sha256,
                            detections: r.detections,
                            quarantine_id: qid,
                            quarantine_error: qerr,
                        });
                    }
                }
                ScanEvent::Skipped { .. } => {}
                ScanEvent::Error { .. } => errors += 1,
            });
            engine.save_cache();
        }
        Err(e) => {
            errors += 1;
            sink(MonitorEvent::ScanError { path: data.join("rules"), error: e.to_string() });
        }
    }
    sink(MonitorEvent::ScanFinished {
        time: now_secs(),
        kind: kind.into(),
        reason: reason.into(),
        scanned,
        threats,
        errors,
        seconds: start.elapsed().as_secs_f64(),
        cancelled: stop.load(Ordering::Relaxed),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_schedule_does_not_fire_immediately() {
        let s = Schedule::default();
        let mut st = State::default();
        let now = 2_000_000_000;
        assert!(!schedule_due(&s, &mut st, now));
        assert_eq!(st.last_run, now);
        // Une semaine plus tard, l'échéance quotidienne est dépassée.
        assert!(schedule_due(&s, &mut st, now + 7 * 86400));
        let off = Schedule { enabled: false, ..Schedule::default() };
        assert!(!schedule_due(&off, &mut st, now + 30 * 86400));
    }
}

//! Protection « temps réel » sans pilote noyau.
//!
//! On demande à Windows de nous prévenir quand un fichier est créé ou modifié
//! dans les dossiers surveillés (API `ReadDirectoryChangesW`, via la crate
//! `notify`). On attend que le fichier ne bouge plus pendant un court délai
//! (le temps qu'un téléchargement se termine), puis on l'analyse et on le met
//! en quarantaine s'il est malveillant.
//!
//! Limite connue (corrigée en V1 par le pilote minifilter) : l'analyse a lieu
//! *après* l'écriture, donc un fichier lancé dans la milliseconde qui suit
//! peut s'exécuter avant d'être bloqué.

pub mod config;

use cubic_engine::quarantine::Quarantine;
use cubic_engine::{Detection, Engine, ScanEvent};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Ce que le moniteur signale à l'extérieur (journal, future interface...).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum MonitorEvent {
    Started { paths: Vec<PathBuf>, rules: usize },
    WatchFailed { path: PathBuf, error: String },
    Threat {
        time: u64,
        path: PathBuf,
        sha256: String,
        detections: Vec<Detection>,
        quarantine_id: Option<String>,
        quarantine_error: Option<String>,
    },
    ScanError { path: PathBuf, error: String },
    RulesUpdated { time: u64, from: u64, to: u64 },
    UpdateFailed { time: u64, error: String },
    Stopped,
}

pub struct MonitorOptions {
    /// Dossiers à surveiller (récursivement).
    pub paths: Vec<PathBuf>,
    /// Délai sans modification avant d'analyser un fichier.
    pub settle: Duration,
    /// Coffre de quarantaine ; `None` = on signale seulement.
    pub quarantine: Option<Quarantine>,
}

/// Moniteur en cours d'exécution. `stop()` (ou la destruction) l'arrête proprement.
pub struct Monitor {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Monitor {
    pub fn start(
        engine: Arc<Engine>,
        options: MonitorOptions,
        on_event: impl Fn(MonitorEvent) + Send + 'static,
    ) -> Result<Self, notify::Error> {
        let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
        let mut watcher: RecommendedWatcher = notify::recommended_watcher(tx)?;

        // Les fichiers de la quarantaine ne doivent jamais être ré-analysés.
        let ignored: Option<PathBuf> = options
            .quarantine
            .as_ref()
            .map(|q| std::fs::canonicalize(q.dir()).unwrap_or_else(|_| q.dir().to_path_buf()));

        let mut watched = Vec::new();
        for p in &options.paths {
            match watcher.watch(p, RecursiveMode::Recursive) {
                Ok(()) => watched.push(p.clone()),
                Err(e) => on_event(MonitorEvent::WatchFailed { path: p.clone(), error: e.to_string() }),
            }
        }
        on_event(MonitorEvent::Started { paths: watched, rules: engine.rule_count() });

        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let settle = options.settle;
        let vault = options.quarantine;

        let worker = std::thread::Builder::new()
            .name("cubic-monitor".into())
            .spawn(move || {
                let _watcher = watcher; // garde le watcher vivant dans ce thread
                // chemin -> (dernier changement vu, nombre d'essais ratés)
                let mut pending: HashMap<PathBuf, (Instant, u32)> = HashMap::new();
                while !stop2.load(Ordering::Relaxed) {
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(Ok(ev)) => {
                            if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                                for p in ev.paths {
                                    if ignored.as_ref().is_some_and(|q| is_inside(&p, q)) {
                                        continue;
                                    }
                                    pending.insert(p, (Instant::now(), 0));
                                }
                            }
                        }
                        Ok(Err(e)) => log::warn!("erreur de surveillance : {e}"),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }

                    let ready: Vec<PathBuf> = pending
                        .iter()
                        .filter(|(_, (t, _))| t.elapsed() >= settle)
                        .map(|(p, _)| p.clone())
                        .collect();
                    for path in ready {
                        let (_, tries) = pending.remove(&path).unwrap();
                        if !path.is_file() {
                            continue; // supprimé entre-temps, ou dossier
                        }
                        match engine.scan_file(&path) {
                            ScanEvent::Scanned(r) if r.is_infected() => {
                                let (qid, qerr) = match &vault {
                                    Some(v) => match v.add(&r.path, &r.detections) {
                                        Ok(e) => (Some(e.id), None),
                                        Err(e) => (None, Some(e.to_string())),
                                    },
                                    None => (None, None),
                                };
                                on_event(MonitorEvent::Threat {
                                    time: now_secs(),
                                    path: r.path,
                                    sha256: r.sha256,
                                    detections: r.detections,
                                    quarantine_id: qid,
                                    quarantine_error: qerr,
                                });
                            }
                            ScanEvent::Scanned(_) | ScanEvent::Skipped { .. } => {}
                            ScanEvent::Error { path, error } => {
                                // Souvent : fichier encore ouvert par le programme qui l'écrit.
                                if tries < 10 {
                                    pending.insert(path, (Instant::now(), tries + 1));
                                } else {
                                    on_event(MonitorEvent::ScanError { path, error });
                                }
                            }
                        }
                    }
                }
                on_event(MonitorEvent::Stopped);
            })
            .expect("impossible de créer le thread de surveillance");

        Ok(Self { stop, worker: Some(worker) })
    }

    /// Arrête la surveillance et attend la fin du thread.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn is_inside(path: &Path, dir: &Path) -> bool {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    p.starts_with(dir) || path.starts_with(dir)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    fn eicar() -> Vec<u8> {
        let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
        let b = "ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{a}{b}").into_bytes()
    }

    #[test]
    fn new_eicar_file_is_quarantined() {
        let work = tempfile::tempdir().unwrap();
        let watched = work.path().join("telechargements");
        fs::create_dir(&watched).unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();

        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mon = Monitor::start(
            Arc::new(Engine::new().unwrap()),
            MonitorOptions { paths: vec![watched.clone()], settle: Duration::from_millis(300), quarantine: Some(q) },
            move |e| ev2.lock().unwrap().push(e),
        )
        .unwrap();

        fs::write(watched.join("sain.txt"), b"bonjour").unwrap();
        fs::create_dir(watched.join("sous")).unwrap();
        std::thread::sleep(Duration::from_millis(200)); // laisse le temps de voir le sous-dossier
        let bad = watched.join("sous").join("eicar.com");
        fs::write(&bad, eicar()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while bad.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        mon.stop();

        assert!(!bad.exists(), "le fichier EICAR aurait dû être mis en quarantaine");
        assert!(watched.join("sain.txt").exists());
        let ev = events.lock().unwrap();
        let threats: Vec<_> = ev.iter().filter(|e| matches!(e, MonitorEvent::Threat { .. })).collect();
        assert_eq!(threats.len(), 1, "{ev:?}");
        assert!(matches!(threats[0], MonitorEvent::Threat { quarantine_id: Some(_), .. }));
        assert!(matches!(ev.last(), Some(MonitorEvent::Stopped)));
    }

    #[test]
    fn missing_folder_is_reported_not_fatal() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mon = Monitor::start(
            Arc::new(Engine::new().unwrap()),
            MonitorOptions { paths: vec![PathBuf::from("/n/existe/pas")], settle: Duration::from_millis(100), quarantine: None },
            move |e| ev2.lock().unwrap().push(e),
        )
        .unwrap();
        mon.stop();
        assert!(matches!(events.lock().unwrap()[0], MonitorEvent::WatchFailed { .. }));
    }
}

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
pub mod vault;
pub mod winevents;

pub use nguba_privacy;

use nguba_engine::quarantine::Quarantine;
use nguba_engine::{Detection, Engine, ScanEvent};
use nguba_behavior::{Analyzer, FileActivity, FileOp, Verdict};
use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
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
    /// Comportement suspect (rançongiciel probable).
    Behavior {
        time: u64,
        #[serde(flatten)]
        verdict: Verdict,
        /// Mesures prises (processus arrêté, exécutable en quarantaine...).
        actions: Vec<String>,
    },
    RulesUpdated { time: u64, from: u64, to: u64 },
    /// Base communautaire mise à jour (YARA Forge...).
    SourcesUpdated { time: u64, source: String, tag: String, kept: usize, total: usize },
    /// Début d'une analyse automatique (`kind` : quick, full, usb).
    ScanStarted { time: u64, kind: String, reason: String, targets: Vec<PathBuf> },
    /// Fin d'une analyse automatique.
    ScanFinished {
        time: u64,
        kind: String,
        reason: String,
        scanned: u64,
        threats: u64,
        errors: u64,
        seconds: f64,
        cancelled: bool,
    },
    UpdateFailed { time: u64, error: String },
    /// Un programme accède à Internet pour la première fois.
    NewProgramOnline { time: u64, exe: String, name: String, remote: String },
    /// Un programme envoie beaucoup plus qu'il ne reçoit : fuite de données probable.
    ExfiltrationSuspected {
        time: u64,
        exe: String,
        name: String,
        sent: u64,
        received: u64,
        window_secs: u64,
        /// `high` ou `info` (logiciel de synchronisation connu).
        severity: String,
        remotes: Vec<String>,
    },
    /// Autoprotection : `recovered` (le service a été arrêté anormalement puis
    /// relancé par Windows) ou `harden_failed` (protection partielle).
    /// Depuis la 0.18, après un arrêt non signalé, `kind` dit ce qui s'est passé
    /// d'après le journal de Windows : `pc_restart`, `pc_unexpected`,
    /// `service_crashed` ou `service_killed` (voir [`winevents::diagnose`]).
    SelfProtection {
        time: u64,
        kind: String,
        detail: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        /// info, attention, grave
        #[serde(skip_serializing_if = "Option::is_none")]
        severity: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cause: Option<winevents::SysEvent>,
    },
    /// Garde anti-exploit : lancement de programme suspect.
    ExploitBehavior {
        time: u64,
        pid: u32,
        image: String,
        cmdline: String,
        parent_pid: u32,
        parent_image: String,
        #[serde(flatten)]
        finding: nguba_behavior::exploit::Finding,
        actions: Vec<String>,
    },
    /// Script suspect transmis par Windows à l'AMSI (PowerShell, macro, VBScript...).
    ScriptThreat {
        time: u64,
        pid: u32,
        /// Application qui exécute le script (PowerShell, Word...).
        app: String,
        /// Programme du processus (chemin complet si connu).
        image: String,
        /// Nom du contenu (fichier du script, s'il y en a un).
        content_name: String,
        score: u32,
        reasons: Vec<String>,
        /// Règles YARA reconnues dans le script.
        rules: Vec<String>,
        excerpt: String,
        actions: Vec<String>,
    },
    /// Nouvel exécutable inconnu au score de risque élevé.
    RiskyFile {
        time: u64,
        path: PathBuf,
        sha256: String,
        score: u32,
        level: String,
        reasons: Vec<String>,
        signed: bool,
        quarantine_id: Option<String>,
    },
    /// Fichiers remis en état après l'arrêt d'un rançongiciel.
    FilesRestored {
        time: u64,
        image: Option<PathBuf>,
        restored: usize,
        failed: usize,
        set_aside: usize,
        samples: Vec<PathBuf>,
        errors: Vec<String>,
    },
    /// Première sauvegarde complète des dossiers protégés terminée.
    VaultReady { time: u64, files: usize, versions: usize, bytes: u64, seconds: f64 },
    /// Un fichier piège a été ouvert (agent d'attaque, voleur d'identifiants).
    DecoyTouched {
        time: u64,
        pid: u32,
        image: String,
        path: PathBuf,
        kind: String,
        title: String,
        explanation: String,
        /// critique (programme inconnu) ou haute
        severity: String,
        signed: Option<bool>,
        actions: Vec<String>,
    },
    /// Fichiers pièges mis en place.
    DecoysReady { time: u64, created: Vec<PathBuf>, total: usize },
    /// Essais de mots de passe en rafale (journal de sécurité de Windows).
    LogonAttack {
        time: u64,
        #[serde(flatten)]
        finding: nguba_behavior::logons::LogonFinding,
        actions: Vec<String>,
    },
    /// Changement de niveau de la posture adaptative.
    PostureChanged {
        time: u64,
        from: nguba_behavior::posture::Level,
        to: nguba_behavior::posture::Level,
        cause: String,
        /// Réactions automatiques désormais en vigueur (texte).
        measures: Vec<String>,
    },
    /// Indicateur retenu par l'apprentissage automatique (programme, adresse).
    Learned { time: u64, kind: String, value: String, reason: String },
    Stopped,
}

/// Renvoie le processus qui a écrit récemment ce fichier : (pid, exécutable).
pub type Attributor = Arc<dyn Fn(&Path) -> Option<(u32, Option<PathBuf>)> + Send + Sync>;
/// Réagit à un verdict (arrêt du processus...) et décrit les mesures prises.
pub type Responder = Arc<dyn Fn(&Verdict) -> Vec<String> + Send + Sync>;

/// Nom des fichiers-pièges déposés dans chaque dossier surveillé.
pub const CANARY_NAMES: &[&str] = &["!nguba-canary.docx", "~nguba-canary.pdf"];

/// Les événements ETW arrivent par paquets environ chaque seconde : avec une
/// attribution, on attend ce délai avant d'analyser une opération.
pub const ATTRIBUTION_DELAY: Duration = Duration::from_millis(1500);

pub struct MonitorOptions {
    /// Dossiers à surveiller (récursivement).
    pub paths: Vec<PathBuf>,
    /// Délai sans modification avant d'analyser un fichier.
    pub settle: Duration,
    /// Coffre de quarantaine ; `None` = on signale seulement.
    pub quarantine: Option<Quarantine>,
    /// Active l'analyse comportementale (anti-rançongiciel).
    pub behavior: bool,
    /// Dépose des fichiers-pièges dans les dossiers surveillés.
    pub canaries: bool,
    pub attributor: Option<Attributor>,
    pub responder: Option<Responder>,
    /// Coffre de sauvegarde des documents (protection avancée).
    pub vault: Option<Arc<Mutex<vault::Vault>>>,
    /// Score de risque des nouveaux exécutables : (seuil d'alerte, seuil de quarantaine, 0 = jamais).
    pub risk: Option<(u32, u32)>,
}

impl MonitorOptions {
    pub fn new(paths: Vec<PathBuf>, settle: Duration, quarantine: Option<Quarantine>) -> Self {
        Self { paths, settle, quarantine, behavior: true, canaries: false, attributor: None, responder: None, vault: None, risk: None }
    }
}

/// Contenu d'un fichier-piège : en-tête plausible, mais sans valeur.
fn canary_data(name: &str) -> Vec<u8> {
    let mut data: Vec<u8> = if name.ends_with(".pdf") { b"%PDF-1.4\n".to_vec() } else { b"PK\x03\x04".to_vec() };
    data.extend(std::iter::repeat_n(b"NGUBA - fichier de protection, ne pas modifier. ".as_slice(), 64).flatten());
    data
}

/// Le fichier-piège a-t-il encore son contenu d'origine ? Windows signale aussi
/// comme « modification » un simple changement d'attribut, fait par les
/// logiciels de sauvegarde ou de synchronisation.
fn canary_intact(p: &Path) -> bool {
    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| std::fs::read(p).is_ok_and(|d| d == canary_data(n)))
}

/// Raison de ne PAS mettre en quarantaine d'office un fichier détecté : il porte
/// la signature valide d'un éditeur et n'est accusé que par des règles
/// communautaires, dont NGUBA ne garantit pas la qualité. Il reste signalé.
pub fn hold_back(path: &Path, detections: &[Detection]) -> Option<String> {
    if detections.is_empty() || !detections.iter().all(Detection::is_community) {
        return None;
    }
    let s = nguba_privacy::signature::check_cached(path);
    s.is_trusted().then(|| format!("laissé en place : signature valide ({}), fausse alerte probable", s.publisher().unwrap_or("éditeur vérifié")))
}

/// Crée (si besoin) les fichiers-pièges d'un dossier et renvoie leurs chemins.
pub fn ensure_canaries(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in CANARY_NAMES {
        let p = dir.join(name);
        if !p.exists() && write_hidden(&p, &canary_data(name)).is_err() {
            continue;
        }
        out.push(norm(&p));
    }
    out
}

#[cfg(windows)]
fn write_hidden(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    std::fs::OpenOptions::new().write(true).create_new(true).attributes(FILE_ATTRIBUTE_HIDDEN).open(p)?.write_all(data)
}

#[cfg(not(windows))]
fn write_hidden(p: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(p, data)
}

/// Retire le préfixe `\\?\` que `canonicalize` ajoute sous Windows.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

/// Chemin absolu normalisé (même si le fichier n'existe plus).
pub fn norm(p: &Path) -> PathBuf {
    strip_verbatim(std::fs::canonicalize(p).unwrap_or_else(|_| {
        // Fichier supprimé ou renommé : on normalise le dossier parent.
        match (p.parent().and_then(|d| std::fs::canonicalize(d).ok()), p.file_name()) {
            (Some(d), Some(n)) => d.join(n),
            _ => p.to_path_buf(),
        }
    }))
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

        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let mut analyzer = Analyzer::new();
        if options.behavior && options.canaries {
            for p in &options.paths {
                if p.is_dir() {
                    for c in ensure_canaries(p) {
                        analyzer.add_canary(c);
                    }
                }
            }
        }
        let behavior = options.behavior;
        let attributor = options.attributor.clone();
        let responder = options.responder.clone();
        let own_pid = std::process::id();

        let mut watched = Vec::new();
        for p in &options.paths {
            match watcher.watch(p, RecursiveMode::Recursive) {
                Ok(()) => watched.push(p.clone()),
                Err(e) => on_event(MonitorEvent::WatchFailed { path: p.clone(), error: e.to_string() }),
            }
        }
        on_event(MonitorEvent::Started { paths: watched, rules: engine.rule_count() });

        let settle = options.settle;
        let vault = options.quarantine;
        let docs = options.vault.clone();
        let doc_folders: Vec<PathBuf> = docs
            .as_ref()
            .map(|v| v.lock().unwrap().cfg.effective_folders().iter().map(|p| norm(p)).collect())
            .unwrap_or_default();
        let auto_restore = docs.as_ref().is_some_and(|v| v.lock().unwrap().cfg.auto_restore);
        let risk = options.risk;
        // Messages des threads auxiliaires (première sauvegarde du coffre).
        let (side_tx, side_rx) = mpsc::channel::<MonitorEvent>();
        if let Some(v) = docs.clone() {
            let (folders, stop3) = (doc_folders.clone(), stop.clone());
            let _ = std::thread::Builder::new().name("nguba-vault".into()).spawn(move || {
                let t0 = Instant::now();
                baseline(&v, &folders, &stop3);
                if !stop3.load(Ordering::Relaxed) {
                    let st = v.lock().unwrap().stats();
                    let _ = side_tx.send(MonitorEvent::VaultReady {
                        time: now_secs(),
                        files: st.files,
                        versions: st.versions,
                        bytes: st.bytes,
                        seconds: t0.elapsed().as_secs_f64(),
                    });
                }
            });
        }

        let worker = std::thread::Builder::new()
            .name("nguba-monitor".into())
            .spawn(move || {
                let _watcher = watcher; // garde le watcher vivant dans ce thread
                // chemin -> (dernier changement vu, nombre d'essais ratés)
                let mut pending: HashMap<PathBuf, (Instant, u32)> = HashMap::new();
                let mut rename_from: Option<PathBuf> = None;
                let mut deferred: std::collections::VecDeque<(Instant, FileOp, PathBuf, Option<nguba_behavior::Probe>)> = Default::default();
                let delay = if attributor.is_some() { ATTRIBUTION_DELAY } else { Duration::ZERO };
                let mut last_prune = Instant::now();
                // Fichiers déjà analysés sains : (taille, date de modification).
                // Un fichier inchangé n'est pas ré-analysé (évite les rafales sur Temp).
                let mut clean: HashMap<PathBuf, (u64, std::time::SystemTime)> = HashMap::new();
                // Opérations récentes (5 min) pour pouvoir défaire une attaque.
                let mut recent: std::collections::VecDeque<(u64, Option<u32>, FileOp, PathBuf)> = Default::default();
                while !stop2.load(Ordering::Relaxed) {
                    while let Ok(ev) = side_rx.try_recv() {
                        on_event(ev);
                    }
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(Ok(ev)) => {
                            if behavior {
                                let ops: Vec<(FileOp, PathBuf)> = match ev.kind {
                                    EventKind::Create(_) => ev.paths.iter().map(|p| (FileOp::Create, p.clone())).collect(),
                                    EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                                        rename_from = ev.paths.first().cloned();
                                        vec![]
                                    }
                                    EventKind::Modify(ModifyKind::Name(RenameMode::To)) => match (rename_from.take(), ev.paths.first()) {
                                        (Some(from), Some(to)) => vec![(FileOp::Rename { from: norm(&from) }, to.clone())],
                                        (None, Some(to)) => vec![(FileOp::Create, to.clone())],
                                        _ => vec![],
                                    },
                                    EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if ev.paths.len() == 2 => {
                                        vec![(FileOp::Rename { from: norm(&ev.paths[0]) }, ev.paths[1].clone())]
                                    }
                                    EventKind::Modify(ModifyKind::Metadata(_)) => vec![],
                                    EventKind::Modify(_) => ev.paths.iter().map(|p| (FileOp::Write, p.clone())).collect(),
                                    EventKind::Remove(_) => ev.paths.iter().map(|p| (FileOp::Delete, p.clone())).collect(),
                                    _ => vec![],
                                };
                                for (op, path) in ops {
                                    if ignored.as_ref().is_some_and(|q| is_inside(&path, q)) {
                                        continue;
                                    }
                                    let path = norm(&path);
                                    if op == FileOp::Write && analyzer.is_canary(&path) && canary_intact(&path) {
                                        continue;
                                    }
                                    // Contenu lu tout de suite (le fichier peut être renommé ensuite).
                                    let probe = match op {
                                        FileOp::Write | FileOp::Create | FileOp::Rename { .. } if path.is_file() => nguba_behavior::probe_file(&path),
                                        _ => None,
                                    };
                                    deferred.push_back((Instant::now(), op, path, probe));
                                }
                                if last_prune.elapsed() > Duration::from_secs(60) {
                                    analyzer.prune(Instant::now());
                                    last_prune = Instant::now();
                                }
                            }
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

                    while deferred.front().is_some_and(|(t, ..)| t.elapsed() >= delay) {
                        let (at, op, path, probe) = deferred.pop_front().unwrap();
                        let who = attributor.as_ref().and_then(|f| {
                            f(&path).or_else(|| match &op { FileOp::Rename { from } => f(from), _ => None })
                        });
                        if who.as_ref().is_some_and(|(pid, _)| *pid == own_pid) {
                            continue; // nos propres opérations (quarantaine...)
                        }
                        let pid = who.as_ref().map(|(p, _)| *p);
                        if docs.is_some() {
                            let t = now_secs();
                            while recent.front().is_some_and(|(s, ..)| s + 300 < t) || recent.len() > 200_000 {
                                recent.pop_front();
                            }
                            // Heure réelle de l'opération (l'attribution la retarde).
                            let real = t.saturating_sub(at.elapsed().as_secs());
                            recent.push_back((real, pid, op.clone(), path.clone()));
                        }
                        let act = FileActivity {
                            pid,
                            image: who.and_then(|(_, i)| i),
                            op,
                            path,
                            at,
                        };
                        if let Some(verdict) = analyzer.observe(act, probe) {
                            let actions = match (&responder, verdict.level) {
                                (Some(r), nguba_behavior::Level::Block) => r(&verdict),
                                _ => vec![],
                            };
                            let killed = match verdict.actor {
                                nguba_behavior::Actor::Process { pid } => actions.iter().any(|a| a == &killed_action(pid)),
                                _ => false,
                            };
                            let undo = (auto_restore && killed && verdict.level == nguba_behavior::Level::Block).then(|| {
                                let nguba_behavior::Actor::Process { pid } = verdict.actor else { unreachable!() };
                                let mine: Vec<&(u64, Option<u32>, FileOp, PathBuf)> = recent.iter().filter(|(_, p, ..)| *p == Some(pid)).collect();
                                let since = mine.iter().map(|(s, ..)| *s).min().unwrap_or_else(now_secs);
                                let touched: Vec<vault::Touched> = mine.iter().map(|(_, _, op, path)| vault::Touched { op: op.clone(), path: path.clone() }).collect();
                                (verdict.image.clone(), since, touched)
                            });
                            on_event(MonitorEvent::Behavior { time: now_secs(), verdict, actions });
                            if let (Some((image, since, touched)), Some(v)) = (undo, &docs) {
                                let rep = vault::undo_attack(&v.lock().unwrap(), &touched, since);
                                for p in &rep.restored {
                                    clean.remove(p);
                                }
                                on_event(MonitorEvent::FilesRestored {
                                    time: now_secs(),
                                    image,
                                    restored: rep.restored.len(),
                                    failed: rep.failed.len(),
                                    set_aside: rep.set_aside.len(),
                                    samples: rep.restored.iter().take(10).cloned().collect(),
                                    errors: rep.failed.iter().take(10).map(|(p, e)| format!("{} : {e}", p.display())).collect(),
                                });
                            }
                        }
                    }

                    let ready: Vec<PathBuf> = pending
                        .iter()
                        .filter(|(_, (t, _))| t.elapsed() >= settle)
                        .map(|(p, _)| p.clone())
                        .collect();
                    for path in ready {
                        let (_, tries) = pending.remove(&path).unwrap();
                        let Ok(meta) = std::fs::metadata(&path) else { continue };
                        if !meta.is_file() {
                            continue; // supprimé entre-temps, ou dossier
                        }
                        let stamp = meta.modified().ok().map(|m| (meta.len(), m));
                        if stamp.is_some() && clean.get(&path) == stamp.as_ref() {
                            continue;
                        }
                        match engine.scan_file(&path) {
                            ScanEvent::Scanned(r) if r.is_infected() => {
                                let held = hold_back(&r.path, &r.detections);
                                let (qid, qerr) = match &vault {
                                    Some(_) if held.is_some() => (None, held),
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
                            ScanEvent::Scanned(r) => {
                                let path = r.path;
                                // Coffre : nouvelle version saine d'un document protégé.
                                if let Some(v) = &docs {
                                    let mut v = v.lock().unwrap();
                                    if v.should_protect(&path, &doc_folders) {
                                        let _ = v.backup(&path);
                                    }
                                }
                                // Score de risque d'un nouvel exécutable.
                                if let Some((alert, quar)) = risk {
                                    if is_exe_name(&path) {
                                        if let Some(rr) = nguba_engine::risk::assess_file(&path) {
                                            if rr.score >= alert && !engine.is_allowed(&rr.sha256) {
                                                let qid = if quar > 0 && rr.score >= quar {
                                                    vault.as_ref().and_then(|q| {
                                                        let det = Detection {
                                                            rule: "Heuristique.ScoreDeRisque".into(),
                                                            namespace: "risk".into(),
                                                            description: Some(format!("score {} / 100", rr.score)),
                                                            author: None,
                                                        };
                                                        q.add(&path, &[det]).ok().map(|e| e.id)
                                                    })
                                                } else {
                                                    None
                                                };
                                                on_event(MonitorEvent::RiskyFile {
                                                    time: now_secs(),
                                                    path: path.clone(),
                                                    sha256: rr.sha256.clone(),
                                                    score: rr.score,
                                                    level: rr.level.to_string(),
                                                    reasons: rr.reasons.iter().filter(|r| r.points > 0).map(|r| r.text.clone()).collect(),
                                                    signed: rr.signed,
                                                    quarantine_id: qid,
                                                });
                                            }
                                        }
                                    }
                                }
                                if let Some(st) = stamp {
                                    if clean.len() > 50_000 {
                                        clean.clear();
                                    }
                                    clean.insert(path, st);
                                }
                            }
                            ScanEvent::Skipped { .. } => {
                                if let Some(st) = stamp {
                                    if clean.len() > 50_000 {
                                        clean.clear();
                                    }
                                    clean.insert(path, st);
                                }
                            }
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

/// Texte d'action produit par le répondeur quand il a arrêté le processus.
pub fn killed_action(pid: u32) -> String {
    format!("processus {pid} arrêté")
}

fn is_exe_name(p: &Path) -> bool {
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "exe" | "scr" | "com" | "pif" | "cpl")
}

/// Première sauvegarde : parcourt les dossiers protégés, doucement.
fn baseline(v: &Mutex<vault::Vault>, folders: &[PathBuf], stop: &AtomicBool) {
    let mut stack: Vec<PathBuf> = folders.to_vec();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_symlink() {
                continue; // jonctions (« Ma musique »...) : évite les boucles
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            {
                let mut g = v.lock().unwrap();
                if !g.should_protect(&p, folders) {
                    continue;
                }
                let _ = g.backup(&p);
            }
            // Ménage les disques : ~1 ms par fichier + 4 ms par Mo.
            std::thread::sleep(Duration::from_millis(1 + size / (256 * 1024)));
        }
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
            MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), Some(q)),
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
    fn ransomware_like_activity_is_detected() {
        let work = tempfile::tempdir().unwrap();
        let watched = work.path().join("docs");
        fs::create_dir(&watched).unwrap();
        for i in 0..40 {
            fs::write(watched.join(format!("doc{i}.txt")), "Bonjour, ceci est un document normal. ".repeat(50)).unwrap();
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), None);
        opts.canaries = true;
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        assert!(watched.join(CANARY_NAMES[0]).exists());
        std::thread::sleep(Duration::from_millis(300));

        // « Chiffre » les fichiers : contenu pseudo-aléatoire puis renommage en .locked.
        let mut x: u32 = 12345;
        for i in 0..40 {
            let p = watched.join(format!("doc{i}.txt"));
            let data: Vec<u8> = (0..2000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            fs::write(&p, data).unwrap();
            fs::rename(&p, watched.join(format!("doc{i}.txt.locked"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let found = loop {
            let ev = events.lock().unwrap();
            if let Some(v) = ev.iter().find_map(|e| match e { MonitorEvent::Behavior { verdict, .. } if verdict.level == nguba_behavior::Level::Block => Some(verdict.clone()), _ => None }) {
                break Some(v);
            }
            drop(ev);
            if Instant::now() > deadline { break None; }
            std::thread::sleep(Duration::from_millis(100));
        };
        mon.stop();
        let v = found.expect("comportement de rançongiciel non détecté");
        assert!(v.score >= nguba_behavior::BLOCK_SCORE, "{v:?}");
    }

    #[test]
    fn ransomware_is_stopped_and_files_restored_from_vault() {
        let work = tempfile::tempdir().unwrap();
        let watched = norm(&work.path().join("Documents"));
        fs::create_dir(&watched).unwrap();
        let originals: Vec<String> = (0..30).map(|i| format!("Document {i} : contenu important. ").repeat(40)).collect();
        for (i, t) in originals.iter().enumerate() {
            fs::write(watched.join(format!("doc{i}.txt")), t).unwrap();
        }
        let cfg = vault::VaultConfig { folders: vec![watched.clone()], ..Default::default() };
        let v = Arc::new(Mutex::new(vault::Vault::open(&work.path().join("data"), cfg).unwrap()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), None);
        opts.vault = Some(v.clone());
        // Tout est attribué au « processus » 4242, que le répondeur « arrête ».
        opts.attributor = Some(Arc::new(|_p: &Path| Some((4242, Some(PathBuf::from("C:/x/evil.exe"))))));
        opts.responder = Some(Arc::new(|_v: &Verdict| vec![killed_action(4242)]));
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        // Attend la première sauvegarde.
        let deadline = Instant::now() + Duration::from_secs(20);
        while !events.lock().unwrap().iter().any(|e| matches!(e, MonitorEvent::VaultReady { .. })) {
            assert!(Instant::now() < deadline, "première sauvegarde trop longue");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(v.lock().unwrap().stats().files, 30);
        std::thread::sleep(Duration::from_millis(1100)); // versions datées d'avant l'attaque

        let mut x: u32 = 777;
        for i in 0..30 {
            let p = watched.join(format!("doc{i}.txt"));
            let data: Vec<u8> = (0..2000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            fs::write(&p, data).unwrap();
            fs::rename(&p, watched.join(format!("doc{i}.txt.locked"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let restored = loop {
            if let Some(r) = events.lock().unwrap().iter().find_map(|e| match e { MonitorEvent::FilesRestored { restored, .. } => Some(*restored), _ => None }) {
                break Some(r);
            }
            if Instant::now() > deadline { break None; }
            std::thread::sleep(Duration::from_millis(100));
        };
        // Laisse le temps à la fin de l'attaque d'être vue (les derniers fichiers).
        std::thread::sleep(Duration::from_millis(500));
        mon.stop();
        let restored = restored.expect("aucune restauration");
        assert!(restored >= 1, "{restored}");
        // Tous les fichiers touchés avant le blocage sont revenus ; les copies chiffrées sont mises de côté.
        let back = (0..30).filter(|i| fs::read_to_string(watched.join(format!("doc{i}.txt"))).ok().as_deref() == Some(originals[*i].as_str())).count();
        assert_eq!(back, restored, "fichiers restaurés = fichiers revenus intacts");
        // Aucun fichier perdu : chacun est soit revenu intact, soit encore sous sa forme
        // chiffrée. Les deux peuvent coexister ici : l'« attaque » est jouée par le test
        // lui-même, qui ne peut pas être arrêté et peut renommer un fichier pendant sa
        // restauration (un vrai rançongiciel est tué avant).
        let lost: Vec<usize> = (0..30)
            .filter(|i| {
                let ok = fs::read_to_string(watched.join(format!("doc{i}.txt"))).ok().as_deref() == Some(originals[*i].as_str());
                !ok && !watched.join(format!("doc{i}.txt.locked")).exists()
            })
            .collect();
        assert!(lost.is_empty(), "fichiers perdus : {lost:?}");
    }

    #[test]
    fn missing_folder_is_reported_not_fatal() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mon = Monitor::start(
            Arc::new(Engine::new().unwrap()),
            MonitorOptions::new(vec![PathBuf::from("/n/existe/pas")], Duration::from_millis(100), None),
            move |e| ev2.lock().unwrap().push(e),
        )
        .unwrap();
        mon.stop();
        assert!(matches!(events.lock().unwrap()[0], MonitorEvent::WatchFailed { .. }));
    }
}

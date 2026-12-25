//! NGUBA pour Android : le même moteur que sur ordinateur (règles YARA signées,
//! modèles d'apprentissage pour les programmes Windows, quarantaine), plus
//! l'analyse des applications Android.
//!
//! [`Core`] contient toute la logique et se teste sur ordinateur ; [`jni_api`]
//! n'est qu'une fine couche de conversion pour l'application.

pub mod apk;
pub mod app;
pub mod bank;
pub mod behavior;
pub mod calls;
pub mod device;
pub mod guard;
pub mod indicators;
#[cfg(target_os = "android")]
mod jni_api;
pub mod journal;
pub mod manifest;
pub mod message;
pub mod network;
pub mod own;
pub mod passwords;
pub mod qr;
pub mod release;
pub mod sites;
pub mod sms;
pub mod vault;
pub mod wiretap;

use app::{AppReport, Context};
use indicators::Indicators;
use sites::Sites;
use nguba_engine::quarantine::{Quarantine, QuarantineEntry};
use nguba_engine::cache::{self, VerdictCache};
use nguba_engine::{bundle, risk, Detection, Engine, ScanEvent};
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};

#[cfg(target_pointer_width = "64")]
const MAX_FILE: u64 = 100 << 20;
#[cfg(not(target_pointer_width = "64"))]
const MAX_FILE: u64 = 32 << 20;

struct Loaded {
    engine: Engine,
    indicators: Indicators,
    sites: Sites,
    ads: Sites,
    /// Fichiers sains déjà vus avec ces signatures.
    seen: VerdictCache,
}

pub struct Core {
    data_dir: PathBuf,
    loaded: RwLock<Arc<Loaded>>,
    cancel: AtomicBool,
    seen: AtomicU32,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub rules: usize,
    pub rules_version: u64,
    /// Familles d'applications malveillantes et d'espions connues.
    pub families: usize,
    pub families_version: u64,
    /// Sites d'arnaque connus.
    pub sites: usize,
    pub sites_version: u64,
    /// Serveurs de publicité et de suivi connus.
    pub ads: usize,
    /// Change quand il faut réanalyser (règles ou familles différentes).
    pub fingerprint: String,
}

/// Menace trouvée dans un fichier ordinaire.
#[derive(Debug, Serialize)]
pub struct FileFinding {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub level: &'static str,
    pub title: String,
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<AppReport>,
}

#[derive(Debug, Default, Serialize)]
pub struct FolderReport {
    pub files: u32,
    /// Fichiers inchangés depuis une analyse saine : pas relus.
    pub unchanged: u32,
    pub errors: u32,
    pub cancelled: bool,
    pub findings: Vec<FileFinding>,
}

fn fingerprint(e: &Engine, i: &Indicators) -> String {
    format!("{}-{}-{}", env!("CARGO_PKG_VERSION"), e.fingerprint(), i.version)
}

/// Au-delà, un seul fichier est lu à la fois : la mémoire d'un téléphone est comptée.
const HEAVY: u64 = 8 << 20;

/// Identité d'un fichier dont le verdict peut être gardé ; `None` sur une clé USB
/// ou une carte, dont les dates peuvent être écrites ailleurs.
fn keepable(path: &Path) -> Option<cache::Identity> {
    let removable = path.starts_with("/storage") && !path.starts_with("/storage/emulated") || path.starts_with("/mnt");
    let mut id = cache::identity(path).filter(|_| !removable)?;
    // Android renumérote les fichiers à chaque démarrage ; la date de changement suffit.
    id.file_id = 0;
    Some(id)
}

impl Core {
    pub fn open(data_dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        Ok(Self {
            data_dir: data_dir.into(),
            loaded: RwLock::new(Arc::new(Self::load(data_dir)?)),
            cancel: AtomicBool::new(false),
            seen: AtomicU32::new(0),
        })
    }

    fn load(data_dir: &Path) -> io::Result<Loaded> {
        // Le dossier de l'application est privé : le cache de règles compilées y est sûr.
        let mut engine = Engine::load_cached(data_dir, &data_dir.join("rules.cache")).map_err(io::Error::other)?;
        engine.set_max_file_size(MAX_FILE);
        let indicators = Indicators::load(data_dir);
        let seen = VerdictCache::open(&data_dir.join("fichiers.cache"), &fingerprint(&engine, &indicators));
        Ok(Loaded { engine, indicators, sites: Sites::load(data_dir), ads: Sites::ads(), seen })
    }

    fn get(&self) -> Arc<Loaded> {
        self.loaded.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn status(&self) -> Status {
        let l = self.get();
        Status {
            version: env!("CARGO_PKG_VERSION"),
            rules: l.engine.rule_count(),
            rules_version: l.engine.rules_version(),
            families: l.indicators.families,
            families_version: l.indicators.version,
            sites: l.sites.len(),
            sites_version: l.sites.version,
            ads: l.ads.len(),
            fingerprint: fingerprint(&l.engine, &l.indicators),
        }
    }

    pub fn analyze_app(&self, paths: &[PathBuf], ctx: &Context) -> io::Result<AppReport> {
        let l = self.get();
        app::analyze(paths, ctx, &l.engine, &l.indicators)
    }

    /// Rapport complet sur un APK pas encore installé, même s'il est sain.
    pub fn check_apk(&self, path: &Path, label: &str) -> io::Result<AppReport> {
        if !app::is_apk(path) {
            return Err(io::Error::other("Ce fichier n'est pas une application Android"));
        }
        self.analyze_app(&[path.into()], &Context { label: label.into(), ..Default::default() })
    }

    /// Question DNS contenue dans un paquet du VPN local.
    pub fn dns_query(&self, packet: &[u8]) -> Option<network::Query> {
        let l = self.get();
        network::query(packet, &l.indicators, &l.sites, &l.ads)
    }

    /// Lien ou message reçu : arnaque ?
    pub fn check_message(&self, text: &str) -> message::MessageReport {
        let l = self.get();
        message::check(text, &l.sites, &l.indicators)
    }

    /// Contenu d'un QR code : où mène-t-il ?
    pub fn check_qr(&self, text: &str) -> qr::QrReport {
        let l = self.get();
        qr::check(text, &l.sites, &l.indicators)
    }

    /// Analyse un fichier ; `None` s'il est sain.
    pub fn scan_file(&self, path: &Path) -> io::Result<Option<FileFinding>> {
        let l = self.get();
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let finding = |size, level, title: String, details, app| FileFinding { path: path.display().to_string(), name: name.clone(), size, level, title, details, app };
        if app::is_apk(path) {
            let r = app::analyze(&[path], &Context::default(), &l.engine, &l.indicators)?;
            if r.level == "sain" {
                return Ok(None);
            }
            let title = r.threats.first().map(|t| t.name.clone()).unwrap_or_else(|| format!("Application {}", r.package));
            let details = r.threats.iter().map(|t| t.detail.clone()).chain(r.reasons.iter().filter(|x| x.points > 0).map(|x| x.text.clone())).collect();
            return Ok(Some(finding(r.size, r.level, title, details, Some(r))));
        }
        match l.engine.scan_file(path) {
            ScanEvent::Error { error, .. } => Err(io::Error::other(error)),
            ScanEvent::Skipped { .. } => Ok(None),
            ScanEvent::Scanned(r) if r.is_infected() => {
                let details = r.detections.iter().map(|d| d.description.clone().unwrap_or_else(|| "signature connue".into())).collect();
                Ok(Some(finding(r.size, "malveillant", r.detections[0].rule.clone(), details, None)))
            }
            ScanEvent::Scanned(r) if l.indicators.hash(&r.sha256).is_some() => {
                let k = l.indicators.hash(&r.sha256).expect("vérifié");
                Ok(Some(finding(r.size, "malveillant", k.name.clone(), vec![format!("fichier identique à un échantillon connu {}", k.du())], None)))
            }
            // Programme Windows : sans danger pour le téléphone, mais pas pour
            // l'ordinateur où il sera copié.
            ScanEvent::Scanned(r) => Ok(risk::assess_file(path).filter(|x| x.level == "eleve").map(|x| {
                let mut details = vec!["Programme Windows : sans effet sur ce téléphone, dangereux sur un ordinateur.".to_string()];
                details.extend(x.reasons.into_iter().filter(|r| r.points > 0).map(|r| r.text));
                finding(r.size, "suspect", "Programme Windows suspect".into(), details, None)
            })),
        }
    }

    /// Analyse des dossiers sur `threads` fils ; avancement par [`Core::progress`], arrêt par [`Core::cancel`].
    pub fn scan_folders(&self, roots: &[PathBuf], threads: usize) -> FolderReport {
        self.cancel.store(false, Relaxed);
        self.seen.store(0, Relaxed);
        let l = self.get();
        let files = Mutex::new(roots.iter().flat_map(|r| walkdir::WalkDir::new(r).follow_links(false)));
        let heavy = Mutex::new(());
        let out = Mutex::new(FolderReport::default());
        let work = || {
            let mut own = FolderReport::default();
            while !self.cancel.load(Relaxed) {
                let Some(e) = files.lock().unwrap_or_else(|e| e.into_inner()).next() else { break };
                let Ok(e) = e else {
                    own.errors += 1;
                    continue;
                };
                if !e.file_type().is_file() {
                    continue;
                }
                own.files += 1;
                self.seen.fetch_add(1, Relaxed);
                // Identité relevée avant la lecture : un fichier modifié pendant l'analyse sera relu.
                let id = keepable(e.path());
                if id.is_some_and(|id| l.seen.lookup(e.path(), &id).is_some()) {
                    own.unchanged += 1;
                    continue;
                }
                let _one = (e.metadata().map_or(0, |m| m.len()) > HEAVY).then(|| heavy.lock().unwrap_or_else(|e| e.into_inner()));
                match self.scan_file(e.path()) {
                    Ok(None) => {
                        if let Some(id) = id {
                            l.seen.insert_clean(e.path(), id, [0; 32]);
                        }
                    }
                    // « À surveiller » ne vaut pas une alerte pour un simple fichier.
                    Ok(f) => own.findings.extend(f.filter(|f| f.level != "attention")),
                    Err(_) => own.errors += 1,
                }
            }
            let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
            o.files += own.files;
            o.unchanged += own.unchanged;
            o.errors += own.errors;
            o.findings.append(&mut own.findings);
        };
        std::thread::scope(|s| {
            for _ in 1..threads.clamp(1, 8) {
                s.spawn(work);
            }
            work();
        });
        // Sans cache enregistré, la prochaine analyse sera seulement plus longue.
        let _ = l.seen.save();
        let mut out = out.into_inner().unwrap_or_else(|e| e.into_inner());
        out.cancelled = self.cancel.load(Relaxed);
        out.findings.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }

    pub fn progress(&self) -> u32 {
        self.seen.load(Relaxed)
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Relaxed);
    }

    /// Installe des règles et une liste de familles signées par NGUBA, puis recharge.
    pub fn install_rules(&self, bytes: &[u8], sig: &str) -> io::Result<Status> {
        let b = bundle::verify(bytes, sig)?;
        // Jamais de retour à une version plus ancienne, même bien signée.
        if b.version > self.get().engine.rules_version() {
            bundle::install(&self.data_dir, bytes, sig)?;
            self.reload()?;
        }
        Ok(self.status())
    }

    pub fn install_indicators(&self, bytes: &[u8], sig: &str) -> io::Result<Status> {
        if Indicators::install(&self.data_dir, bytes, sig)? > self.get().indicators.version {
            self.reload()?;
        }
        Ok(self.status())
    }

    pub fn install_sites(&self, bytes: &[u8], sig: &str) -> io::Result<Status> {
        if Sites::install(&self.data_dir, bytes, sig)? > self.get().sites.version {
            self.reload()?;
        }
        Ok(self.status())
    }

    fn reload(&self) -> io::Result<()> {
        let l = Arc::new(Self::load(&self.data_dir)?);
        *self.loaded.write().unwrap_or_else(|e| e.into_inner()) = l;
        Ok(())
    }

    fn vault(&self) -> io::Result<Quarantine> {
        Quarantine::open(self.data_dir.join("quarantaine"))
    }

    pub fn quarantine_add(&self, path: &Path, reason: &str) -> io::Result<QuarantineEntry> {
        let d = Detection { rule: reason.into(), namespace: "mobile".into(), description: None, author: None };
        self.vault()?.add(path, &[d])
    }

    pub fn quarantine_list(&self) -> io::Result<Vec<QuarantineEntry>> {
        self.vault()?.list()
    }

    pub fn quarantine_restore(&self, id: &str) -> io::Result<PathBuf> {
        self.vault()?.restore(id, None)
    }

    pub fn quarantine_delete(&self, id: &str) -> io::Result<()> {
        self.vault()?.delete(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_scan_quarantine_and_restore() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().canonicalize().unwrap();
        let files = dir.join("Download");
        std::fs::create_dir_all(files.join("sous")).unwrap();
        std::fs::write(files.join("note.txt"), "bonjour").unwrap();
        let eicar = [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-"[..], b"ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        let bad = files.join("sous/eicar.com");
        std::fs::write(&bad, &eicar).unwrap();

        let core = Core::open(&dir.join("data")).unwrap();
        assert!(core.status().rules > 1000);
        let r = core.scan_folders(std::slice::from_ref(&files), 3);
        assert_eq!((r.files, r.errors, r.findings.len(), core.progress()), (2, 0, 1, 2));
        assert_eq!(r.findings[0].level, "malveillant");

        // Seul le fichier sain et inchangé est sauté, même après un redémarrage.
        let again = |c: &Core| {
            let r = c.scan_folders(std::slice::from_ref(&files), 2);
            (r.files, r.unchanged, r.findings.len())
        };
        assert_eq!(again(&core), (2, 1, 1));
        assert_eq!(again(&Core::open(&dir.join("data")).unwrap()), (2, 1, 1));
        std::fs::write(files.join("note.txt"), &eicar).unwrap();
        assert_eq!(again(&core), (2, 0, 2));
        assert!(core.check_apk(&bad, "").is_err());

        let e = core.quarantine_add(&bad, "EICAR").unwrap();
        assert!(!bad.exists());
        assert_eq!(core.quarantine_list().unwrap().len(), 1);
        core.quarantine_restore(&e.id).unwrap();
        assert_eq!(std::fs::read(&bad).unwrap(), eicar);
        assert!(core.quarantine_list().unwrap().is_empty());
        assert!(core.install_rules(b"{}", &"00".repeat(64)).is_err());
    }
}

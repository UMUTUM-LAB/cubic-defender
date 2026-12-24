//! Coffre anti-rançongiciel : copies de sauvegarde des documents.
//!
//! Le service garde une copie de chaque version saine des documents des
//! dossiers protégés (Documents, Bureau, Images...). Si un rançongiciel est
//! arrêté, les fichiers qu'il a eu le temps de chiffrer, renommer ou supprimer
//! sont remis automatiquement dans leur dernière version d'avant l'attaque.
//!
//! - Les copies sont dans `%ProgramData%\Nguba\Vault\objects`, rangées
//!   par empreinte SHA-256 (un même contenu n'est stocké qu'une fois). Ce
//!   dossier n'est accessible qu'à SYSTEM et aux administrateurs : un
//!   programme lancé par l'utilisateur ne peut ni le lire ni le chiffrer.
//! - L'historique (`vault-index.jsonl`, lisible par l'interface) liste les
//!   versions de chaque fichier. Il est réécrit (compacté) quand il grossit.
//! - Une version dont le contenu ne correspond plus à son extension (document
//!   chiffré) n'est jamais sauvegardée.
//! - Limites : nombre de versions par fichier, taille par fichier, taille
//!   totale (les versions les plus anciennes partent d'abord).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VaultConfig {
    /// Sauvegarde des documents activée.
    pub enabled: bool,
    /// Dossiers protégés (vide = Documents, Bureau, Images, Musique, Vidéos de chaque utilisateur).
    pub folders: Vec<PathBuf>,
    /// Extensions sauvegardées (sans point, minuscules).
    pub extensions: Vec<String>,
    /// Taille maximale d'un fichier sauvegardé (Mo).
    pub max_file_mb: u64,
    /// Taille maximale du coffre (Mo).
    pub max_total_mb: u64,
    /// Nombre de versions gardées par fichier.
    pub versions: usize,
    /// Remettre les fichiers automatiquement après l'arrêt d'un rançongiciel.
    pub auto_restore: bool,
}

pub const DEFAULT_EXTENSIONS: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "odp", "rtf", "txt", "md", "csv", "pdf", "jpg",
    "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "psd", "svg", "mp3", "wav", "m4a", "zip", "7z", "rar", "sql",
    "accdb", "mdb", "pst", "eml", "msg", "xml", "json", "html", "py", "js", "ts", "c", "cpp", "h", "rs", "java", "cs", "php",
    "dwg", "dxf", "epub", "key", "pages", "numbers", "qbw", "ofx", "kdbx", "pem", "crt",
];

/// Formats texte : leur contenu ne peut pas être aléatoire.
const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "csv", "rtf", "xml", "json", "html", "svg", "sql", "py", "js", "ts", "c", "cpp", "h", "rs", "java", "cs", "php", "dxf", "eml", "pem", "crt",
];

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            folders: Vec::new(),
            extensions: DEFAULT_EXTENSIONS.iter().map(|s| s.to_string()).collect(),
            max_file_mb: 50,
            max_total_mb: 5 * 1024,
            versions: 5,
            auto_restore: true,
        }
    }
}

impl VaultConfig {
    /// Dossiers effectivement protégés (existants).
    pub fn effective_folders(&self) -> Vec<PathBuf> {
        if !self.folders.is_empty() {
            return self.folders.iter().filter(|p| p.is_dir()).cloned().collect();
        }
        default_folders()
    }
}

/// Documents, Bureau, Images, Musique et Vidéos de chaque utilisateur.
pub fn default_folders() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let users = std::env::var_os("SystemDrive")
        .map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy())))
        .unwrap_or_else(|| PathBuf::from("C:\\Users"));
    if let Ok(entries) = fs::read_dir(&users) {
        for e in entries.flatten() {
            let home = e.path();
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !home.is_dir() || ["public", "default", "default user", "all users"].contains(&name.as_str()) {
                continue;
            }
            for sub in ["Documents", "Desktop", "Pictures", "Music", "Videos"] {
                let p = home.join(sub);
                if p.is_dir() {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Version {
    pub sha256: String,
    pub size: u64,
    /// Date de modification du fichier sauvegardé (secondes Unix).
    pub mtime: u64,
    /// Date de la sauvegarde (secondes Unix).
    pub saved: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileHistory {
    pub path: PathBuf,
    /// Du plus ancien au plus récent.
    pub versions: Vec<Version>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Line {
    Add { path: PathBuf, v: Version },
    Drop { path: PathBuf, sha256: String, saved: u64 },
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct VaultStats {
    pub files: usize,
    pub versions: usize,
    /// Octets réellement occupés (contenus identiques comptés une fois).
    pub bytes: u64,
    pub max_bytes: u64,
    pub last_backup: u64,
}

pub struct Vault {
    objects: PathBuf,
    index_path: PathBuf,
    entries: HashMap<String, FileHistory>,
    /// empreinte -> (taille, nombre de versions qui l'utilisent)
    refs: HashMap<String, (u64, usize)>,
    total: u64,
    lines: usize,
    last_backup: u64,
    pub cfg: VaultConfig,
}

fn key(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn mtime_of(m: &fs::Metadata) -> u64 {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// Emplacement de l'historique (lisible par l'interface).
pub fn index_path(data: &Path) -> PathBuf {
    data.join("vault-index.jsonl")
}

/// Dossier des copies (réservé à SYSTEM et aux administrateurs).
pub fn vault_dir(data: &Path) -> PathBuf {
    data.join("Vault")
}

impl Vault {
    /// Ouvre (ou crée) le coffre dans `data`.
    pub fn open(data: &Path, cfg: VaultConfig) -> std::io::Result<Self> {
        let dir = vault_dir(data);
        let objects = dir.join("objects");
        fs::create_dir_all(&objects)?;
        let mut v = Self {
            objects,
            index_path: index_path(data),
            entries: HashMap::new(),
            refs: HashMap::new(),
            total: 0,
            lines: 0,
            last_backup: 0,
            cfg,
        };
        v.load();
        Ok(v)
    }

    fn load(&mut self) {
        let hist = read_index(&self.index_path);
        self.lines = hist.1;
        for h in hist.0 {
            for ver in &h.versions {
                self.last_backup = self.last_backup.max(ver.saved);
                self.add_ref(&ver.sha256, ver.size);
            }
            self.entries.insert(key(&h.path), h);
        }
    }

    fn add_ref(&mut self, sha: &str, size: u64) {
        let e = self.refs.entry(sha.to_string()).or_insert((size, 0));
        if e.1 == 0 {
            self.total += size;
        }
        e.1 += 1;
    }

    /// Retire une référence ; supprime la copie si plus personne ne l'utilise.
    fn drop_ref(&mut self, sha: &str) {
        if let Some(e) = self.refs.get_mut(sha) {
            e.1 = e.1.saturating_sub(1);
            if e.1 == 0 {
                self.total = self.total.saturating_sub(e.0);
                self.refs.remove(sha);
                let _ = fs::remove_file(self.object_path(sha));
            }
        }
    }

    pub fn object_path(&self, sha: &str) -> PathBuf {
        self.objects.join(&sha[..2.min(sha.len())]).join(sha)
    }

    pub fn stats(&self) -> VaultStats {
        VaultStats {
            files: self.entries.len(),
            versions: self.entries.values().map(|h| h.versions.len()).sum(),
            bytes: self.total,
            max_bytes: self.cfg.max_total_mb.saturating_mul(1024 * 1024),
            last_backup: self.last_backup,
        }
    }

    /// Ce fichier doit-il être sauvegardé (dossier protégé + extension) ?
    pub fn should_protect(&self, path: &Path, folders: &[PathBuf]) -> bool {
        if !self.cfg.enabled {
            return false;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        if name.starts_with("~$") || name.contains("nguba-canary") || name.ends_with(".tmp") {
            return false;
        }
        let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        if !self.cfg.extensions.iter().any(|e| e == &ext) {
            return false;
        }
        let k = key(path);
        folders.iter().any(|f| {
            let fk = key(f);
            k.starts_with(&fk) && k[fk.len()..].starts_with(['\\', '/'])
        })
    }

    pub fn history(&self, path: &Path) -> Option<&FileHistory> {
        self.entries.get(&key(path))
    }

    /// Sauvegarde la version actuelle du fichier. `Ok(None)` : déjà à jour.
    pub fn backup(&mut self, path: &Path) -> Result<Option<Version>, String> {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Ok(None);
        }
        let size = meta.len();
        if size == 0 || size > self.cfg.max_file_mb.saturating_mul(1024 * 1024) {
            return Ok(None);
        }
        let mtime = mtime_of(&meta);
        if let Some(last) = self.history(path).and_then(|h| h.versions.last()) {
            if last.size == size && last.mtime == mtime {
                return Ok(None);
            }
        }
        // Lecture sans suivre de lien : un lien vers un fichier système ne doit
        // pas faire entrer son contenu dans le coffre (lu en SYSTEM).
        let data = nguba_engine::safefs::read_verified(path).map_err(|e| e.to_string())?;
        // Contenu incohérent avec l'extension : probablement chiffré. On garde l'ancienne version.
        let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        if nguba_behavior::magic_matches(&ext, &data[..data.len().min(64)]) == Some(false) {
            return Err("contenu incohérent avec l'extension (chiffré ?) : non sauvegardé".into());
        }
        // Un fichier texte n'est jamais aléatoire : contenu chiffré.
        if TEXT_EXTENSIONS.contains(&ext.as_str()) && data.len() >= 256 && nguba_behavior::entropy(&data[..data.len().min(8192)]) > 7.0 {
            return Err("fichier texte au contenu aléatoire (chiffré ?) : non sauvegardé".into());
        }
        let sha = nguba_engine::sha256_hex(&data);
        if self.history(path).and_then(|h| h.versions.last()).is_some_and(|l| l.sha256 == sha) {
            return Ok(None);
        }
        let obj = self.object_path(&sha);
        if !obj.exists() {
            if self.total + size > self.cfg.max_total_mb.saturating_mul(1024 * 1024) {
                self.make_room(size);
                if self.total + size > self.cfg.max_total_mb.saturating_mul(1024 * 1024) {
                    return Err("coffre plein".into());
                }
            }
            if let Some(d) = obj.parent() {
                fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            let tmp = obj.with_extension("part");
            fs::write(&tmp, &data).map_err(|e| e.to_string())?;
            fs::rename(&tmp, &obj).map_err(|e| e.to_string())?;
        }
        let v = Version { sha256: sha, size, mtime, saved: now() };
        self.add_ref(&v.sha256, size);
        self.last_backup = v.saved;
        self.append(&Line::Add { path: path.to_path_buf(), v: v.clone() });
        let k = key(path);
        let h = self.entries.entry(k.clone()).or_insert_with(|| FileHistory { path: path.to_path_buf(), versions: Vec::new() });
        h.versions.push(v.clone());
        // Trop de versions : on retire les plus anciennes.
        let max = self.cfg.versions.max(1);
        let extra: Vec<Version> = if h.versions.len() > max { h.versions.drain(..h.versions.len() - max).collect() } else { vec![] };
        for old in extra {
            self.append(&Line::Drop { path: path.to_path_buf(), sha256: old.sha256.clone(), saved: old.saved });
            self.drop_ref(&old.sha256);
        }
        self.maybe_compact();
        Ok(Some(v))
    }

    /// Libère de la place : versions anciennes d'abord (jamais la dernière
    /// version d'un fichier tant qu'il en existe d'autres à retirer).
    fn make_room(&mut self, need: u64) {
        let max = self.cfg.max_total_mb.saturating_mul(1024 * 1024);
        let mut olds: Vec<(u64, String, String, bool)> = Vec::new(); // (saved, clé, sha, est la dernière)
        for (k, h) in &self.entries {
            let n = h.versions.len();
            for (i, v) in h.versions.iter().enumerate() {
                olds.push((v.saved, k.clone(), v.sha256.clone(), i + 1 == n));
            }
        }
        olds.sort_by_key(|(saved, _, _, last)| (*last, *saved));
        for (saved, k, sha, _) in olds {
            if self.total + need <= max {
                break;
            }
            if let Some(h) = self.entries.get_mut(&k) {
                h.versions.retain(|v| !(v.sha256 == sha && v.saved == saved));
                let path = h.path.clone();
                if h.versions.is_empty() {
                    self.entries.remove(&k);
                }
                self.append(&Line::Drop { path, sha256: sha.clone(), saved });
                self.drop_ref(&sha);
            }
        }
    }

    fn append(&mut self, line: &Line) {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.index_path) {
            let _ = writeln!(f, "{}", serde_json::to_string(line).unwrap_or_default());
            self.lines += 1;
        }
    }

    fn maybe_compact(&mut self) {
        let live: usize = self.entries.values().map(|h| h.versions.len()).sum();
        if self.lines > live * 2 + 1000 {
            let _ = self.compact();
        }
    }

    /// Réécrit l'historique sans les lignes obsolètes.
    pub fn compact(&mut self) -> std::io::Result<()> {
        let tmp = self.index_path.with_extension("jsonl.tmp");
        let mut f = std::io::BufWriter::new(fs::File::create(&tmp)?);
        let mut n = 0;
        for h in self.entries.values() {
            for v in &h.versions {
                writeln!(f, "{}", serde_json::to_string(&Line::Add { path: h.path.clone(), v: v.clone() }).unwrap_or_default())?;
                n += 1;
            }
        }
        f.flush()?;
        drop(f);
        fs::rename(&tmp, &self.index_path)?;
        self.lines = n;
        Ok(())
    }

    /// Dernière version sauvegardée avant `before` (secondes Unix).
    pub fn version_before(&self, path: &Path, before: u64) -> Option<&Version> {
        self.history(path)?.versions.iter().rev().find(|v| v.saved < before)
    }

    /// Recopie une version (par empreinte) vers `dest`.
    pub fn restore_to(&self, sha: &str, dest: &Path) -> Result<(), String> {
        let obj = self.object_path(sha);
        let data = fs::read(&obj).map_err(|e| format!("copie introuvable dans le coffre : {e}"))?;
        if nguba_engine::sha256_hex(&data) != sha {
            return Err("copie du coffre altérée".into());
        }
        // Écriture sans suivre de lien ni de jonction (le service est SYSTEM et
        // `dest` est dans un dossier de l'utilisateur) : voir safefs.
        nguba_engine::safefs::write_verified(dest, &data, true).map_err(|e| e.to_string())
    }

    /// Met de côté un fichier laissé par l'attaque (copie chiffrée, note de
    /// rançon) au lieu de le supprimer : `Vault\remnants\<date>\`.
    pub fn set_aside(&self, path: &Path, stamp: u64) -> Result<PathBuf, String> {
        let dir = self.objects.parent().unwrap_or(&self.objects).join("remnants").join(stamp.to_string());
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "fichier".into());
        let mut dest = dir.join(&name);
        let mut i = 1;
        while dest.exists() {
            dest = dir.join(format!("{i}-{name}"));
            i += 1;
        }
        // Lecture et suppression par le même handle vérifié, puis écriture
        // dans le coffre (dossier réservé à SYSTEM).
        let data = nguba_engine::safefs::take_verified(path).map_err(|e| e.to_string())?;
        if let Err(e) = fs::write(&dest, &data) {
            let _ = nguba_engine::safefs::write_verified(path, &data, false);
            return Err(e.to_string());
        }
        Ok(dest)
    }
}

/// Lit l'historique (sans ouvrir le coffre) : pour l'interface et la CLI.
/// Renvoie aussi le nombre de lignes lues.
pub fn read_index(path: &Path) -> (Vec<FileHistory>, usize) {
    let mut map: HashMap<String, FileHistory> = HashMap::new();
    let mut n = 0;
    let Ok(text) = fs::read_to_string(path) else { return (vec![], 0) };
    for line in text.lines() {
        n += 1;
        match serde_json::from_str::<Line>(line) {
            Ok(Line::Add { path, v }) => {
                map.entry(key(&path)).or_insert_with(|| FileHistory { path, versions: Vec::new() }).versions.push(v);
            }
            Ok(Line::Drop { path, sha256, saved }) => {
                let k = key(&path);
                if let Some(h) = map.get_mut(&k) {
                    h.versions.retain(|v| !(v.sha256 == sha256 && v.saved == saved));
                    if h.versions.is_empty() {
                        map.remove(&k);
                    }
                }
            }
            Err(_) => {}
        }
    }
    let mut out: Vec<FileHistory> = map.into_values().collect();
    for h in &mut out {
        h.versions.sort_by_key(|v| v.saved);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    (out, n)
}

/// Une opération faite par l'attaquant, pour la restauration.
#[derive(Debug, Clone)]
pub struct Touched {
    pub op: nguba_behavior::FileOp,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RestoreReport {
    pub restored: Vec<PathBuf>,
    pub failed: Vec<(PathBuf, String)>,
    /// Fichiers laissés par l'attaque, mis de côté : (ancien chemin, nouveau chemin).
    pub set_aside: Vec<(PathBuf, PathBuf)>,
}

/// Remet les fichiers touchés par une attaque dans leur version d'avant `since`.
pub fn undo_attack(vault: &Vault, touched: &[Touched], since: u64) -> RestoreReport {
    use nguba_behavior::FileOp;
    let mut rep = RestoreReport::default();
    let mut originals: Vec<PathBuf> = Vec::new();
    let mut leftovers: Vec<PathBuf> = Vec::new();
    for t in touched {
        match &t.op {
            FileOp::Rename { from } => {
                originals.push(from.clone());
                if key(from) != key(&t.path) {
                    leftovers.push(t.path.clone());
                }
            }
            FileOp::Write | FileOp::Delete => originals.push(t.path.clone()),
            FileOp::Create => {
                if vault.history(&t.path).is_some() {
                    originals.push(t.path.clone());
                } else {
                    leftovers.push(t.path.clone());
                }
            }
        }
    }
    originals.sort_by_key(|p| key(p));
    originals.dedup_by_key(|p| key(p));
    for p in &originals {
        match vault.version_before(p, since) {
            Some(v) => {
                // Déjà intact ? (fichier seulement lu ou réécrit à l'identique)
                let same = nguba_engine::safefs::read_verified(p).ok().is_some_and(|d| nguba_engine::sha256_hex(&d) == v.sha256);
                if same {
                    continue;
                }
                match vault.restore_to(&v.sha256, p) {
                    Ok(()) => rep.restored.push(p.clone()),
                    Err(e) => rep.failed.push((p.clone(), e)),
                }
            }
            None => {
                if vault.history(p).is_some() {
                    rep.failed.push((p.clone(), "aucune version antérieure à l'attaque".into()));
                }
            }
        }
    }
    let orig_keys: std::collections::HashSet<String> = originals.iter().map(|p| key(p)).collect();
    leftovers.sort_by_key(|p| key(p));
    leftovers.dedup_by_key(|p| key(p));
    let stamp = now();
    for p in leftovers {
        if orig_keys.contains(&key(&p)) || !p.is_file() {
            continue;
        }
        // On ne met de côté que ce qui vient de l'attaque : copie d'un fichier
        // restauré, note de rançon, ou fichier au contenu chiffré.
        let looks_bad = nguba_behavior::is_ransom_note(&p)
            || nguba_behavior::probe_file(&p).is_some_and(|pr| pr.magic_mismatch || pr.blanked || pr.entropy > 7.5)
            || touched.iter().any(|t| matches!(&t.op, nguba_behavior::FileOp::Rename { from } if key(&t.path) == key(&p) && rep.restored.iter().any(|r| key(r) == key(from))));
        if looks_bad {
            match vault.set_aside(&p, stamp) {
                Ok(d) => rep.set_aside.push((p, d)),
                Err(e) => rep.failed.push((p, e)),
            }
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use nguba_behavior::FileOp;

    fn cfg() -> VaultConfig {
        VaultConfig { max_total_mb: 1, ..Default::default() }
    }

    #[test]
    fn backup_versions_dedupe_and_restore() {
        let d = tempfile::tempdir().unwrap();
        let docs = d.path().join("Documents");
        fs::create_dir(&docs).unwrap();
        let data = d.path().join("data");
        let mut v = Vault::open(&data, cfg()).unwrap();
        let f = docs.join("rapport.txt");
        assert!(v.should_protect(&f, std::slice::from_ref(&docs)));
        assert!(!v.should_protect(&docs.join("prog.exe"), std::slice::from_ref(&docs)));
        assert!(!v.should_protect(&d.path().join("ailleurs.txt"), std::slice::from_ref(&docs)));
        fs::write(&f, "version 1").unwrap();
        assert!(v.backup(&f).unwrap().is_some());
        assert!(v.backup(&f).unwrap().is_none(), "inchangé : pas de nouvelle version");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        fs::write(&f, "version 2 plus longue").unwrap();
        assert!(v.backup(&f).unwrap().is_some());
        let g = docs.join("copie.txt");
        fs::write(&g, "version 1").unwrap();
        v.backup(&g).unwrap();
        let st = v.stats();
        assert_eq!((st.files, st.versions), (2, 3));
        assert_eq!(st.bytes, 9 + 21, "contenu identique stocké une fois");
        // Rechargement depuis l'historique.
        let v2 = Vault::open(&data, cfg()).unwrap();
        assert_eq!(v2.stats().versions, 3);
        let first = v2.history(&f).unwrap().versions[0].sha256.clone();
        v2.restore_to(&first, &f).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "version 1");
    }

    #[test]
    fn limits_versions_and_refuses_encrypted() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::open(d.path(), VaultConfig { versions: 2, ..cfg() }).unwrap();
        let f = d.path().join("a.txt");
        for i in 0..4 {
            fs::write(&f, format!("contenu numéro {i}")).unwrap();
            // mtime à la seconde : on force une différence de taille.
            fs::write(&f, "x".repeat(10 + i)).unwrap();
            v.backup(&f).unwrap();
        }
        assert_eq!(v.history(&f).unwrap().versions.len(), 2);
        assert_eq!(v.stats().versions, 2);
        let pdf = d.path().join("b.pdf");
        fs::write(&pdf, [0x8au8, 0x13, 0xff, 0x00, 0x42, 0x99, 0x10, 0x20]).unwrap();
        assert!(v.backup(&pdf).is_err(), "un .pdf sans en-tête PDF n'est pas sauvegardé");
        v.compact().unwrap();
        assert_eq!(read_index(&index_path(d.path())).0.iter().map(|h| h.versions.len()).sum::<usize>(), 2);
    }

    #[test]
    fn quota_evicts_old_versions() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::open(d.path(), VaultConfig { max_total_mb: 1, versions: 10, ..Default::default() }).unwrap();
        let big = |n: u8| vec![n; 400 * 1024];
        let f = d.path().join("a.bmp");
        for n in 0..4u8 {
            fs::write(&f, big(n)).unwrap();
            let mut data = big(n);
            data[..2].copy_from_slice(b"BM");
            fs::write(&f, &data).unwrap();
            let _ = v.backup(&f);
            // Même mtime possible : on change la taille.
            let mut d2 = data.clone();
            d2.push(n);
            fs::write(&f, &d2).unwrap();
            let _ = v.backup(&f);
        }
        assert!(v.stats().bytes <= 1024 * 1024, "{:?}", v.stats());
        assert!(v.history(&f).is_some(), "la dernière version reste");
    }

    #[test]
    fn undo_attack_restores_and_sets_aside() {
        let d = tempfile::tempdir().unwrap();
        let docs = d.path().join("Documents");
        fs::create_dir(&docs).unwrap();
        let mut v = Vault::open(&d.path().join("data"), cfg()).unwrap();
        let a = docs.join("a.txt");
        let b = docs.join("b.txt");
        fs::write(&a, "texte A").unwrap();
        fs::write(&b, "texte B").unwrap();
        v.backup(&a).unwrap();
        v.backup(&b).unwrap();
        let since = now() + 1;
        // L'attaque : a chiffré sur place, b chiffré et renommé, note de rançon.
        let junk: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        fs::write(&a, &junk).unwrap();
        let b2 = docs.join("b.txt.locked");
        fs::write(&b, &junk).unwrap();
        fs::rename(&b, &b2).unwrap();
        let note = docs.join("README_DECRYPT.txt");
        fs::write(&note, "pay").unwrap();
        let touched = vec![
            Touched { op: FileOp::Write, path: a.clone() },
            Touched { op: FileOp::Write, path: b.clone() },
            Touched { op: FileOp::Rename { from: b.clone() }, path: b2.clone() },
            Touched { op: FileOp::Create, path: note.clone() },
        ];
        let rep = undo_attack(&v, &touched, since);
        assert_eq!(fs::read_to_string(&a).unwrap(), "texte A");
        assert_eq!(fs::read_to_string(&b).unwrap(), "texte B");
        assert!(!b2.exists() && !note.exists(), "{rep:?}");
        assert_eq!(rep.restored.len(), 2);
        assert_eq!(rep.set_aside.len(), 2);
        assert!(rep.failed.is_empty(), "{rep:?}");
    }

    /// Attaque CD-02 : un programme de l'utilisateur imite un rançongiciel
    /// dans Documents\Projet, puis remplace ce dossier par une jonction vers
    /// un dossier système. La restauration (en SYSTEM) ne doit ni écrire dans
    /// ce dossier, ni y déplacer ou supprimer de fichier.
    #[cfg(unix)]
    #[test]
    fn restore_and_set_aside_refuse_swapped_folder() {
        let d = tempfile::tempdir().unwrap();
        let docs = d.path().join("Documents");
        let projet = docs.join("Projet");
        fs::create_dir_all(&projet).unwrap();
        let system = d.path().join("System32");
        fs::create_dir(&system).unwrap();
        fs::write(system.join("rapport.txt"), "fichier systeme").unwrap();
        fs::write(system.join("README_DECRYPT.txt"), "fichier systeme 2").unwrap();
        let mut v = Vault::open(&d.path().join("data"), cfg()).unwrap();
        let a = projet.join("rapport.txt");
        fs::write(&a, "contenu choisi par l'attaquant").unwrap();
        v.backup(&a).unwrap();
        let since = now() + 1;
        // Le dossier est échangé contre un lien vers le dossier « système ».
        fs::rename(&projet, docs.join("Projet-ancien")).unwrap();
        std::os::unix::fs::symlink(&system, &projet).unwrap();
        let note = projet.join("README_DECRYPT.txt");
        let touched = vec![Touched { op: FileOp::Write, path: a.clone() }, Touched { op: FileOp::Create, path: note.clone() }];
        let rep = undo_attack(&v, &touched, since);
        assert!(rep.restored.is_empty(), "{rep:?}");
        assert!(rep.set_aside.is_empty(), "{rep:?}");
        assert_eq!(fs::read_to_string(system.join("rapport.txt")).unwrap(), "fichier systeme");
        assert_eq!(fs::read_to_string(system.join("README_DECRYPT.txt")).unwrap(), "fichier systeme 2");
        assert_eq!(fs::read_dir(&system).unwrap().count(), 2, "aucun fichier ajouté");
        // Sauvegarde à travers le lien : refusée aussi (pas de lecture en SYSTEM).
        assert!(v.backup(&projet.join("rapport.txt")).is_err());
    }
}

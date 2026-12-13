//! Cache des verdicts : un fichier sain déjà analysé avec les mêmes règles,
//! et qui n'a pas changé depuis, n'est pas relu à l'analyse suivante.
//!
//! Un fichier est considéré comme inchangé si son **identité** est la même :
//! taille, date de modification, date de changement des métadonnées (que
//! l'on ne peut pas remettre à une date passée avec les fonctions usuelles)
//! et numéro de fichier sur le volume (un fichier remplacé par un autre via
//! un renommage change de numéro).
//!
//! Garde-fous :
//! - seuls les fichiers **sains** sont mis en cache : un fichier détecté est
//!   toujours relu ;
//! - le cache est lié à une empreinte des règles : nouvelles règles = cache vidé ;
//! - chaque verdict expire au bout de [`DEFAULT_MAX_AGE`] (analyse complète
//!   régulière même si rien n'a changé) ;
//! - la protection en temps réel n'utilise pas ce cache (un fichier qui vient
//!   d'être écrit est toujours relu).
//!
//! Format sur disque : une ligne d'en-tête puis des enregistrements binaires
//! de taille fixe + chemin, écrits dans un fichier temporaire puis renommés.

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;

/// Durée de validité d'un verdict (30 jours).
pub const DEFAULT_MAX_AGE: u64 = 30 * 86_400;
/// Nombre maximal d'entrées gardées (les plus anciennes sont oubliées).
pub const MAX_ENTRIES: usize = 3_000_000;
/// Nom du fichier de cache dans le dossier de données.
pub const FILE_NAME: &str = "verdicts.cache";
const MAGIC: &str = "NGUBA-VERDICTS 1";

/// Identité d'un fichier à un instant donné.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub size: u64,
    /// Date de modification (100 ns ou ns selon le système).
    pub modified: i64,
    /// Date de changement des métadonnées.
    pub changed: i64,
    /// Volume + numéro de fichier.
    pub file_id: u128,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    id: Identity,
    sha256: [u8; 32],
    checked: u64,
}

/// Cache partagé entre les fils d'analyse.
pub struct VerdictCache {
    path: Option<PathBuf>,
    fingerprint: String,
    max_age: u64,
    map: RwLock<HashMap<String, Entry>>,
    dirty: AtomicBool,
    hits: AtomicU64,
    misses: AtomicU64,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Clé d'un chemin (insensible à la casse sous Windows).
fn key_of(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    Some(if cfg!(windows) { s.to_lowercase() } else { s.to_string() })
}

impl VerdictCache {
    /// Cache en mémoire seulement.
    pub fn in_memory(fingerprint: &str) -> Self {
        Self {
            path: None,
            fingerprint: fingerprint.to_string(),
            max_age: DEFAULT_MAX_AGE,
            map: RwLock::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Ouvre le cache enregistré dans `path`. S'il a été fait avec d'autres
    /// règles (ou s'il est abîmé), on repart d'un cache vide.
    pub fn open(path: &Path, fingerprint: &str) -> Self {
        let mut c = Self::in_memory(fingerprint);
        c.path = Some(path.to_path_buf());
        if let Ok(map) = load(path, fingerprint) {
            *c.map.get_mut().unwrap() = map;
        }
        c
    }

    /// Charge le cache enregistré sans jamais le réécrire (interface
    /// utilisateur : le dossier de données est protégé en écriture).
    /// Les verdicts de la session restent en mémoire.
    pub fn open_read_only(path: &Path, fingerprint: &str) -> Self {
        let mut c = Self::open(path, fingerprint);
        c.path = None;
        c
    }

    pub fn set_max_age(&mut self, secs: u64) {
        self.max_age = secs;
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fichiers sautés car inchangés.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Fichiers relus (absents du cache, modifiés ou expirés).
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Empreinte SHA-256 connue si le fichier est inchangé depuis son dernier
    /// verdict sain.
    pub fn lookup(&self, path: &Path, id: &Identity) -> Option<[u8; 32]> {
        let found = key_of(path).and_then(|k| {
            let map = self.map.read().unwrap();
            map.get(&k).copied()
        });
        match found {
            Some(e) if e.id == *id && now_secs().saturating_sub(e.checked) < self.max_age => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(e.sha256)
            }
            _ => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Enregistre un verdict sain.
    pub fn insert_clean(&self, path: &Path, id: Identity, sha256: [u8; 32]) {
        if let Some(k) = key_of(path) {
            self.map.write().unwrap().insert(k, Entry { id, sha256, checked: now_secs() });
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Oublie un fichier (détecté, supprimé, mis en quarantaine...).
    pub fn forget(&self, path: &Path) {
        if let Some(k) = key_of(path) {
            if self.map.write().unwrap().remove(&k).is_some() {
                self.dirty.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Vide le cache (prochaine analyse complète).
    pub fn clear(&self) {
        self.map.write().unwrap().clear();
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Écrit le cache sur disque s'il a changé.
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        let map = self.map.read().unwrap();
        let now = now_secs();
        let mut entries: Vec<(&String, &Entry)> =
            map.iter().filter(|(_, e)| now.saturating_sub(e.checked) < self.max_age).collect();
        if entries.len() > MAX_ENTRIES {
            entries.sort_by_key(|(_, e)| std::cmp::Reverse(e.checked));
            entries.truncate(MAX_ENTRIES);
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut w = BufWriter::new(fs::File::create(&tmp)?);
            writeln!(w, "{MAGIC} {}", self.fingerprint)?;
            for (k, e) in entries {
                let kb = k.as_bytes();
                if kb.len() > u16::MAX as usize {
                    continue;
                }
                w.write_all(&(kb.len() as u16).to_le_bytes())?;
                w.write_all(kb)?;
                w.write_all(&e.id.size.to_le_bytes())?;
                w.write_all(&e.id.modified.to_le_bytes())?;
                w.write_all(&e.id.changed.to_le_bytes())?;
                w.write_all(&e.id.file_id.to_le_bytes())?;
                w.write_all(&e.sha256)?;
                w.write_all(&e.checked.to_le_bytes())?;
            }
            w.flush()?;
        }
        fs::rename(&tmp, path)
    }
}

fn load(path: &Path, fingerprint: &str) -> std::io::Result<HashMap<String, Entry>> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "cache abîmé");
    let mut r = BufReader::new(fs::File::open(path)?);
    let mut header = Vec::new();
    let mut b = [0u8; 1];
    while r.read(&mut b)? == 1 && b[0] != b'\n' {
        header.push(b[0]);
        if header.len() > 256 {
            return Err(bad());
        }
    }
    if header != format!("{MAGIC} {fingerprint}").as_bytes() {
        return Err(bad());
    }
    let mut map = HashMap::new();
    loop {
        let mut lb = [0u8; 2];
        match r.read_exact(&mut lb) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let mut kb = vec![0u8; u16::from_le_bytes(lb) as usize];
        let mut rec = [0u8; 8 + 8 + 8 + 16 + 32 + 8];
        if r.read_exact(&mut kb).is_err() || r.read_exact(&mut rec).is_err() {
            return Err(bad());
        }
        let Ok(k) = String::from_utf8(kb) else { return Err(bad()) };
        let u64_at = |i: usize| u64::from_le_bytes(rec[i..i + 8].try_into().unwrap());
        let id = Identity {
            size: u64_at(0),
            modified: u64_at(8) as i64,
            changed: u64_at(16) as i64,
            file_id: u128::from_le_bytes(rec[24..40].try_into().unwrap()),
        };
        let sha256: [u8; 32] = rec[40..72].try_into().unwrap();
        map.insert(k, Entry { id, sha256, checked: u64_at(72) });
        if map.len() > MAX_ENTRIES {
            return Err(bad());
        }
    }
    Ok(map)
}

/// Identité actuelle d'un fichier (sans lire son contenu).
#[cfg(unix)]
pub fn identity(path: &Path) -> Option<Identity> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).ok()?;
    if !m.is_file() {
        return None;
    }
    Some(Identity {
        size: m.size(),
        modified: m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()),
        changed: m.ctime().saturating_mul(1_000_000_000).saturating_add(m.ctime_nsec()),
        file_id: ((m.dev() as u128) << 64) | m.ino() as u128,
    })
}

/// Identité actuelle d'un fichier (sans lire son contenu) : ouvre le fichier
/// pour ses seuls attributs, sans suivre les liens ni les jonctions.
#[cfg(windows)]
pub fn identity(path: &Path) -> Option<Identity> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx, FileStandardInfo, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY : chemin terminé par 0, handle fermé avant de sortir.
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        let mut std_info: FILE_STANDARD_INFO = std::mem::zeroed();
        let mut idi: FILE_ID_INFO = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(h, FileBasicInfo, &mut basic as *mut _ as *mut _, std::mem::size_of::<FILE_BASIC_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileStandardInfo, &mut std_info as *mut _ as *mut _, std::mem::size_of::<FILE_STANDARD_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileIdInfo, &mut idi as *mut _ as *mut _, std::mem::size_of::<FILE_ID_INFO>() as u32) != 0;
        CloseHandle(h);
        if !ok || basic.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
        let fid = u128::from_le_bytes(idi.FileId.Identifier);
        Some(Identity {
            size: std_info.EndOfFile as u64,
            modified: basic.LastWriteTime,
            changed: basic.ChangeTime,
            file_id: fid ^ ((idi.VolumeSerialNumber as u128) << 64).rotate_left(17),
        })
    }
}

#[cfg(not(any(unix, windows)))]
pub fn identity(_path: &Path) -> Option<Identity> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_miss_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        fs::write(&f, b"contenu").unwrap();
        let store = dir.path().join("verdicts.cache");
        let c = VerdictCache::open(&store, "R1");
        let id = identity(&f).unwrap();
        assert!(c.lookup(&f, &id).is_none());
        c.insert_clean(&f, id, [7; 32]);
        assert_eq!(c.lookup(&f, &id), Some([7; 32]));
        c.save().unwrap();

        let c2 = VerdictCache::open(&store, "R1");
        assert_eq!(c2.len(), 1);
        assert_eq!(c2.lookup(&f, &identity(&f).unwrap()), Some([7; 32]));
        // Autres règles : cache vide.
        assert!(VerdictCache::open(&store, "R2").is_empty());
        // Fichier abîmé : cache vide, pas de panique.
        let mut bytes = fs::read(&store).unwrap();
        bytes.truncate(bytes.len() - 5);
        fs::write(&store, &bytes).unwrap();
        assert!(VerdictCache::open(&store, "R1").is_empty());
    }

    #[test]
    fn modified_file_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        fs::write(&f, b"contenu").unwrap();
        let c = VerdictCache::in_memory("R");
        c.insert_clean(&f, identity(&f).unwrap(), [1; 32]);
        // Même taille, contenu différent : la date de changement bouge.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&f, b"CONTENU").unwrap();
        assert!(c.lookup(&f, &identity(&f).unwrap()).is_none());
        // Remplacé par un autre fichier (renommage) : autre numéro.
        c.insert_clean(&f, identity(&f).unwrap(), [1; 32]);
        let other = dir.path().join("b.bin");
        fs::write(&other, b"CONTENU").unwrap();
        fs::rename(&other, &f).unwrap();
        assert!(c.lookup(&f, &identity(&f).unwrap()).is_none());
    }

    #[test]
    fn expired_entry_is_a_miss() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        fs::write(&f, b"x").unwrap();
        let mut c = VerdictCache::in_memory("R");
        c.set_max_age(0);
        c.insert_clean(&f, identity(&f).unwrap(), [1; 32]);
        assert!(c.lookup(&f, &identity(&f).unwrap()).is_none());
    }
}

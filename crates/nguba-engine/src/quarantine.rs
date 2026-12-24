//! Quarantaine : on déplace le fichier détecté dans un coffre.
//!
//! Le contenu est stocké « brouillé » (XOR avec une clé fixe) : ce n'est pas du
//! chiffrement, c'est juste pour qu'il ne soit plus exécutable ni détecté à
//! nouveau par erreur. Chaque élément = `<id>.bin` (contenu) + `<id>.json` (infos).

use crate::{sha256_hex, Detection};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// Clé historique (ancien nom du produit) : conservée telle quelle pour que les
// fichiers mis en quarantaine par les versions précédentes restent restaurables.
const XOR_KEY: &[u8] = b"CUBIC-DEFENDER-Q";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub rules: Vec<String>,
    /// Date de mise en quarantaine (secondes depuis 1970, UTC).
    pub quarantined_at: u64,
}

/// Élément dont les infos ne peuvent pas être lues par ce compte (déposé par
/// le service ou un autre utilisateur). On sait qu'il existe, pas ce qu'il est.
#[derive(Debug, Clone, Serialize)]
pub struct LockedEntry {
    pub id: String,
    /// Tirée de l'identifiant (secondes depuis 1970, 0 si inconnue).
    pub quarantined_at: u64,
}

/// Contenu de la quarantaine vu par le compte courant.
#[derive(Debug, Default)]
pub struct Contents {
    pub entries: Vec<QuarantineEntry>,
    pub locked: Vec<LockedEntry>,
}

pub struct Quarantine {
    dir: PathBuf,
}

/// Date contenue dans un identifiant `<empreinte>-<secondes><nanosecondes sur 9 chiffres>`.
fn time_from_id(id: &str) -> u64 {
    let digits = id.rsplit('-').next().unwrap_or_default();
    digits.len().checked_sub(9).and_then(|n| digits.get(..n)).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn xor(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= XOR_KEY[i % XOR_KEY.len()];
    }
}

impl Quarantine {
    /// Ouvre (et crée si besoin) le coffre dans `dir`.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Dossier par défaut : `%ProgramData%\Nguba\Quarantine` sous Windows,
    /// `./nguba-quarantine` ailleurs.
    pub fn default_dir() -> PathBuf {
        match std::env::var_os("ProgramData") {
            Some(p) => PathBuf::from(p).join("Nguba").join("Quarantine"),
            None => PathBuf::from("nguba-quarantine"),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Met un fichier en quarantaine : copie brouillée + infos, puis suppression
    /// de l'original. Si la suppression échoue, la copie est annulée.
    ///
    /// Le fichier est lu et supprimé par le même handle, après vérification
    /// qu'aucun lien ni jonction n'a été glissé dans son chemin (le service
    /// SYSTEM ne doit jamais supprimer un fichier système à la place).
    pub fn add(&self, path: &Path, detections: &[Detection]) -> io::Result<QuarantineEntry> {
        // Lecture et suppression par le même handle vérifié.
        let mut data = crate::safefs::take_verified(path)?;
        let sha256 = sha256_hex(&data);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let id = format!("{}-{now}{nanos:09}", &sha256[..16]);
        let entry = QuarantineEntry {
            id: id.clone(),
            // Pas de canonicalize : il suivrait les liens.
            original_path: if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) },
            sha256,
            size: data.len() as u64,
            rules: detections.iter().map(|d| format!("{}:{}", d.namespace, d.rule)).collect(),
            quarantined_at: now,
        };
        xor(&mut data);
        let bin = self.dir.join(format!("{id}.bin"));
        let meta = self.dir.join(format!("{id}.json"));
        let stored = fs::write(&bin, &data)
            .and_then(|_| fs::write(&meta, serde_json::to_vec_pretty(&entry).map_err(io::Error::other)?));
        if let Err(e) = stored {
            // Impossible de garder la copie : on remet le fichier en place.
            let _ = fs::remove_file(&bin);
            let _ = fs::remove_file(&meta);
            xor(&mut data);
            let _ = crate::safefs::write_verified(path, &data, false);
            return Err(e);
        }
        // Sans ce droit, l'interface (non administrateur) ne pourrait pas
        // afficher ce que le service a isolé. Un échec n'annule rien :
        // l'élément est isolé et le service réessaie à son démarrage.
        if self.dir == Self::default_dir() {
            let _ = crate::safefs::share_read_only(&meta);
        }
        Ok(entry)
    }

    /// Rend les fiches (`.json`) lisibles par les utilisateurs, y compris celles
    /// créées par une version antérieure à la 0.24.1. Les contenus (`.bin`)
    /// gardent leurs droits. Renvoie les erreurs éventuelles.
    pub fn share_metadata(&self) -> Vec<String> {
        let items = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) => return vec![format!("{} : {e}", self.dir.display())],
        };
        items
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
            .filter_map(|p| crate::safefs::share_read_only(&p).err().map(|e| format!("{} : {e}", p.display())))
            .collect()
    }

    /// Liste les éléments lisibles, du plus ancien au plus récent.
    pub fn list(&self) -> io::Result<Vec<QuarantineEntry>> {
        Ok(self.contents()?.entries)
    }

    /// Tout le contenu, du plus ancien au plus récent. Un élément illisible est
    /// signalé à part : il ne doit jamais empêcher d'afficher les autres.
    pub fn contents(&self) -> io::Result<Contents> {
        let mut out = Contents::default();
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") || !e.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            match fs::read(&p) {
                Ok(data) => out.entries.extend(serde_json::from_slice::<QuarantineEntry>(&data)),
                // Restauré ou supprimé pendant la lecture.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {
                    let id = p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                    out.locked.push(LockedEntry { quarantined_at: time_from_id(&id), id });
                }
            }
        }
        out.entries.sort_by(|a, b| a.quarantined_at.cmp(&b.quarantined_at).then(a.id.cmp(&b.id)));
        out.locked.sort_by(|a, b| a.quarantined_at.cmp(&b.quarantined_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Restaure un élément vers `dest` (ou son emplacement d'origine). Refuse
    /// d'écraser un fichier existant.
    pub fn restore(&self, id: &str, dest: Option<&Path>) -> io::Result<PathBuf> {
        self.restore_with(id, dest, crate::safefs::read_with_owner)
    }

    /// `read` lit la fiche et dit si elle a été écrite par le système.
    fn restore_with(&self, id: &str, dest: Option<&Path>, read: impl Fn(&Path) -> io::Result<(Vec<u8>, bool)>) -> io::Result<PathBuf> {
        if id.is_empty() || id.contains(['/', '\\', '.']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "identifiant invalide"));
        }
        let meta = self.dir.join(format!("{id}.json"));
        let bin = self.dir.join(format!("{id}.bin"));
        let (json, by_system) = read(&meta)?;
        let entry: QuarantineEntry = serde_json::from_slice(&json).map_err(io::Error::other)?;
        let target = dest.map(Path::to_path_buf).unwrap_or(entry.original_path.clone());
        // Le dossier de quarantaine accepte des dépôts d'utilisateurs : un faux
        // élément pourrait viser un dossier système. Sans destination choisie
        // explicitement, on refuse de restaurer dans un dossier protégé, sauf si
        // la fiche a été écrite par le service (un programme installé dans
        // Program Files doit pouvoir y revenir).
        if dest.is_none() && !by_system && is_protected_location(&target) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} est dans un dossier protégé : choisissez une autre destination", target.display()),
            ));
        }
        if target.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} existe déjà", target.display()),
            ));
        }
        let mut data = fs::read(&bin)?;
        xor(&mut data);
        if sha256_hex(&data) != entry.sha256 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "contenu altéré dans la quarantaine"));
        }
        crate::safefs::write_verified(&target, &data, false)?;
        fs::remove_file(&bin)?;
        fs::remove_file(&meta)?;
        Ok(target)
    }

    /// Fiche d'un élément.
    pub fn entry(&self, id: &str) -> io::Result<QuarantineEntry> {
        if id.is_empty() || id.contains(['/', '\\', '.']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "identifiant invalide"));
        }
        serde_json::from_slice(&fs::read(self.dir.join(format!("{id}.json")))?).map_err(io::Error::other)
    }

    /// Supprime définitivement un élément.
    pub fn delete(&self, id: &str) -> io::Result<()> {
        if id.is_empty() || id.contains(['/', '\\', '.']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "identifiant invalide"));
        }
        fs::remove_file(self.dir.join(format!("{id}.bin")))?;
        fs::remove_file(self.dir.join(format!("{id}.json")))
    }
}

/// Dossiers où une restauration automatique est refusée (Windows, programmes,
/// données communes). Sous Linux (tests) : variable `NGUBA_PROTECTED_DIRS`.
pub fn is_protected_location(p: &Path) -> bool {
    let mut roots: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        for v in ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles"] {
            if let Some(x) = std::env::var_os(v) {
                roots.push(PathBuf::from(x));
            }
        }
        roots.push(PathBuf::from(r"C:\Windows"));
        roots.push(PathBuf::from(r"C:\Program Files"));
    }
    if let Some(x) = std::env::var_os("NGUBA_PROTECTED_DIRS") {
        roots.extend(std::env::split_paths(&x));
    }
    let k = crate::safefs::normalize(p);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    // Un chemin relatif ou avec « .. » est refusé d'office.
    if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return true;
    }
    roots.iter().any(|r| {
        let rk = crate::safefs::normalize(r);
        !rk.is_empty() && (k == rk || (k.starts_with(&rk) && k[rk.len()..].starts_with(sep)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{test_support::eicar, Engine};

    #[test]
    fn quarantine_roundtrip() {
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let file = work.path().join("test.com");
        fs::write(&file, eicar()).unwrap();

        let engine = Engine::new().unwrap();
        let det = engine.scan_bytes(&eicar()).unwrap();
        let entry = q.add(&file, &det).unwrap();
        assert!(!file.exists());
        assert_eq!(entry.rules, vec!["nguba/eicar:EICAR_Test_File"]);

        // Le contenu stocké ne doit plus être reconnu comme EICAR.
        let stored = fs::read(q.dir().join(format!("{}.bin", entry.id))).unwrap();
        assert!(engine.scan_bytes(&stored).unwrap().is_empty());

        assert_eq!(q.list().unwrap().len(), 1);
        let restored = q.restore(&entry.id, None).unwrap();
        assert_eq!(fs::read(restored).unwrap(), eicar());
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_refuses_overwrite_and_bad_ids() {
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let file = work.path().join("x.bin");
        fs::write(&file, b"abc").unwrap();
        let entry = q.add(&file, &[]).unwrap();
        fs::write(&file, b"nouveau").unwrap();
        assert!(q.restore(&entry.id, None).is_err());
        assert!(q.restore("../etc", None).is_err());
        q.delete(&entry.id).unwrap();
        assert!(q.list().unwrap().is_empty());
    }

    /// Attaque : un utilisateur dépose un faux élément dont l'emplacement
    /// d'origine est un dossier système, puis attend qu'un administrateur
    /// clique « Restaurer » (fenêtre UAC).
    #[test]
    fn forged_entry_cannot_restore_into_protected_dir() {
        let work = tempfile::tempdir().unwrap();
        let system = work.path().join("Windows");
        fs::create_dir(&system).unwrap();
        std::env::set_var("NGUBA_PROTECTED_DIRS", &system);
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let mut payload = b"MZ dll piegee".to_vec();
        let entry = QuarantineEntry {
            id: "faux-1".into(),
            original_path: system.join("version.dll"),
            sha256: sha256_hex(&payload),
            size: payload.len() as u64,
            rules: vec![],
            quarantined_at: 1,
        };
        xor(&mut payload);
        fs::write(q.dir().join("faux-1.bin"), &payload).unwrap();
        fs::write(q.dir().join("faux-1.json"), serde_json::to_vec(&entry).unwrap()).unwrap();
        // Fiche écrite par un utilisateur ordinaire (l'essai Windows vérifie la
        // lecture du vrai propriétaire avec un compte standard).
        let by = |system: bool| move |p: &Path| Ok((fs::read(p)?, system));
        let err = q.restore_with("faux-1", None, by(false)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!system.join("version.dll").exists());
        // La même fiche écrite par le service : le programme revient à sa place.
        q.restore_with("faux-1", None, by(true)).unwrap();
        assert!(system.join("version.dll").exists());
        // Chemin relatif ou avec « .. » : refusé aussi.
        assert!(is_protected_location(Path::new("relatif.dll")));
        assert!(is_protected_location(&work.path().join("a").join("..").join("Windows").join("x.dll")));
    }

    #[test]
    fn date_is_read_from_the_id() {
        assert_eq!(time_from_id("0123456789abcdef-1766380800000000042"), 1_766_380_800);
        assert_eq!(time_from_id("faux-1"), 0);
        assert_eq!(time_from_id(""), 0);
        assert_eq!(time_from_id("é"), 0);
    }

    /// Bogue de la 0.24.0 : une seule fiche écrite par le service, illisible
    /// pour l'utilisateur, faisait échouer toute la page Quarantaine.
    #[cfg(unix)]
    #[test]
    fn unreadable_entry_does_not_hide_the_others() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let mut ids = Vec::new();
        for name in ["a.exe", "b.exe"] {
            let f = work.path().join(name);
            fs::write(&f, name).unwrap();
            ids.push(q.add(&f, &[]).unwrap().id);
        }
        let meta = q.dir().join(format!("{}.json", ids[0]));
        fs::set_permissions(&meta, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&meta).is_ok() {
            return; // root lit tout : rien à vérifier
        }
        let c = q.contents().unwrap();
        assert_eq!(c.entries.iter().map(|e| &e.id).collect::<Vec<_>>(), [&ids[1]]);
        assert_eq!(c.locked.len(), 1);
        assert_eq!(c.locked[0].id, ids[0]);
        assert!(c.locked[0].quarantined_at > 0);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_through_swapped_folder_is_refused() {
        let work = tempfile::tempdir().unwrap();
        let system = work.path().join("system");
        fs::create_dir(&system).unwrap();
        fs::write(system.join("important.dll"), b"systeme").unwrap();
        let docs = work.path().join("docs");
        fs::create_dir(&docs).unwrap();
        std::os::unix::fs::symlink(&system, docs.join("dl")).unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        assert!(q.add(&docs.join("dl").join("important.dll"), &[]).is_err());
        assert_eq!(fs::read(system.join("important.dll")).unwrap(), b"systeme");
        assert!(q.list().unwrap().is_empty());
    }
}

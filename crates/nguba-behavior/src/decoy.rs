//! **Fichiers pièges** (leurres, « honeytokens ») contre les agents
//! d'attaque automatisés.
//!
//! Microsoft recommande de tendre aux agents comme ARTEX des cibles
//! attirantes mais sans valeur : une fausse clé SSH, de faux identifiants
//! cloud, un faux fichier de mots de passe. Personne n'a de raison légitime
//! d'ouvrir ces fichiers (ils sont cachés) ; un programme qui les ouvre est
//! en train de fouiller l'ordinateur. C'est une alerte de très haute
//! confiance, et l'agent qui croit avoir trouvé un secret s'arrête souvent
//! sur ce « faux succès ».
//!
//! Garanties :
//! - un leurre n'est **jamais** créé à la place d'un fichier existant ;
//! - les noms choisis ne sont lus par aucun outil réel (ssh, aws...) :
//!   `id_rsa.bak`, `credentials.bak`, ce qui ne gêne aucun logiciel ;
//! - le contenu est faux (clés générées au hasard, format plausible).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decoy {
    pub path: PathBuf,
    /// `ssh`, `cloud`, `passwords`, `env`
    pub kind: String,
    pub created: u64,
    /// Jeton unique glissé dans le faux secret (pour le reconnaître s'il réapparaît).
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecoySet {
    pub decoys: Vec<Decoy>,
}

/// Générateur pseudo-aléatoire simple (splitmix64) : le hasard vient de l'appelant.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn pick(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n).map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize] as char).collect()
    }
}

const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Contenu d'un leurre et son jeton.
pub fn content(kind: &str, seed: u64) -> (String, String) {
    let mut r = Rng(seed);
    match kind {
        "ssh" => {
            let token = r.pick(B64, 24);
            let mut body = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
            body.push_str(&format!("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn{token}\n"));
            for _ in 0..24 {
                body.push_str(&r.pick(B64, 70));
                body.push('\n');
            }
            body.push_str("-----END OPENSSH PRIVATE KEY-----\n");
            (body, token)
        }
        "cloud" => {
            let id = format!("AKIA{}", r.pick(UPPER_DIGITS, 16));
            let secret = r.pick(B64, 40);
            (format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\nregion = eu-west-3\n\n[prod-backup]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n", r.pick(UPPER_DIGITS, 16), r.pick(B64, 40)), id)
        }
        "env" => {
            let token = format!("sk-proj-{}", r.pick(ALNUM, 48));
            (format!("DATABASE_URL=postgres://admin:{}@db.internal:5432/prod\nOPENAI_API_KEY={token}\nSTRIPE_SECRET_KEY=sk_live_{}\nJWT_SECRET={}\n", r.pick(ALNUM, 18), r.pick(ALNUM, 32), r.pick(ALNUM, 40)), token)
        }
        _ => {
            let token = r.pick(ALNUM, 14);
            (
                format!(
                    "Sauvegarde des comptes\n\nMessagerie : {}@gmail.com / {}\nBanque en ligne : identifiant {} / {}\nBox Internet admin : admin / {}\nVPN travail : e.durand / {token}\n",
                    r.pick(b"abcdefghijklmnopqrstuvwxyz", 8),
                    r.pick(ALNUM, 12),
                    r.pick(b"0123456789", 10),
                    r.pick(ALNUM, 10),
                    r.pick(ALNUM, 12)
                ),
                token,
            )
        }
    }
}

/// Leurres prévus dans un profil utilisateur : (chemin, type).
pub fn planned(profile: &Path) -> Vec<(PathBuf, &'static str)> {
    vec![
        (profile.join(".ssh").join("id_rsa.bak"), "ssh"),
        (profile.join(".aws").join("credentials.bak"), "cloud"),
        (profile.join("Documents").join("comptes-sauvegarde.txt"), "passwords"),
        (profile.join(".config").join("old-project").join(".env"), "env"),
    ]
}

impl DecoySet {
    pub fn load(file: &Path) -> Self {
        std::fs::read(file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap_or_default())?;
        std::fs::rename(tmp, file)
    }

    /// Crée les leurres manquants d'un profil. Ne remplace jamais un fichier
    /// existant qui n'est pas l'un de nos leurres. Renvoie les leurres créés.
    pub fn ensure(&mut self, profile: &Path, now: u64, seed: u64) -> Vec<Decoy> {
        let mut made = Vec::new();
        for (i, (path, kind)) in planned(profile).into_iter().enumerate() {
            if self.decoys.iter().any(|d| d.path == path) && path.exists() {
                continue;
            }
            if path.exists() {
                continue; // fichier de l'utilisateur : on n'y touche pas
            }
            let (body, token) = content(kind, seed.wrapping_add(i as u64 * 7919).wrapping_mul(31));
            if let Some(dir) = path.parent() {
                if std::fs::create_dir_all(dir).is_err() {
                    continue;
                }
            }
            // Création exclusive : échoue si le fichier est apparu entre-temps.
            let ok = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).and_then(|mut f| {
                use std::io::Write;
                f.write_all(body.as_bytes())
            });
            if ok.is_err() {
                continue;
            }
            hide(&path);
            self.decoys.retain(|d| d.path != path);
            let d = Decoy { path, kind: kind.into(), created: now, token };
            self.decoys.push(d.clone());
            made.push(d);
        }
        made
    }

    /// Retire les leurres (désactivation). Ne supprime que les fichiers dont
    /// le contenu contient encore notre jeton.
    pub fn remove_all(&mut self) -> usize {
        let mut n = 0;
        for d in &self.decoys {
            let ours = std::fs::read_to_string(&d.path).map(|s| s.contains(&d.token)).unwrap_or(false);
            if ours && std::fs::remove_file(&d.path).is_ok() {
                n += 1;
            }
        }
        self.decoys.clear();
        n
    }

    /// Chemins surveillés, en minuscules.
    pub fn watch_list(&self) -> Vec<String> {
        self.decoys.iter().map(|d| d.path.to_string_lossy().to_lowercase()).collect()
    }

    pub fn find(&self, path_lower: &str) -> Option<&Decoy> {
        self.decoys.iter().find(|d| d.path.to_string_lossy().to_lowercase() == path_lower)
    }
}

#[cfg(windows)]
fn hide(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // FILE_ATTRIBUTE_HIDDEN (2) : invisible dans l'Explorateur, visible pour un agent qui fouille.
    unsafe extern "system" {
        fn SetFileAttributesW(name: *const u16, attrs: u32) -> i32;
    }
    // SAFETY: chaîne UTF-16 terminée par zéro.
    unsafe {
        SetFileAttributesW(w.as_ptr(), 2);
    }
}
#[cfg(not(windows))]
fn hide(_path: &Path) {}

/// Programmes qui ouvrent des fichiers sans intention de les lire :
/// indexation, antivirus, synchronisation, sauvegarde, Explorateur.
pub fn benign_opener(image: &str) -> bool {
    let b = crate::agentic::base(image);
    matches!(
        b.as_str(),
        "searchprotocolhost.exe" | "searchindexer.exe" | "searchfilterhost.exe" | "msmpeng.exe" | "mpdefendercoreservice.exe" | "nissrv.exe"
            | "explorer.exe" | "onedrive.exe" | "filecoauth.exe" | "dropbox.exe" | "googledrivefs.exe" | "icloudckks.exe" | "idrive.exe"
            | "backblaze.exe" | "bzfilelist.exe" | "bztransmit64.exe" | "wbengine.exe" | "sdclt.exe" | "filehistory.exe" | "vssvc.exe"
            | "system" | "registry" | "svchost.exe" | "dllhost.exe" | "smartscreen.exe" | "compattelrunner.exe" | "tiworker.exe"
    ) || b.starts_with("nguba")
}

/// Explication d'un piège déclenché.
pub fn explain(kind: &str, program: &str) -> (String, String) {
    let what = match kind {
        "ssh" => "une fausse clé SSH",
        "cloud" => "de faux identifiants de cloud (AWS)",
        "env" => "un faux fichier de secrets d'application (.env)",
        _ => "un faux fichier de mots de passe",
    };
    (
        format!("Fichier piège ouvert par « {program} »"),
        format!(
            "« {program} » a ouvert {what} placé en leurre par Nguba. Aucun logiciel normal n'a de raison de l'ouvrir : un programme fouille vos fichiers à la recherche de secrets. C'est le comportement des voleurs d'identifiants et des agents d'attaque automatisés (ARTEX). Si ce n'est pas vous qui l'avez ouvert, considérez vos vrais mots de passe comme exposés."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_without_overwriting() {
        let dir = tempfile::tempdir().unwrap();
        let prof = dir.path();
        std::fs::create_dir_all(prof.join(".ssh")).unwrap();
        std::fs::write(prof.join(".ssh").join("id_rsa.bak"), "MA VRAIE CLE").unwrap();
        let mut set = DecoySet::default();
        let made = set.ensure(prof, 100, 42);
        assert_eq!(made.len(), 3);
        assert_eq!(std::fs::read_to_string(prof.join(".ssh").join("id_rsa.bak")).unwrap(), "MA VRAIE CLE");
        let aws = std::fs::read_to_string(prof.join(".aws").join("credentials.bak")).unwrap();
        assert!(aws.contains("aws_access_key_id = AKIA"));
        let d = set.decoys.iter().find(|d| d.kind == "cloud").unwrap();
        assert!(aws.contains(&d.token));
        // Deuxième passage : rien de nouveau.
        assert!(set.ensure(prof, 200, 43).is_empty());
        let file = prof.join("decoys.json");
        set.save(&file).unwrap();
        let mut back = DecoySet::load(&file);
        assert_eq!(back.decoys.len(), 3);
        assert!(back.find(&prof.join(".aws").join("credentials.bak").to_string_lossy().to_lowercase()).is_some());
        // Retrait : seulement nos fichiers.
        std::fs::write(prof.join("Documents").join("comptes-sauvegarde.txt"), "modifié par l'utilisateur").unwrap();
        assert_eq!(back.remove_all(), 2);
        assert!(prof.join("Documents").join("comptes-sauvegarde.txt").exists());
        assert!(prof.join(".ssh").join("id_rsa.bak").exists());
    }

    #[test]
    fn contents_differ_by_seed() {
        assert_ne!(content("ssh", 1).1, content("ssh", 2).1);
        assert!(content("env", 3).0.contains("OPENAI_API_KEY=sk-proj-"));
        assert!(benign_opener(r"C:\Windows\System32\SearchProtocolHost.exe"));
        assert!(!benign_opener(r"C:\Users\a\AppData\Local\Temp\x.exe"));
    }
}

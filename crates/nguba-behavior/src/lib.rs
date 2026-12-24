//! Analyse comportementale : repérer un programme qui se comporte comme un
//! rançongiciel, même s'il n'est connu d'aucune règle.
//!
//! On reçoit le flux des opérations sur les fichiers (écriture, création,
//! renommage, suppression), attribuées si possible à un processus. Pour
//! chaque « acteur » (processus, ou dossier si le processus est inconnu), on
//! calcule un score sur une fenêtre glissante de 30 secondes :
//!
//! | Indice | Points |
//! |---|---|
//! | fichier-piège (canari) modifié, renommé ou supprimé | 100 |
//! | beaucoup de fichiers *existants* modifiés, renommés ou supprimés (≥ 20 / ≥ 50) | 20 / 40 |
//! | contenu devenu aléatoire (chiffré) ou en-tête incohérent avec l'extension | 6 par fichier (max 60) |
//! | renommages massifs vers une même nouvelle extension (≥ 5 / ≥ 20) | 30 / 50 |
//! | extension typique de rançongiciel (.locked, .encrypted...) | 25 par extension (max 50) |
//! | note de rançon créée (1 dossier / ≥ 3 dossiers) | 30 / 50 |
//!
//! Score ≥ 60 : alerte. Score ≥ 100 : blocage (arrêt du processus).
//!
//! Un rançongiciel détruit des fichiers qui existaient avant lui. Un logiciel
//! d'archives, un navigateur ou un installateur écrit des fichiers *nouveaux*.
//! On retient donc qui a créé chaque fichier : ce qu'un programme fait de ses
//! propres fichiers neufs ne compte pas. Un rançongiciel qui écrit des copies
//! chiffrées puis efface les originaux reste reconnu : chaque original effacé
//! « réactive » une copie au contenu suspect.

pub mod agentic;
pub mod aiconfig;
pub mod decoy;
pub mod exploit;
mod hidden;
mod intrusion;
pub mod logons;
pub mod posture;
pub mod promptguard;
pub mod script;

use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const ALERT_SCORE: u32 = 60;
pub const BLOCK_SCORE: u32 = 100;
const WINDOW: Duration = Duration::from_secs(30);
/// Durée pendant laquelle un fichier reste « neuf » après la dernière opération de son créateur.
const NEW_FILE_TTL: Duration = Duration::from_secs(600);
/// Un fichier créé par un programme inconnu (attribution pas encore reçue) est
/// admis comme neuf pour n'importe quel programme pendant ce court délai.
const UNKNOWN_CREATOR_TTL: Duration = Duration::from_secs(60);
/// Nombre maximal de fichiers neufs retenus.
const MAX_NEW_FILES: usize = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOp {
    Create,
    Write,
    Rename { from: PathBuf },
    Delete,
}

/// Une opération sur un fichier.
#[derive(Debug, Clone)]
pub struct FileActivity {
    pub pid: Option<u32>,
    pub image: Option<PathBuf>,
    pub op: FileOp,
    pub path: PathBuf,
    pub at: Instant,
}

/// Ce qu'on sait du contenu d'un fichier (lu juste après l'écriture).
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    /// Entropie de Shannon des premiers octets (0 à 8 bits/octet).
    pub entropy: f64,
    /// L'en-tête ne correspond pas au format annoncé par l'extension.
    pub magic_mismatch: bool,
    /// En-tête absent, mais remplacé par des zéros ou du texte lisible : normal
    /// pour un fichier neuf en cours d'écriture, pas pour un document existant.
    pub blanked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Alert,
    Block,
}

/// Qui est soupçonné.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Actor {
    Process { pid: u32 },
    Folder { path: PathBuf },
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub actor: Actor,
    pub image: Option<PathBuf>,
    pub level: Level,
    pub score: u32,
    pub reasons: Vec<String>,
    /// Quelques fichiers touchés, pour le journal.
    pub samples: Vec<PathBuf>,
}

/// Une opération retenue dans la fenêtre d'analyse.
struct Event {
    at: Instant,
    op: FileOp,
    path: PathBuf,
    probe: Option<Probe>,
    /// L'opération touche un fichier que l'acteur n'a pas créé lui-même.
    existing: bool,
}

#[derive(Default)]
struct ActorState {
    image: Option<PathBuf>,
    canary: u32,
    events: VecDeque<Event>,
    reported: Option<Level>,
}

pub struct Analyzer {
    actors: HashMap<Actor, ActorState>,
    canaries: HashSet<PathBuf>,
    /// Fichiers neufs : créateur et dernière opération.
    created: HashMap<PathBuf, (Actor, Instant)>,
    /// Fichiers existants effacés depuis peu, par n'importe quel programme : une
    /// attaque peut partager le travail entre plusieurs processus.
    gone: HashMap<PathBuf, Instant>,
}

/// Extensions de fichiers « texte » : leur contenu n'est jamais aléatoire.
const LOW_ENTROPY_EXT: &[&str] = &["txt", "csv", "log", "md", "html", "htm", "xml", "json", "rtf", "ini", "bmp", "svg", "ps1", "bat", "py", "js", "css", "sql", "tex"];

/// Extensions laissées par des rançongiciels connus.
const RANSOM_EXT: &[&str] = &[
    "locked", "encrypted", "enc", "crypt", "crypted", "crypto", "cry", "lock", "lockbit", "wncry", "wnry",
    "locky", "zepto", "cerber", "cerber3", "ryk", "ryuk", "conti", "phobos", "djvu", "stop", "aes256",
    "pay", "ransom", "hive", "akira", "blackcat", "babyk", "clop", "makop", "medusa", "rhysida",
];

/// Extensions des formats compressés : remplacer `x.log` par `x.log.gz` est banal.
const ARCHIVE_EXT: &[&str] = &["zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "br", "cab", "tar"];

/// Extensions courantes qui ne trahissent pas un renommage malveillant.
const COMMON_EXT: &[&str] = &["tmp", "temp", "bak", "old", "part", "crdownload", "download", "partial", "swp", "lnk", "log", "txt"];

impl Default for Analyzer {
    fn default() -> Self {
        Self::new()
    }
}

fn ext_of(p: &Path) -> Option<String> {
    p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase)
}

/// Le nom ressemble-t-il à une note de rançon ?
pub fn is_ransom_note(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    let n = name.to_ascii_lowercase();
    let ext_ok = matches!(ext_of(path).as_deref(), Some("txt" | "html" | "htm" | "hta" | "rtf" | "url"));
    let hints = ["decrypt", "restore", "recover", "how_to", "how-to", "howto", "ransom", "readme_for", "your_files", "files_encrypted", "unlock", "!!!"];
    ext_ok && hints.iter().any(|h| n.contains(h))
}

impl Analyzer {
    pub fn new() -> Self {
        Self { actors: HashMap::new(), canaries: HashSet::new(), created: HashMap::new(), gone: HashMap::new() }
    }

    /// Déclare des fichiers-pièges : personne ne doit jamais y toucher.
    pub fn add_canary(&mut self, path: PathBuf) {
        self.canaries.insert(path);
    }

    pub fn is_canary(&self, path: &Path) -> bool {
        self.canaries.contains(path)
    }

    /// Le fichier est-il neuf pour cet acteur (créé par lui il y a peu) ?
    fn is_new_for(&self, path: &Path, actor: &Actor, now: Instant) -> bool {
        self.created.get(path).is_some_and(|(by, at)| {
            let age = now.saturating_duration_since(*at);
            (by == actor && age <= NEW_FILE_TTL) || (matches!(by, Actor::Folder { .. }) && age <= UNKNOWN_CREATOR_TTL)
        })
    }

    /// Suit la création des fichiers. Renvoie `true` si l'opération touche un
    /// fichier existant (non créé par cet acteur).
    fn track(&mut self, a: &FileActivity, actor: &Actor) -> bool {
        if self.created.len() > MAX_NEW_FILES {
            self.created.retain(|_, (_, t)| a.at.saturating_duration_since(*t) <= UNKNOWN_CREATOR_TTL);
            if self.created.len() > MAX_NEW_FILES {
                self.created.clear();
            }
        }
        let mine = |s: &Self, p: &Path| s.is_new_for(p, actor, a.at);
        match &a.op {
            FileOp::Create => {
                self.created.insert(a.path.clone(), (actor.clone(), a.at));
                false
            }
            FileOp::Write => {
                let new = mine(self, &a.path);
                if new {
                    self.created.insert(a.path.clone(), (actor.clone(), a.at));
                }
                !new
            }
            FileOp::Delete => {
                let new = mine(self, &a.path);
                self.created.remove(&a.path);
                if !new {
                    if self.gone.len() >= MAX_NEW_FILES {
                        self.gone.clear();
                    }
                    self.gone.insert(a.path.clone(), a.at);
                }
                !new
            }
            FileOp::Rename { from } => {
                let new = mine(self, from);
                self.created.remove(from);
                if new {
                    self.created.insert(a.path.clone(), (actor.clone(), a.at));
                } else {
                    self.created.remove(&a.path);
                }
                !new
            }
        }
    }

    /// Enregistre une opération et renvoie un verdict si le seuil d'alerte ou
    /// de blocage vient d'être franchi pour cet acteur.
    pub fn observe(&mut self, a: FileActivity, probe: Option<Probe>) -> Option<Verdict> {
        let actor = match a.pid {
            Some(pid) => Actor::Process { pid },
            None => Actor::Folder { path: a.path.parent().map(Path::to_path_buf).unwrap_or_default() },
        };
        // Toucher un fichier-piège : écriture/renommage = blocage ; simple
        // suppression = alerte (l'utilisateur peut supprimer un dossier entier).
        let canary_hit = if self.canaries.contains(&a.path) || matches!(&a.op, FileOp::Rename { from } if self.canaries.contains(from)) {
            if a.op == FileOp::Delete { 60 } else { 100 }
        } else {
            0
        };

        let existing = self.track(&a, &actor);
        let st = self.actors.entry(actor.clone()).or_default();
        if a.image.is_some() {
            st.image = a.image.clone();
        }
        st.events.push_back(Event { at: a.at, op: a.op, path: a.path, probe, existing });
        while st.events.front().is_some_and(|e| a.at.duration_since(e.at) > WINDOW) {
            st.events.pop_front();
        }
        if st.events.len() > 5000 {
            st.events.pop_front();
        }

        st.canary = st.canary.max(canary_hit);
        let (score, reasons) = score(st, st.canary, &self.gone);
        let level = if score >= BLOCK_SCORE {
            Level::Block
        } else if score >= ALERT_SCORE {
            Level::Alert
        } else {
            return None;
        };
        if st.reported.is_some_and(|r| r >= level) {
            return None; // déjà signalé à ce niveau
        }
        st.reported = Some(level);
        let mut samples: Vec<PathBuf> = st.events.iter().rev().map(|e| e.path.clone()).collect();
        samples.dedup();
        samples.truncate(5);
        Some(Verdict { actor, image: st.image.clone(), level, score, reasons, samples })
    }

    /// Oublie les acteurs inactifs depuis plus de la fenêtre d'analyse.
    pub fn prune(&mut self, now: Instant) {
        self.actors.retain(|_, s| s.events.back().is_some_and(|e| now.saturating_duration_since(e.at) <= WINDOW * 4));
        self.created.retain(|_, (_, t)| now.saturating_duration_since(*t) <= NEW_FILE_TTL);
        self.gone.retain(|_, t| now.saturating_duration_since(*t) <= WINDOW);
    }
}

fn score(st: &ActorState, canary_hit: u32, gone: &HashMap<PathBuf, Instant>) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if canary_hit > 0 {
        score += canary_hit;
        reasons.push(if canary_hit >= 100 { "fichier-piège modifié".into() } else { "fichier-piège supprimé".into() });
    }

    // Effacé il y a peu, par ce programme ou par un complice.
    let latest = st.events.back().map(|e| e.at);
    let is_gone = |p: &Path| gone.get(p).is_some_and(|t| latest.is_some_and(|l| l.saturating_duration_since(*t) <= WINDOW));

    // Fichiers existants touchés (les fichiers neufs de l'acteur ne comptent pas).
    let mut victims: HashSet<&Path> = HashSet::new();
    let mut deleted: HashSet<&Path> = HashSet::new();
    for e in st.events.iter().filter(|e| e.existing) {
        victims.insert(&e.path);
        match &e.op {
            FileOp::Rename { from } => {
                victims.insert(from);
            }
            FileOp::Delete => {
                deleted.insert(&e.path);
            }
            _ => {}
        }
    }
    // Fichier neuf déplacé sous un nom de document sans en avoir le contenu :
    // c'est l'original, écrasé par sa copie chiffrée, qui est la victime.
    for e in st.events.iter().filter(|e| !e.existing && matches!(e.op, FileOp::Rename { .. })) {
        if e.probe.is_some_and(|p| p.magic_mismatch) {
            victims.insert(&e.path);
        }
    }
    // Un renommage touche un seul fichier, connu sous deux noms.
    let renamed: HashSet<&Path> = st.events.iter().filter(|e| e.existing).filter_map(|e| if let FileOp::Rename { from } = &e.op { Some(from.as_path()) } else { None }).collect();
    let n = victims.len() - renamed.len();
    if n >= 20 {
        score += if n >= 50 { 40 } else { 20 };
        reasons.push(format!("{n} fichiers existants modifiés en 30 s"));
    }

    // Contenu devenu aléatoire / en-tête incohérent. Seul le dernier état connu
    // compte : un fichier en cours d'écriture peut être incomplet un instant.
    let mut last: HashMap<&Path, (&FileOp, Probe)> = HashMap::new();
    for e in &st.events {
        if let (FileOp::Write | FileOp::Create | FileOp::Rename { .. }, Some(p)) = (&e.op, e.probe) {
            last.insert(&e.path, (&e.op, p));
        }
    }
    let odd = |p: &Path, pr: &Probe| pr.magic_mismatch || (pr.entropy > 7.2 && ext_of(p).is_some_and(|e| LOW_ENTROPY_EXT.contains(&e.as_str())));
    // Copie chiffrée `facture.pdf.xyz` d'un original effacé `facture.pdf`.
    let copy_ext = |p: &Path| -> Option<String> {
        let e = ext_of(p)?;
        (is_gone(&p.with_extension("")) && !COMMON_EXT.contains(&e.as_str()) && !ARCHIVE_EXT.contains(&e.as_str())).then_some(e)
    };
    let (mut hit, mut paired, mut fresh) = (0usize, 0usize, 0usize);
    for (p, (op, pr)) in &last {
        if victims.contains(p) {
            // `notes.txt` devenu `notes.txt.xyz` au contenu aléatoire.
            let was_text = matches!(op, FileOp::Rename { from } if pr.entropy > 7.2 && ext_of(from).is_some_and(|e| LOW_ENTROPY_EXT.contains(&e.as_str())) && !ext_of(p).is_some_and(|e| ARCHIVE_EXT.contains(&e.as_str())));
            // Le même fichier sous son ancien nom ne compte qu'une fois.
            let counted = matches!(op, FileOp::Rename { from } if last.get(from.as_path()).is_some_and(|(_, b)| odd(from, b)));
            hit += (!counted && (odd(p, pr) || pr.blanked || was_text)) as usize;
        } else if (odd(p, pr) && is_gone(p)) || (pr.entropy > 7.2 && copy_ext(p).is_some()) {
            paired += 1;
        } else if odd(p, pr) {
            fresh += 1;
        }
    }
    let suspicious = hit + paired + fresh.min(deleted.len().saturating_sub(paired));
    if suspicious > 0 {
        score += (suspicious as u32 * 6).min(60);
        reasons.push(format!("{suspicious} fichier(s) au contenu chiffré"));
    }

    // Renommages (ou copies suivies de l'effacement de l'original) vers une
    // même nouvelle extension.
    let mut new_ext: HashMap<String, HashSet<&Path>> = HashMap::new();
    let mut ransom_exts = HashSet::new();
    for ev in &st.events {
        let Some(e) = ext_of(&ev.path) else { continue };
        let ransom = RANSOM_EXT.contains(&e.as_str());
        match &ev.op {
            FileOp::Rename { from } if ev.existing => {
                if ext_of(from).as_deref() == Some(e.as_str()) {
                    continue;
                }
                if ransom {
                    ransom_exts.insert(e.clone());
                }
                // Vers un format courant dont le contenu est correct (.jpeg en .jpg...) : banal.
                let usual = is_known_format(&e) && !ev.probe.is_some_and(|pr| odd(&ev.path, &pr));
                if !COMMON_EXT.contains(&e.as_str()) && !usual {
                    new_ext.entry(e).or_default().insert(&ev.path);
                }
            }
            FileOp::Create | FileOp::Write => {
                // `Cargo.lock` ou `yarn.lock` sont banals ; `facture.pdf.lock` ne l'est pas.
                let original = ev.path.with_extension("");
                if ransom && ext_of(&original).is_some_and(|x| is_known_format(&x)) && (victims.contains(ev.path.as_path()) || victims.contains(original.as_path()) || is_gone(&original)) {
                    ransom_exts.insert(e.clone());
                }
                if copy_ext(&ev.path).is_some() {
                    new_ext.entry(e).or_default().insert(&ev.path);
                }
            }
            _ => {}
        }
    }
    if let Some((e, n)) = new_ext.iter().map(|(e, s)| (e, s.len())).max_by_key(|(_, n)| *n) {
        if n >= 20 {
            score += 50;
            reasons.push(format!("{n} fichiers renommés en .{e}"));
        } else if n >= 5 {
            score += 30;
            reasons.push(format!("{n} fichiers renommés en .{e}"));
        }
    }
    if !ransom_exts.is_empty() {
        score += (ransom_exts.len() as u32 * 25).min(50);
        let mut v: Vec<_> = ransom_exts.into_iter().collect();
        v.sort();
        reasons.push(format!("extension de rançongiciel : .{}", v.join(", .")));
    }

    // Notes de rançon : la même note est déposée dans chaque dossier (une
    // documentation contient au contraire des pages de noms différents).
    let mut notes: HashMap<String, HashSet<&Path>> = HashMap::new();
    for e in &st.events {
        if matches!(e.op, FileOp::Create | FileOp::Write) && is_ransom_note(&e.path) {
            if let (Some(n), Some(d)) = (e.path.file_name(), e.path.parent()) {
                notes.entry(n.to_string_lossy().to_lowercase()).or_default().insert(d);
            }
        }
    }
    let dirs = notes.values().map(HashSet::len).max().unwrap_or(0);
    if dirs >= 3 {
        score += 50;
        reasons.push(format!("notes de rançon dans {dirs} dossiers"));
    } else if dirs > 0 {
        score += 30;
        reasons.push("note de rançon créée".into());
    }

    (score, reasons)
}

/// Entropie de Shannon (bits par octet).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Format courant (document, image, archive, texte...) reconnu à son extension.
fn is_known_format(ext: &str) -> bool {
    LOW_ENTROPY_EXT.contains(&ext) || magic_matches(ext, &[0xEE; 16]).is_some()
}

/// L'en-tête correspond-il à l'extension ? (`None` si format non vérifiable)
pub fn magic_matches(ext: &str, head: &[u8]) -> Option<bool> {
    let sig: &[&[u8]] = match ext {
        "pdf" => &[b"%PDF"],
        "png" => &[b"\x89PNG"],
        "jpg" | "jpeg" => &[b"\xFF\xD8\xFF"],
        "gif" => &[b"GIF8"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "apk" => &[b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\xD0\xCF\x11\xE0"], // OLE : document protégé par mot de passe
        "doc" | "xls" | "ppt" | "msg" => &[b"\xD0\xCF\x11\xE0", b"PK\x03\x04"],
        "7z" => &[b"7z\xBC\xAF"],
        "rar" => &[b"Rar!"],
        "exe" | "dll" => &[b"MZ"],
        "mp3" => &[b"ID3", b"\xFF\xFB", b"\xFF\xFA", b"\xFF\xF3", b"\xFF\xF2", b"\xFF\xE3", b"\xFF\xE2"],
        "mp4" | "mov" | "m4a" => return Some(head.len() >= 8 && [b"ftyp", b"moov", b"mdat", b"free", b"wide", b"skip"].iter().any(|t| &head[4..8] == *t)),
        _ => return None,
    };
    if head.len() < 4 {
        return None; // fichier vide ou trop court : pas de conclusion
    }
    Some(sig.iter().any(|s| head.starts_with(s)))
}

/// L'en-tête contredit-il l'extension ? Renvoie (contredit, seulement absent).
/// Deux cas ne prouvent rien pour un fichier neuf :
/// - en-tête à zéro : fichier réservé à sa taille finale mais pas encore écrit
///   (7-Zip, navigateurs et logiciels de téléchargement font ainsi) ;
/// - texte lisible : beaucoup de `.doc` ou `.xls` sont du RTF, du HTML ou du CSV.
///
/// Un document existant dont l'en-tête disparaît ainsi a en revanche été détruit.
fn header_mismatch(ext: &str, head: &[u8]) -> (bool, bool) {
    if magic_matches(ext, head) != Some(false) {
        return (false, false);
    }
    if head.iter().take(16).all(|b| *b == 0) {
        return (false, true);
    }
    let start = &head[..head.len().min(512)];
    let printable = start.iter().filter(|b| matches!(**b, 9 | 10 | 13 | 32..=126)).count();
    if printable * 100 < start.len() * 95 {
        return (true, false);
    }
    (false, !matches!(ext, "doc" | "xls" | "ppt" | "msg"))
}

/// Lit le début d'un fichier et calcule les indices de contenu.
pub fn probe_file(path: &Path) -> Option<Probe> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    if n < 64 {
        return None;
    }
    let ext = ext_of(path).unwrap_or_default();
    let (magic_mismatch, blanked) = header_mismatch(&ext, &buf);
    Some(Probe { entropy: entropy(&buf), magic_mismatch, blanked })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn act(pid: u32, op: FileOp, path: &str, at: Instant) -> FileActivity {
        FileActivity { pid: Some(pid), image: Some("C:/evil.exe".into()), op, path: path.into(), at }
    }
    const RANDOM: Probe = Probe { entropy: 7.9, magic_mismatch: true, blanked: false };
    const NORMAL: Probe = Probe { entropy: 4.5, magic_mismatch: false, blanked: false };

    #[test]
    fn entropy_and_magic() {
        assert!(entropy(&[0u8; 1000]) < 0.01);
        let rnd: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!(entropy(&rnd) > 7.5);
        assert_eq!(magic_matches("pdf", b"%PDF-1.7 ..."), Some(true));
        assert_eq!(magic_matches("pdf", b"\x13\x88\xaa\x01junk"), Some(false));
        assert_eq!(magic_matches("txt", b"hello"), None);
    }

    #[test]
    fn ransomware_pattern_is_blocked() {
        let mut a = Analyzer::new();
        let t = Instant::now();
        let mut verdicts = vec![];
        for i in 0..30 {
            let p = format!("C:/Users/x/Documents/doc{i}.pdf");
            if let Some(v) = a.observe(act(42, FileOp::Write, &p, t), Some(RANDOM)) { verdicts.push(v) }
            let to = format!("{p}.locked");
            if let Some(v) = a.observe(act(42, FileOp::Rename { from: p.into() }, &to, t), None) { verdicts.push(v) }
        }
        assert!(verdicts.iter().any(|v| v.level == Level::Block), "{verdicts:?}");
        let b = verdicts.iter().find(|v| v.level == Level::Block).unwrap();
        assert_eq!(b.actor, Actor::Process { pid: 42 });
        assert!(b.reasons.iter().any(|r| r.contains("chiffré")));
        // Pas de doublon de blocage.
        assert_eq!(verdicts.iter().filter(|v| v.level == Level::Block).count(), 1);
    }

    #[test]
    fn canary_touch_blocks_immediately() {
        let mut a = Analyzer::new();
        a.add_canary("C:/Users/x/Documents/!nguba-canary.docx".into());
        let v = a.observe(act(7, FileOp::Write, "C:/Users/x/Documents/!nguba-canary.docx", Instant::now()), None).unwrap();
        assert_eq!(v.level, Level::Block);
    }

    #[test]
    fn canary_delete_only_alerts() {
        let mut a = Analyzer::new();
        a.add_canary("C:/d/!nguba-canary.docx".into());
        let v = a.observe(act(7, FileOp::Delete, "C:/d/!nguba-canary.docx", Instant::now()), None).unwrap();
        assert_eq!(v.level, Level::Alert);
    }

    #[test]
    fn normal_bulk_copy_is_not_blocked() {
        // Copier 200 photos valides : beaucoup d'écritures mais contenu cohérent.
        let mut a = Analyzer::new();
        let t = Instant::now();
        for i in 0..200 {
            let v = a.observe(act(9, FileOp::Create, &format!("D:/Photos/img{i}.jpg"), t), Some(Probe { entropy: 7.95, magic_mismatch: false, blanked: false }));
            assert!(v.as_ref().is_none_or(|v| v.level < Level::Block), "{v:?}");
        }
    }

    fn run(a: &mut Analyzer, ops: impl IntoIterator<Item = (FileOp, String, Option<Probe>)>) -> Vec<Verdict> {
        let t = Instant::now();
        ops.into_iter().filter_map(|(op, p, pr)| a.observe(act(11, op, &p, t), pr)).collect()
    }
    const ODD: Probe = Probe { entropy: 7.9, magic_mismatch: true, blanked: false };

    #[test]
    fn archive_extraction_is_quiet() {
        // 7-Zip : 500 fichiers neufs, écrits en plusieurs fois, dont des noms
        // qui ressemblent à ceux d'un rançongiciel, et même mal lus en cours d'écriture.
        let mut a = Analyzer::new();
        let names = ["photo.jpg", "doc.pdf", "Cargo.lock", "yarn.lock", "how-to.html", "data.enc", "restore.txt", "facture.pdf.locked", "lib.dll", "a.csv"];
        let v = run(&mut a, (0..500).flat_map(|i| {
            let p = format!("C:/Users/x/Downloads/archive/d{}/{i}-{}", i % 40, names[i % names.len()]);
            [(FileOp::Create, p.clone(), None), (FileOp::Write, p.clone(), Some(ODD)), (FileOp::Write, p, Some(NORMAL))]
        }));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn extraction_over_existing_files_is_quiet() {
        let mut a = Analyzer::new();
        let v = run(&mut a, (0..300).flat_map(|i| {
            let p = format!("C:/Users/x/projet/{i}.jpg");
            [(FileOp::Delete, p.clone(), None), (FileOp::Create, p.clone(), None), (FileOp::Write, p, Some(Probe { entropy: 7.9, magic_mismatch: false, blanked: false }))]
        }));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn compressing_and_renaming_photos_is_not_blocked() {
        let mut a = Analyzer::new();
        let v = run(&mut a, (0..100).flat_map(|i| {
            let p = format!("C:/logs/{i}.log");
            [(FileOp::Create, format!("{p}.gz"), Some(Probe { entropy: 7.9, magic_mismatch: false, blanked: false })), (FileOp::Delete, p, None)]
        }));
        assert!(v.is_empty(), "{v:?}");
        let mut a = Analyzer::new();
        let v = run(&mut a, (0..100).map(|i| (FileOp::Rename { from: format!("C:/p/{i}.jpeg").into() }, format!("C:/p/{i}.jpg"), Some(Probe { entropy: 7.9, magic_mismatch: false, blanked: false }))));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn creator_known_late_is_still_the_creator() {
        // La création arrive sans processus, les écritures avec : pas des victimes.
        let mut a = Analyzer::new();
        let t = Instant::now();
        for i in 0..200 {
            let p = format!("C:/d/{i}.pdf");
            assert!(a.observe(FileActivity { pid: None, image: None, op: FileOp::Create, path: (&p).into(), at: t }, None).is_none());
            assert!(a.observe(act(8, FileOp::Write, &p, t), Some(ODD)).is_none());
        }
    }

    #[test]
    fn ransomware_variants_are_still_blocked() {
        let doc = |i: usize| format!("C:/Users/x/Documents/{i}.docx");
        let blocked = |v: Vec<Verdict>| v.iter().any(|v| v.level == Level::Block);
        // Réécriture sur place, sans renommage, avec note de rançon.
        let mut ops = vec![(FileOp::Create, "C:/Users/x/Documents/HOW_TO_DECRYPT.txt".to_string(), None)];
        ops.extend((0..60).map(|i| (FileOp::Write, doc(i), Some(ODD))));
        assert!(blocked(run(&mut Analyzer::new(), ops)));
        // Copie chiffrée d'extension inconnue puis suppression de l'original.
        assert!(blocked(run(&mut Analyzer::new(), (0..60).flat_map(|i| [
            (FileOp::Create, format!("{}.qzx9", doc(i)), Some(Probe { entropy: 7.9, magic_mismatch: false, blanked: false })),
            (FileOp::Delete, doc(i), None),
        ]))));
        // Original supprimé puis recréé chiffré sous le même nom, puis renommé.
        assert!(blocked(run(&mut Analyzer::new(), (0..60).flat_map(|i| [
            (FileOp::Delete, doc(i), None),
            (FileOp::Create, doc(i), Some(ODD)),
            (FileOp::Rename { from: doc(i).into() }, format!("{}.locked", doc(i)), None),
        ]))));
        // Renommé d'abord vers un nom temporaire, chiffré, puis renommé.
        assert!(blocked(run(&mut Analyzer::new(), (0..60).flat_map(|i| [
            (FileOp::Rename { from: doc(i).into() }, format!("C:/Users/x/Documents/{i}.tmp"), None),
            (FileOp::Write, format!("C:/Users/x/Documents/{i}.tmp"), None),
            (FileOp::Rename { from: format!("C:/Users/x/Documents/{i}.tmp").into() }, format!("{}.akira", doc(i)), Some(ODD)),
        ]))));
        // Un fichier créé par un autre programme n'est pas « neuf » pour l'attaquant.
        let mut a = Analyzer::new();
        let t = Instant::now();
        for i in 0..60 {
            a.observe(act(1, FileOp::Create, &doc(i), t), Some(NORMAL));
        }
        assert!(blocked(run(&mut a, (0..60).flat_map(|i| [(FileOp::Write, doc(i), Some(ODD)), (FileOp::Rename { from: doc(i).into() }, format!("{}.enc", doc(i)), None)]))));
    }

    #[test]
    fn half_written_files_are_not_encrypted() {
        let dir = std::env::temp_dir().join(format!("nguba-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = |name: &str, data: &[u8]| {
            std::fs::write(dir.join(name), data).unwrap();
            probe_file(&dir.join(name)).unwrap()
        };
        assert!(!probe("reserve.pdf", &[0; 8192]).magic_mismatch);
        assert!(!probe("tableau.xls", "nom;prix\r\npomme;3\r\n".repeat(20).as_bytes()).magic_mismatch);
        let mut x = 7u32;
        let rnd: Vec<u8> = (0..4096).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        assert!(probe("chiffre.pdf", &rnd).magic_mismatch);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn office_save_is_quiet() {
        let mut a = Analyzer::new();
        let t = Instant::now();
        for _ in 0..10 {
            assert!(a.observe(act(5, FileOp::Write, "C:/Users/x/Documents/rapport.docx", t), Some(NORMAL)).is_none());
            assert!(a.observe(act(5, FileOp::Rename { from: "C:/Users/x/Documents/~WRL0001.tmp".into() }, "C:/Users/x/Documents/rapport.docx", t), None).is_none());
        }
    }

    #[test]
    fn ransom_note_names() {
        assert!(is_ransom_note(Path::new("C:/a/HOW_TO_DECRYPT_FILES.txt")));
        assert!(is_ransom_note(Path::new("C:/a/README_RESTORE.html")));
        assert!(!is_ransom_note(Path::new("C:/a/readme.txt")));
        assert!(!is_ransom_note(Path::new("C:/a/decrypt.py")));
    }

    #[test]
    fn window_expires() {
        let mut a = Analyzer::new();
        let t0 = Instant::now();
        for i in 0..15 {
            a.observe(act(3, FileOp::Write, &format!("C:/d/f{i}.txt"), t0), Some(RANDOM));
        }
        // 40 s plus tard, les anciens événements ne comptent plus.
        let later = t0 + Duration::from_secs(40);
        assert!(a.observe(act(3, FileOp::Write, "C:/d/g.txt", later), Some(NORMAL)).is_none());
    }
}

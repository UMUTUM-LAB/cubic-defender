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
//! | beaucoup de fichiers différents modifiés (≥ 20 / ≥ 50) | 20 / 40 |
//! | contenu devenu aléatoire (chiffré) ou en-tête incohérent avec l'extension | 6 par fichier (max 60) |
//! | renommages massifs vers une même nouvelle extension (≥ 5 / ≥ 20) | 30 / 50 |
//! | extension typique de rançongiciel (.locked, .encrypted...) | 25 par extension (max 50) |
//! | note de rançon créée (1 dossier / ≥ 3 dossiers) | 30 / 50 |
//!
//! Score ≥ 60 : alerte. Score ≥ 100 : blocage (arrêt du processus).

pub mod agentic;
pub mod aiconfig;
pub mod decoy;
pub mod exploit;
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

#[derive(Default)]
struct ActorState {
    image: Option<PathBuf>,
    canary: u32,
    events: VecDeque<(Instant, FileOp, PathBuf, Option<Probe>)>,
    reported: Option<Level>,
}

pub struct Analyzer {
    actors: HashMap<Actor, ActorState>,
    canaries: HashSet<PathBuf>,
}

/// Extensions de fichiers « texte » : leur contenu n'est jamais aléatoire.
const LOW_ENTROPY_EXT: &[&str] = &["txt", "csv", "log", "md", "html", "htm", "xml", "json", "rtf", "ini", "bmp", "svg", "ps1", "bat", "py", "js", "css", "sql", "tex"];

/// Extensions laissées par des rançongiciels connus.
const RANSOM_EXT: &[&str] = &[
    "locked", "encrypted", "enc", "crypt", "crypted", "crypto", "cry", "lock", "lockbit", "wncry", "wnry",
    "locky", "zepto", "cerber", "cerber3", "ryk", "ryuk", "conti", "phobos", "djvu", "stop", "aes256",
    "pay", "ransom", "hive", "akira", "blackcat", "babyk", "clop", "makop", "medusa", "rhysida",
];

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
        Self { actors: HashMap::new(), canaries: HashSet::new() }
    }

    /// Déclare des fichiers-pièges : personne ne doit jamais y toucher.
    pub fn add_canary(&mut self, path: PathBuf) {
        self.canaries.insert(path);
    }

    pub fn is_canary(&self, path: &Path) -> bool {
        self.canaries.contains(path)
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

        let st = self.actors.entry(actor.clone()).or_default();
        if a.image.is_some() {
            st.image = a.image.clone();
        }
        st.events.push_back((a.at, a.op, a.path, probe));
        while st.events.front().is_some_and(|(t, ..)| a.at.duration_since(*t) > WINDOW) {
            st.events.pop_front();
        }
        if st.events.len() > 5000 {
            st.events.pop_front();
        }

        st.canary = st.canary.max(canary_hit);
        let (score, reasons) = score(st, st.canary);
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
        let mut samples: Vec<PathBuf> = st.events.iter().rev().map(|(_, _, p, _)| p.clone()).collect();
        samples.dedup();
        samples.truncate(5);
        Some(Verdict { actor, image: st.image.clone(), level, score, reasons, samples })
    }

    /// Oublie les acteurs inactifs depuis plus de la fenêtre d'analyse.
    pub fn prune(&mut self, now: Instant) {
        self.actors.retain(|_, s| s.events.back().is_some_and(|(t, ..)| now.duration_since(*t) <= WINDOW * 4));
    }
}

fn score(st: &ActorState, canary_hit: u32) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if canary_hit > 0 {
        score += canary_hit;
        reasons.push(if canary_hit >= 100 { "fichier-piège modifié".into() } else { "fichier-piège supprimé".into() });
    }

    let written: HashSet<&PathBuf> = st
        .events
        .iter()
        .filter(|(_, op, ..)| matches!(op, FileOp::Write | FileOp::Create))
        .map(|(_, _, p, _)| p)
        .collect();
    let touched: HashSet<&PathBuf> = st.events.iter().map(|(_, _, p, _)| p).collect();
    if touched.len() >= 50 {
        score += 40;
        reasons.push(format!("{} fichiers modifiés en 30 s", touched.len()));
    } else if touched.len() >= 20 {
        score += 20;
        reasons.push(format!("{} fichiers modifiés en 30 s", touched.len()));
    }

    // Contenu devenu aléatoire / en-tête incohérent.
    let mut suspicious = HashSet::new();
    for (_, op, p, probe) in &st.events {
        if !matches!(op, FileOp::Write | FileOp::Create | FileOp::Rename { .. }) {
            continue;
        }
        if let Some(pr) = probe {
            let low = ext_of(p).is_some_and(|e| LOW_ENTROPY_EXT.contains(&e.as_str()));
            if pr.magic_mismatch || (low && pr.entropy > 7.2) {
                suspicious.insert(p);
            }
        }
    }
    if !suspicious.is_empty() {
        score += (suspicious.len() as u32 * 6).min(60);
        reasons.push(format!("{} fichier(s) au contenu chiffré", suspicious.len()));
    }

    // Renommages vers une même nouvelle extension.
    let mut new_ext: HashMap<String, usize> = HashMap::new();
    let mut ransom_exts = HashSet::new();
    for (_, op, p, _) in &st.events {
        let Some(e) = ext_of(p) else { continue };
        if RANSOM_EXT.contains(&e.as_str()) && matches!(op, FileOp::Rename { .. } | FileOp::Create | FileOp::Write) {
            ransom_exts.insert(e.clone());
        }
        if let FileOp::Rename { from } = op {
            if ext_of(from).as_deref() != Some(e.as_str()) && !COMMON_EXT.contains(&e.as_str()) {
                *new_ext.entry(e).or_default() += 1;
            }
        }
    }
    if let Some((e, n)) = new_ext.iter().max_by_key(|(_, n)| **n) {
        if *n >= 20 {
            score += 50;
            reasons.push(format!("{n} fichiers renommés en .{e}"));
        } else if *n >= 5 {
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

    // Notes de rançon.
    let note_dirs: HashSet<&Path> = st
        .events
        .iter()
        .filter(|(_, op, p, _)| matches!(op, FileOp::Create | FileOp::Write) && is_ransom_note(p) && !written.is_empty())
        .filter_map(|(_, _, p, _)| p.parent())
        .collect();
    if note_dirs.len() >= 3 {
        score += 50;
        reasons.push(format!("notes de rançon dans {} dossiers", note_dirs.len()));
    } else if !note_dirs.is_empty() {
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

/// L'en-tête correspond-il à l'extension ? (`None` si format non vérifiable)
pub fn magic_matches(ext: &str, head: &[u8]) -> Option<bool> {
    let sig: &[&[u8]] = match ext {
        "pdf" => &[b"%PDF"],
        "png" => &[b"\x89PNG"],
        "jpg" | "jpeg" => &[b"\xFF\xD8\xFF"],
        "gif" => &[b"GIF8"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "apk" => &[b"PK\x03\x04", b"PK\x05\x06"],
        "doc" | "xls" | "ppt" | "msg" => &[b"\xD0\xCF\x11\xE0"],
        "7z" => &[b"7z\xBC\xAF"],
        "rar" => &[b"Rar!"],
        "exe" | "dll" => &[b"MZ"],
        "mp3" => &[b"ID3", b"\xFF\xFB", b"\xFF\xF3", b"\xFF\xF2"],
        "mp4" | "mov" | "m4a" => return Some(head.len() >= 8 && &head[4..8] == b"ftyp"),
        _ => return None,
    };
    if head.len() < 4 {
        return None; // fichier vide ou trop court : pas de conclusion
    }
    Some(sig.iter().any(|s| head.starts_with(s)))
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
    Some(Probe { entropy: entropy(&buf), magic_mismatch: magic_matches(&ext, &buf) == Some(false) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn act(pid: u32, op: FileOp, path: &str, at: Instant) -> FileActivity {
        FileActivity { pid: Some(pid), image: Some("C:/evil.exe".into()), op, path: path.into(), at }
    }
    const RANDOM: Probe = Probe { entropy: 7.9, magic_mismatch: true };
    const NORMAL: Probe = Probe { entropy: 4.5, magic_mismatch: false };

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
            let v = a.observe(act(9, FileOp::Create, &format!("D:/Photos/img{i}.jpg"), t), Some(Probe { entropy: 7.95, magic_mismatch: false }));
            assert!(v.as_ref().is_none_or(|v| v.level < Level::Block), "{v:?}");
        }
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

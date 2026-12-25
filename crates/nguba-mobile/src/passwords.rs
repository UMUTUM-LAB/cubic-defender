//! Mots de passe : un seul fichier chiffré, ouvert par un mot de passe principal
//! connu de l'utilisateur seul, ou par son empreinte grâce à la clé qu'Android garde.
//!
//! Fichier : marque, clé scellée (la même que celle du coffre, Argon2id), nonce,
//! puis la liste en JSON chiffrée d'un bloc (XChaCha20-Poly1305).

use crate::vault::{bad, random, Key, Lock, LOCK, NONCE};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"NGMOTSPA";
const HEAD: usize = MAGIC.len() + LOCK;
pub const MIN_PASSWORD: usize = 8;
const MAX_ENTRIES: usize = 5000;
/// Anciens mots de passe gardés pour chaque compte.
const HISTORY: usize = 5;

/// Application où ce compte a été utilisé, avec sa signature : une copie qui porte
/// le même nom de paquet n'est pas reconnue.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct App {
    pub package: String,
    pub cert: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Old {
    pub password: Zeroizing<String>,
    pub until: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub user: String,
    pub password: Zeroizing<String>,
    pub site: String,
    pub notes: String,
    pub apps: Vec<App>,
    pub created: u64,
    pub changed: u64,
    pub history: Vec<Old>,
    /// Supprimé : gardé sans son contenu, pour qu'une fusion ne le fasse pas revenir.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

/// Compte tel qu'il apparaît dans la liste : jamais le mot de passe.
#[derive(Debug, Serialize)]
pub struct Summary {
    pub id: String,
    pub title: String,
    pub user: String,
    pub site: String,
    pub apps: Vec<App>,
    pub changed: u64,
    /// Ce qui ne va pas ; vide : rien à signaler.
    pub issues: Vec<String>,
}

/// Ce que l'on sait de la page ou de l'application qui demande un mot de passe.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Target {
    pub host: String,
    pub package: String,
    pub cert: String,
}

#[derive(Debug, Serialize)]
pub struct Strength {
    /// 0 : très faible ; 4 : très solide.
    pub score: u8,
    pub advice: String,
}

/// Mots de passe ouverts. La clé est effacée de la mémoire à la fermeture.
pub struct Book {
    path: PathBuf,
    master: Key,
    lock: Lock,
    entries: Vec<Entry>,
}

fn parts(b: &[u8]) -> io::Result<(Lock, &[u8])> {
    let rest = b.strip_prefix(MAGIC).filter(|r| r.len() > LOCK + NONCE).ok_or_else(|| bad("ce n'est pas un fichier de mots de passe"))?;
    Ok((Lock(rest[..LOCK].try_into().expect("longueur fixe")), &rest[LOCK..]))
}

fn unseal(b: &[u8], master: &Key) -> io::Result<Vec<Entry>> {
    let (nonce, sealed) = parts(b)?.1.split_at(NONCE);
    let m = Zeroizing::new(
        XChaCha20Poly1305::new((&**master).into()).decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: &b[..HEAD] }).map_err(|_| bad("fichier abîmé"))?,
    );
    serde_json::from_slice(&m).map_err(|_| bad("fichier abîmé"))
}

pub fn exists(path: &Path) -> bool {
    fs::read(path).is_ok_and(|b| parts(&b).is_ok())
}

impl Book {
    pub fn create(path: &Path, password: &str) -> io::Result<Self> {
        check_master(password)?;
        if path.exists() {
            return Err(bad("Des mots de passe existent déjà"));
        }
        if let Some(d) = path.parent() {
            fs::create_dir_all(d)?;
        }
        let master = Zeroizing::new(random::<32>());
        let b = Self { path: path.into(), lock: Lock::new(&master, password)?, master, entries: Vec::new() };
        b.save(&b.entries, &b.lock)?;
        Ok(b)
    }

    pub fn open(path: &Path, password: &str) -> io::Result<Self> {
        let b = fs::read(path)?;
        let master = parts(&b)?.0.open(password)?;
        Self::with(path, &b, master)
    }

    /// Ouvre avec la clé gardée par Android derrière l'empreinte.
    pub fn open_key(path: &Path, key: &str) -> io::Result<Self> {
        let k = Zeroizing::new(hex::decode(key).map_err(|_| bad("clé illisible"))?);
        Self::with(path, &fs::read(path)?, Zeroizing::new(k.as_slice().try_into().map_err(|_| bad("clé illisible"))?))
    }

    fn with(path: &Path, b: &[u8], master: Key) -> io::Result<Self> {
        Ok(Self { path: path.into(), lock: parts(b)?.0, entries: unseal(b, &master)?, master })
    }

    pub fn key(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.master))
    }

    /// Écrit à côté, relit, puis remplace : une coupure ne fait rien perdre.
    fn save(&self, entries: &[Entry], lock: &Lock) -> io::Result<()> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(&lock.0);
        let nonce = random::<NONCE>();
        let m = Zeroizing::new(serde_json::to_vec(entries)?);
        let sealed = XChaCha20Poly1305::new((&*self.master).into()).encrypt(XNonce::from_slice(&nonce), Payload { msg: &m, aad: &b }).map_err(|_| bad("chiffrement impossible"))?;
        b.extend_from_slice(&nonce);
        b.extend_from_slice(&sealed);
        let tmp = self.path.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&b)?;
        f.sync_all()?;
        if unseal(&fs::read(&tmp)?, &self.master)?.len() != entries.len() {
            return Err(bad("relecture différente"));
        }
        fs::rename(tmp, &self.path)
    }

    fn commit(&mut self, entries: Vec<Entry>) -> io::Result<()> {
        self.save(&entries, &self.lock)?;
        self.entries = entries;
        Ok(())
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> io::Result<()> {
        self.lock.open(old)?;
        check_master(new)?;
        let l = Lock::new(&self.master, new)?;
        self.save(&self.entries, &l)?;
        self.lock = l;
        Ok(())
    }

    fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| !e.deleted)
    }

    fn summaries<'a>(&self, l: impl Iterator<Item = &'a Entry>) -> Vec<Summary> {
        let mut same: HashMap<&str, usize> = HashMap::new();
        for e in self.live().filter(|e| !e.password.is_empty()) {
            *same.entry(&e.password).or_default() += 1;
        }
        let mut v: Vec<Summary> = l
            .map(|e| {
                let mut issues = Vec::new();
                if !e.password.is_empty() && strength(&e.password, &[&e.user, &e.title, &e.site]).score < 2 {
                    issues.push("faible".to_string());
                }
                if same.get(e.password.as_str()).is_some_and(|n| *n > 1) {
                    issues.push("reutilise".to_string());
                }
                Summary { id: e.id.clone(), title: e.title.clone(), user: e.user.clone(), site: e.site.clone(), apps: e.apps.clone(), changed: e.changed, issues }
            })
            .collect();
        v.sort_by_cached_key(|s| (s.title.to_lowercase(), s.user.to_lowercase()));
        v
    }

    pub fn list(&self) -> Vec<Summary> {
        self.summaries(self.live())
    }

    /// Comptes prévus pour cette page ou cette application, et eux seuls.
    pub fn matching(&self, t: &Target) -> Vec<Summary> {
        self.summaries(self.live().filter(|e| fits(e, t)))
    }

    pub fn get(&self, id: &str) -> io::Result<&Entry> {
        self.live().find(|e| e.id == id).ok_or_else(|| bad("Ce compte n'existe plus"))
    }

    /// Ajoute (identifiant vide) ou modifie ; l'ancien mot de passe reste dans l'historique.
    pub fn put(&mut self, mut n: Entry, now: u64) -> io::Result<String> {
        if [(&n.title, 200), (&n.user, 300), (&*n.password, 1000), (&n.site, 300), (&n.notes, 5000)].iter().any(|(f, max)| f.chars().count() > *max) {
            return Err(bad("Texte trop long"));
        }
        n.title = n.title.trim().into();
        n.user = n.user.trim().into();
        n.site = host_of(&n.site);
        if n.title.is_empty() {
            n.title = if n.site.is_empty() { n.user.clone() } else { n.site.clone() };
        }
        if n.title.is_empty() {
            return Err(bad("Donnez un nom à ce compte"));
        }
        n.deleted = false;
        n.changed = now;
        let mut l = self.entries.clone();
        if n.id.is_empty() {
            if l.len() >= MAX_ENTRIES {
                return Err(bad("Trop de comptes"));
            }
            n.id = hex::encode(random::<16>());
            n.created = now;
            n.history.clear();
            l.push(n.clone());
        } else {
            let e = l.iter_mut().find(|e| e.id == n.id && !e.deleted).ok_or_else(|| bad("Ce compte n'existe plus"))?;
            n.created = e.created;
            n.history = e.history.clone();
            if e.password != n.password && !e.password.is_empty() {
                n.history.insert(0, Old { password: e.password.clone(), until: now });
                n.history.truncate(HISTORY);
            }
            *e = n.clone();
        }
        self.commit(l)?;
        Ok(n.id.clone())
    }

    /// Retient l'application pour ce compte, après le choix de l'utilisateur.
    pub fn link(&mut self, id: &str, app: App, now: u64) -> io::Result<()> {
        if self.get(id)?.apps.iter().any(|a| a.package == app.package && a.cert == app.cert) {
            return Ok(());
        }
        let mut l = self.entries.clone();
        for e in l.iter_mut().filter(|e| e.id == id) {
            e.apps.retain(|a| a.package != app.package);
            e.apps.push(app.clone());
            e.changed = now;
        }
        self.commit(l)
    }

    pub fn delete(&mut self, id: &str, now: u64) -> io::Result<()> {
        self.get(id)?;
        let mut l = self.entries.clone();
        for e in l.iter_mut().filter(|e| e.id == id) {
            *e = Entry { id: id.into(), changed: now, deleted: true, ..Entry::default() };
        }
        self.commit(l)
    }

    /// Reprend d'une sauvegarde ce qui est nouveau ou plus récent. Elle doit avoir la même clé.
    pub fn merge(&mut self, other: &Path) -> io::Result<usize> {
        let theirs = unseal(&fs::read(other)?, &self.master).map_err(|_| bad("Cette sauvegarde contient d'autres mots de passe que ceux-ci"))?;
        let mut l = self.entries.clone();
        let mut n = 0;
        for t in theirs {
            match l.iter_mut().find(|e| e.id == t.id) {
                Some(e) if e.changed >= t.changed => {}
                Some(e) => {
                    *e = t;
                    n += 1;
                }
                None => {
                    l.push(t);
                    n += 1;
                }
            }
        }
        if n > 0 {
            self.commit(l)?;
        }
        Ok(n)
    }
}

/// Le site exact enregistré, ou un site placé sous lui ; pour une application, son nom et sa signature.
fn fits(e: &Entry, t: &Target) -> bool {
    if !t.host.is_empty() {
        let (h, s) = (host_of(&t.host), e.site.as_str());
        return !s.is_empty() && s.contains('.') && (h == s || h.strip_suffix(s).is_some_and(|r| r.ends_with('.')));
    }
    !t.package.is_empty() && !t.cert.is_empty() && e.apps.iter().any(|a| a.package == t.package && a.cert == t.cert)
}

/// « https://www.exemple.cm/connexion » devient « exemple.cm ».
pub fn host_of(s: &str) -> String {
    let s = s.trim().to_lowercase();
    let s = s.split_once("://").map_or(s.as_str(), |x| x.1);
    let s = s.split(['/', '?', '#']).next().unwrap_or_default();
    let s = s.rsplit('@').next().unwrap_or_default();
    let s = s.split(':').next().unwrap_or_default().trim_end_matches('.');
    s.strip_prefix("www.").unwrap_or(s).to_string()
}

fn check_master(p: &str) -> io::Result<()> {
    if p.chars().count() < MIN_PASSWORD {
        return Err(bad("Choisissez au moins 8 caractères"));
    }
    if strength(p, &[]).score == 0 {
        return Err(bad("Ce mot de passe se devine trop facilement"));
    }
    Ok(())
}

/// Lettres et chiffres faciles à confondre retirés (0 et O, 1, l et I).
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!#%+-=?@_*";

/// Entier au hasard sous `n`, sans favoriser les petites valeurs.
fn below(n: usize) -> usize {
    let n = n as u32;
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let v = OsRng.next_u32();
        if v < limit {
            return (v % n) as usize;
        }
    }
}

/// Mot de passe au hasard, avec au moins un caractère de chaque sorte.
pub fn generate(length: usize, symbols: bool) -> String {
    let mut sets = vec![LOWER, UPPER, DIGITS];
    if symbols {
        sets.push(SYMBOLS);
    }
    let all = sets.concat();
    let mut v: Vec<u8> = sets.iter().map(|s| s[below(s.len())]).collect();
    while v.len() < length.clamp(8, 64) {
        v.push(all[below(all.len())]);
    }
    for i in (1..v.len()).rev() {
        v.swap(i, below(i + 1));
    }
    v.into_iter().map(char::from).collect()
}

/// Débuts des mots de passe les plus courants, ici et ailleurs.
const COMMON: &[&str] = &[
    "password", "motdepasse", "motdepass", "azerty", "qwerty", "admin", "bienvenue", "welcome", "bonjour", "soleil", "doudou", "chouchou", "loulou", "iloveyou", "jetaime", "monamour", "amour", "football",
    "princesse", "princess", "dragon", "monkey", "letmein", "master", "secret", "jesus", "jesuschrist", "dieu", "dieumerci", "seigneur", "emmanuel", "cameroun", "cameroon", "douala", "yaounde", "bafoussam",
    "bamenda", "garoua", "lions", "indomptable", "etoo", "samuel", "orange", "orangemoney", "mtn", "momo", "maman", "papa", "bebe", "famille", "cherie", "facebook", "whatsapp", "google", "android", "nguba", "test",
];

/// Longueur de la suite qui commence là : « 1234 », « dcba » ou « aaaa ».
fn run(c: &[char]) -> usize {
    let step = |i: usize| c[i] as i64 - c[i - 1] as i64;
    match c {
        [_, _, ..] if step(1).abs() <= 1 => 1 + (1..c.len()).take_while(|&i| step(i) == step(1)).count(),
        _ => 1,
    }
}

/// Solidité estimée. `about` : ce qu'un proche connaît déjà (nom, identifiant, site).
pub fn strength(p: &str, about: &[&str]) -> Strength {
    let c: Vec<char> = p.chars().collect();
    let low = p.to_lowercase();
    let plain: String = low.chars().map(|c| match c { '0' => 'o', '1' => 'i', '3' => 'e', '4' | '@' => 'a', '5' | '$' => 's', c => c }).collect();
    // Longueur utile : les suites (1234, aaaa) et les mots connus ne comptent que pour un ou deux caractères.
    let mut useful = c.len() as f64;
    let mut i = 0;
    while i < c.len() {
        let n = run(&c[i..]);
        if n > 2 {
            useful -= n as f64 - 1.0;
        }
        i += n;
    }
    let mut guess = false;
    let known: Vec<String> = about.iter().flat_map(|a| a.split(|c: char| !c.is_alphanumeric())).filter(|w| w.chars().count() > 3).map(str::to_lowercase).collect();
    if let Some(w) = COMMON.iter().copied().chain(known.iter().map(String::as_str)).filter(|w| low.contains(w) || plain.contains(w)).max_by_key(|w| w.len()) {
        useful -= w.chars().count() as f64 - 1.5;
        guess = true;
    }
    let kinds = [c.iter().any(|c| c.is_lowercase()), c.iter().any(|c| c.is_uppercase()), c.iter().any(char::is_ascii_digit), c.iter().any(|c| !c.is_alphanumeric())];
    let size: f64 = kinds.iter().zip([26.0, 26.0, 10.0, 20.0]).filter(|(k, _)| **k).map(|(_, n)| n).sum();
    let bits = useful.max(0.0) * size.max(1.0).log2();
    let score = [28.0, 45.0, 65.0, 90.0].iter().filter(|b| bits >= **b).count() as u8;
    let advice = if score >= 3 {
        ""
    } else if guess {
        "Il contient un mot courant ou qui parle de vous."
    } else if c.len() < 12 {
        "Il est court : 12 caractères ou plus résistent bien mieux."
    } else {
        "Il suit un ordre facile à deviner."
    };
    Strength { score, advice: advice.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, site: &str, password: &str) -> Entry {
        Entry { title: title.into(), user: "eric".into(), site: site.into(), password: password.to_string().into(), ..Entry::default() }
    }

    #[test]
    fn saved_encrypted_and_reopened() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("mots/mots.nguba-mots");
        assert!(!exists(&p));
        assert!(Book::create(&p, "court").is_err());
        assert!(Book::create(&p, "password").is_err());
        let mut b = Book::create(&p, "mangue verte 42").unwrap();
        assert!(Book::create(&p, "un autre mot 77").is_err());
        let id = b.put(entry("Banque", "https://www.Exemple.cm/connexion", "Kx7!vuT2pq"), 10).unwrap();
        let raw = fs::read(&p).unwrap();
        for x in ["Banque", "exemple", "Kx7!vuT2pq", "mangue"] {
            assert!(!raw.windows(x.len()).any(|w| w == x.as_bytes()), "{x}");
        }
        let key = b.key();
        drop(b);
        assert_eq!(Book::open(&p, "mangue verte 43").err().unwrap().to_string(), "Mot de passe incorrect");
        assert!(Book::open_key(&p, &"00".repeat(32)).is_err());
        let mut b = Book::open_key(&p, &key).unwrap();
        assert_eq!((b.get(&id).unwrap().password.as_str(), b.get(&id).unwrap().site.as_str()), ("Kx7!vuT2pq", "exemple.cm"));

        // Modifié : l'ancien reste dans l'historique, la date de création aussi.
        let mut e = b.get(&id).unwrap().clone();
        e.password = "autre-Mot-9912".to_string().into();
        b.put(e, 20).unwrap();
        b.change_password("mangue verte 42", "papaye mûre 42").unwrap();
        assert!(b.change_password("mangue verte 42", "peu importe 1").is_err());
        assert!(Book::open(&p, "mangue verte 42").is_err());
        let b = Book::open(&p, "papaye mûre 42").unwrap();
        let e = b.get(&id).unwrap();
        assert_eq!((e.created, e.changed, e.history[0].password.as_str()), (10, 20, "Kx7!vuT2pq"));

        // Un octet changé, même dans l'en-tête : refusé.
        for i in [9, HEAD + 3, raw.len() - 1] {
            let mut x = fs::read(&p).unwrap();
            x[i] ^= 1;
            let q = d.path().join("abime");
            fs::write(&q, x).unwrap();
            assert!(Book::open_key(&q, &key).is_err(), "{i}");
        }
    }

    #[test]
    fn only_the_right_site_or_app() {
        let d = tempfile::tempdir().unwrap();
        let mut b = Book::create(&d.path().join("m"), "mangue verte 42").unwrap();
        let bank = b.put(entry("Banque", "exemple.cm", "Kx7!vuT2pq"), 1).unwrap();
        b.put(entry("Sans site", "", "Zq8-aa_Tr4"), 1).unwrap();
        b.put(entry("Mauvais site", "cm", "Zq8-aa_Tr5"), 1).unwrap();
        let on = |b: &Book, h: &str| b.matching(&Target { host: h.into(), package: "com.android.chrome".into(), cert: "aa".into() }).iter().map(|s| s.title.clone()).collect::<Vec<_>>();
        assert_eq!(on(&b, "exemple.cm"), ["Banque"]);
        assert_eq!(on(&b, "www.exemple.cm"), ["Banque"]);
        assert_eq!(on(&b, "client.exemple.cm"), ["Banque"]);
        for h in ["faux-exemple.cm", "exemple.cm.pirate.example", "exemple.com", "autre.cm"] {
            assert!(on(&b, h).is_empty(), "{h}");
        }
        let app = |c: &str| Target { package: "cm.banque".into(), cert: c.into(), ..Target::default() };
        assert!(b.matching(&app("aa")).is_empty());
        b.link(&bank, App { package: "cm.banque".into(), cert: "aa".into(), label: "Banque".into() }, 2).unwrap();
        assert_eq!(b.matching(&app("aa")).len(), 1);
        // Même nom, autre signature, ou signature inconnue : une copie.
        assert!(b.matching(&app("bb")).is_empty() && b.matching(&app("")).is_empty());
    }

    #[test]
    fn weak_reused_and_merged() {
        let d = tempfile::tempdir().unwrap();
        let (p, copy) = (d.path().join("m"), d.path().join("copie"));
        let mut b = Book::create(&p, "mangue verte 42").unwrap();
        let a = b.put(entry("A", "", "douala2024"), 1).unwrap();
        b.put(entry("B", "", "Kx7!vuT2pqLm"), 1).unwrap();
        let c = b.put(entry("C", "", "Kx7!vuT2pqLm"), 1).unwrap();
        assert_eq!(b.list().iter().map(|s| s.issues.join("+")).collect::<Vec<_>>(), ["faible", "reutilise", "reutilise"]);
        fs::copy(&p, &copy).unwrap();
        b.delete(&c, 5).unwrap();
        b.put(entry("D", "", "x"), 6).unwrap();
        // Le compte supprimé ensuite ne revient pas, les récents restent.
        assert_eq!(b.merge(&copy).unwrap(), 0);
        assert_eq!(b.list().len(), 3);
        // Téléphone neuf : la vieille copie reprend ce qui a changé depuis.
        let mut old = Book::open(&copy, "mangue verte 42").unwrap();
        assert_eq!(old.merge(&p).unwrap(), 2);
        assert_eq!(old.list().iter().map(|s| s.title.as_str()).collect::<Vec<_>>(), ["A", "B", "D"]);
        assert!(old.get(&a).is_ok() && old.get(&c).is_err());
        let other = Book::create(&d.path().join("autre"), "mangue verte 42").unwrap();
        assert!(b.merge(&other.path).is_err());
    }

    #[test]
    fn strength_and_generator() {
        let s = |p: &str| strength(p, &["Eric Tamba", "exemple.cm"]).score;
        for p in ["", "123456", "12345678901234", "azerty123", "Motdepasse1", "douala237", "677123456", "aaaaaaaaaaaa", "D0uala!", "tamba1990", "abcdefgh"] {
            assert!(s(p) < 2, "{p} {}", s(p));
        }
        for p in ["Kx7!vuT2pq", "mangue verte et papaye"] {
            assert!(s(p) >= 2, "{p} {}", s(p));
        }
        for (n, sym) in [(8, false), (16, true), (20, false), (400, true)] {
            let g = generate(n, sym);
            assert_eq!(g.len(), n.min(64));
            assert!(g.bytes().any(|c| c.is_ascii_digit()) && g.bytes().any(|c| c.is_ascii_uppercase()) && g.bytes().any(|c| c.is_ascii_lowercase()));
            assert_eq!(g.bytes().any(|c| !c.is_ascii_alphanumeric()), sym);
            assert!(n < 16 || s(&g) == 4, "{g}");
        }
        assert_ne!(generate(20, true), generate(20, true));
        assert_eq!(host_of("https://moi@www.Exemple.cm:443/a?b#c"), "exemple.cm");
    }
}

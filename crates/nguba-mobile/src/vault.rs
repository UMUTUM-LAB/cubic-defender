//! Coffre : photos et documents chiffrés par un mot de passe connu de
//! l'utilisateur seul.
//!
//! Une clé tirée au hasard chiffre les fichiers (XChaCha20-Poly1305, par morceaux) ;
//! elle est elle-même chiffrée par le mot de passe (Argon2id). Chaque fichier du
//! coffre porte cette clé chiffrée dans son en-tête : il reste lisible avec le mot
//! de passe même seul, copié sur un autre téléphone.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{stream, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"NGCOFFRE";
const EXT: &str = "nguba";
const KEY_FILE: &str = "cle.nguba-coffre";
const SALT: usize = 16;
pub(crate) const NONCE: usize = 24;
/// Clé de 32 octets et sceau de 16.
const WRAPPED: usize = 48;
pub(crate) const LOCK: usize = 1 + SALT + NONCE + WRAPPED;
const PREFIX: usize = 19;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
pub const MIN_PASSWORD: usize = 6;

pub(crate) type Key = Zeroizing<[u8; 32]>;

pub(crate) fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// Clé tirée du mot de passe : 32 Mo de mémoire et 3 passes, pour ralentir les essais en masse.
fn derive(password: &str, salt: &[u8]) -> io::Result<Key> {
    let p = Params::new(32 * 1024, 3, 1, Some(32)).map_err(|_| bad("paramètres"))?;
    let mut k = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p).hash_password_into(password.as_bytes(), salt, &mut *k).map_err(|_| bad("mot de passe refusé"))?;
    Ok(k)
}

/// Clé du coffre chiffrée par le mot de passe : version, sel, nonce, clé scellée.
#[derive(Clone, PartialEq)]
pub(crate) struct Lock(pub(crate) [u8; LOCK]);

impl Lock {
    pub(crate) fn new(master: &Key, password: &str) -> io::Result<Self> {
        let (salt, nonce) = (random::<SALT>(), random::<NONCE>());
        let k = derive(password, &salt)?;
        let sealed = XChaCha20Poly1305::new((&*k).into()).encrypt(XNonce::from_slice(&nonce), Payload { msg: &**master, aad: MAGIC }).map_err(|_| bad("chiffrement impossible"))?;
        let mut l = [0; LOCK];
        l[0] = 1;
        l[1..1 + SALT].copy_from_slice(&salt);
        l[1 + SALT..1 + SALT + NONCE].copy_from_slice(&nonce);
        l[1 + SALT + NONCE..].copy_from_slice(&sealed);
        Ok(Self(l))
    }

    pub(crate) fn open(&self, password: &str) -> io::Result<Key> {
        if self.0[0] != 1 {
            return Err(bad("coffre créé par une version plus récente de Nguba"));
        }
        let (salt, rest) = self.0[1..].split_at(SALT);
        let (nonce, sealed) = rest.split_at(NONCE);
        let k = derive(password, salt)?;
        let m = Zeroizing::new(XChaCha20Poly1305::new((&*k).into()).decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: MAGIC }).map_err(|_| bad("Mot de passe incorrect"))?);
        Ok(Zeroizing::new(m.as_slice().try_into().map_err(|_| bad("clé illisible"))?))
    }
}

/// Ce qui est chiffré en tête de chaque fichier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Meta {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// Secondes depuis 1970.
    pub added: u64,
    /// Versions d'un même document : identifiant de la première.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Item {
    pub id: String,
    #[serde(flatten)]
    pub meta: Meta,
}

/// Coffre ouvert. La clé est effacée de la mémoire à la fermeture.
pub struct Vault {
    dir: PathBuf,
    master: Key,
    lock: Lock,
}

fn read_lock(dir: &Path) -> io::Result<Lock> {
    let whole = |b: Vec<u8>| -> Option<Lock> { b.strip_prefix(MAGIC)?.try_into().ok().map(Lock) };
    if let Some(l) = fs::read(dir.join(KEY_FILE)).ok().and_then(whole) {
        return Ok(l);
    }
    // Fichier de clé perdu : n'importe quel fichier du coffre en porte une copie.
    for p in files(dir)? {
        if let Ok((l, _)) = File::open(p).and_then(|mut f| head(&mut f)) {
            return Ok(l);
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "aucun coffre"))
}

fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(d) => d.filter_map(|e| Some(e.ok()?.path())).filter(|p| p.extension().is_some_and(|e| e == EXT)).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    v.sort();
    Ok(v)
}

/// Début d'un fichier : clé scellée et préfixe des nonces.
fn head(r: &mut impl Read) -> io::Result<(Lock, [u8; PREFIX])> {
    let mut b = [0; MAGIC.len() + LOCK + PREFIX];
    r.read_exact(&mut b)?;
    let rest = b.strip_prefix(MAGIC).ok_or_else(|| bad("ce n'est pas un fichier du coffre"))?;
    Ok((Lock(rest[..LOCK].try_into().expect("longueur fixe")), rest[LOCK..].try_into().expect("longueur fixe")))
}

/// Lit jusqu'à remplir `b` ou la fin.
fn fill(r: &mut impl Read, b: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < b.len() {
        match r.read(&mut b[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

pub fn exists(dir: &Path) -> bool {
    read_lock(dir).is_ok()
}

impl Vault {
    pub fn create(dir: &Path, password: &str) -> io::Result<Self> {
        if password.chars().count() < MIN_PASSWORD {
            return Err(bad("Mot de passe trop court"));
        }
        fs::create_dir_all(dir)?;
        if exists(dir) {
            return Err(bad("Un coffre existe déjà"));
        }
        let master = Zeroizing::new(random::<32>());
        let v = Self { dir: dir.into(), lock: Lock::new(&master, password)?, master };
        v.write_lock()?;
        Ok(v)
    }

    pub fn open(dir: &Path, password: &str) -> io::Result<Self> {
        let lock = read_lock(dir)?;
        let master = lock.open(password)?;
        let v = Self { dir: dir.into(), lock, master };
        if !dir.join(KEY_FILE).exists() {
            v.write_lock()?;
        }
        Ok(v)
    }

    fn write_lock(&self) -> io::Result<()> {
        let tmp = self.dir.join("cle.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(MAGIC)?;
        f.write_all(&self.lock.0)?;
        f.sync_all()?;
        fs::rename(tmp, self.dir.join(KEY_FILE))
    }

    fn path(&self, id: &str) -> io::Result<PathBuf> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("élément inconnu"));
        }
        Ok(self.dir.join(format!("{id}.{EXT}")))
    }

    /// Clé d'un fichier : celle du coffre, ou celle de son propre en-tête s'il vient
    /// d'un autre coffre (mot de passe différent : illisible ici).
    fn read_head(&self, r: &mut impl Read) -> io::Result<(stream::DecryptorBE32<XChaCha20Poly1305>, Meta)> {
        let (lock, prefix) = head(r)?;
        if lock != self.lock {
            return Err(bad("fichier d'un autre coffre"));
        }
        let mut d = stream::DecryptorBE32::from_aead(XChaCha20Poly1305::new((&*self.master).into()), (&prefix).into());
        let mut n = [0; 2];
        r.read_exact(&mut n)?;
        let mut m = vec![0; u16::from_be_bytes(n) as usize];
        r.read_exact(&mut m)?;
        let m = d.decrypt_next(Payload { msg: &m, aad: &n }).map_err(|_| bad("fichier abîmé"))?;
        Ok((d, serde_json::from_slice(&m).map_err(|_| bad("fichier abîmé"))?))
    }

    /// Chiffre `source`, puis relit le résultat en entier avant de le déclarer gardé.
    pub fn add(&self, source: &Path, name: &str, mime: &str, now: u64, group: Option<&str>) -> io::Result<Item> {
        if let Some(g) = group {
            self.path(g)?;
        }
        let id = hex::encode(random::<16>());
        let target = self.path(&id)?;
        let tmp = target.with_extension("tmp");
        let r = self.write(source, &tmp, name, mime, now, group).and_then(|(meta, sum)| {
            let mut check = Sha256::new();
            self.decrypt(&tmp, &mut check)?;
            if check.finalize().as_slice() != sum {
                return Err(bad("relecture différente de l'original"));
            }
            fs::rename(&tmp, &target)?;
            Ok(Item { id, meta })
        });
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r
    }

    fn write(&self, source: &Path, tmp: &Path, name: &str, mime: &str, added: u64, group: Option<&str>) -> io::Result<(Meta, Vec<u8>)> {
        let mut r = BufReader::new(File::open(source)?);
        let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
        let meta = Meta { name, mime: mime.chars().take(100).collect(), size: r.get_ref().metadata()?.len(), added, group: group.map(Into::into) };
        let mut w = BufWriter::new(File::create(tmp)?);
        let prefix = random::<PREFIX>();
        w.write_all(MAGIC)?;
        w.write_all(&self.lock.0)?;
        w.write_all(&prefix)?;
        let mut e = stream::EncryptorBE32::from_aead(XChaCha20Poly1305::new((&*self.master).into()), (&prefix).into());
        let failed = |_| bad("chiffrement impossible");
        let m = serde_json::to_vec(&meta)?;
        let n = ((m.len() + TAG) as u16).to_be_bytes();
        w.write_all(&n)?;
        w.write_all(&e.encrypt_next(Payload { msg: &m, aad: &n }).map_err(failed)?)?;
        let mut sum = Sha256::new();
        let (mut a, mut b) = (Zeroizing::new(vec![0; CHUNK]), Zeroizing::new(vec![0; CHUNK]));
        let mut n = fill(&mut r, &mut a)?;
        loop {
            // Le dernier morceau est marqué : un fichier coupé se voit.
            let next = if n == CHUNK { fill(&mut r, &mut b)? } else { 0 };
            sum.update(&a[..n]);
            if next == 0 {
                w.write_all(&e.encrypt_last(&a[..n]).map_err(failed)?)?;
                break;
            }
            w.write_all(&e.encrypt_next(&a[..n]).map_err(failed)?)?;
            std::mem::swap(&mut a, &mut b);
            n = next;
        }
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok((meta, sum.finalize().to_vec()))
    }

    fn decrypt(&self, path: &Path, out: &mut impl Write) -> io::Result<Meta> {
        let mut r = BufReader::new(File::open(path)?);
        let (mut d, meta) = self.read_head(&mut r)?;
        let broken = |_| bad("fichier abîmé");
        let (mut a, mut b) = (vec![0; CHUNK + TAG], vec![0; CHUNK + TAG]);
        let mut n = fill(&mut r, &mut a)?;
        loop {
            let next = if n == a.len() { fill(&mut r, &mut b)? } else { 0 };
            if next == 0 {
                out.write_all(&Zeroizing::new(d.decrypt_last(&a[..n]).map_err(broken)?))?;
                return Ok(meta);
            }
            out.write_all(&Zeroizing::new(d.decrypt_next(&a[..n]).map_err(broken)?))?;
            std::mem::swap(&mut a, &mut b);
            n = next;
        }
    }

    /// Du plus récent au plus ancien ; un fichier illisible n'empêche pas de voir les autres.
    pub fn list(&self) -> io::Result<Vec<Item>> {
        let mut l: Vec<Item> = files(&self.dir)?
            .into_iter()
            .filter_map(|p| {
                let id = p.file_stem()?.to_str()?.to_string();
                let (_, meta) = self.read_head(&mut BufReader::new(File::open(&p).ok()?)).ok()?;
                Some(Item { id, meta })
            })
            .collect();
        l.sort_by(|a, b| b.meta.added.cmp(&a.meta.added).then_with(|| a.meta.name.cmp(&b.meta.name)));
        Ok(l)
    }

    /// Déchiffre vers `target`, qui n'est créé que si tout est intact.
    pub fn extract(&self, id: &str, target: &Path) -> io::Result<Meta> {
        let tmp = target.with_extension("nguba-tmp");
        let r = File::create(&tmp).and_then(|f| {
            let mut w = BufWriter::new(f);
            let m = self.decrypt(&self.path(id)?, &mut w)?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            fs::rename(&tmp, target)?;
            Ok(m)
        });
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        fs::remove_file(self.path(id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, n: usize) -> Vec<u8> {
        let b: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
        fs::write(p, &b).unwrap();
        b
    }

    #[test]
    fn round_trip_at_every_size() {
        let d = tempfile::tempdir().unwrap();
        let (dir, src, out) = (d.path().join("coffre"), d.path().join("a"), d.path().join("b"));
        let v = Vault::create(&dir, "mangue42").unwrap();
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7] {
            let b = write(&src, n);
            let i = v.add(&src, "carte.jpg", "image/jpeg", n as u64, None).unwrap();
            assert_eq!(v.extract(&i.id, &out).unwrap(), i.meta);
            assert_eq!(fs::read(&out).unwrap(), b, "{n}");
        }
        // Rouvert avec le bon mot de passe, même sans fichier de clé.
        drop(v);
        fs::remove_file(dir.join(KEY_FILE)).unwrap();
        assert!(exists(&dir));
        assert_eq!(Vault::open(&dir, "mangue43").err().unwrap().to_string(), "Mot de passe incorrect");
        let v = Vault::open(&dir, "mangue42").unwrap();
        let l = v.list().unwrap();
        assert_eq!((l.len(), l[0].meta.added), (7, 3 * CHUNK as u64 + 7));
        v.delete(&l[0].id).unwrap();
        assert_eq!(v.list().unwrap().len(), 6);
        // Nouvelle version d'un document : les deux restent, reliées.
        let n = v.add(&src, "carte.jpg", "image/jpeg", 9, Some(&l[1].id)).unwrap();
        assert_eq!(v.list().unwrap().iter().find(|i| i.id == n.id).unwrap().meta.group.as_ref(), Some(&l[1].id));
        assert!(v.add(&src, "carte.jpg", "image/jpeg", 9, Some("../x")).is_err());
    }

    #[test]
    fn nothing_readable_on_disk_and_damage_is_seen() {
        let d = tempfile::tempdir().unwrap();
        let (dir, src, out) = (d.path().join("coffre"), d.path().join("a"), d.path().join("b"));
        let v = Vault::create(&dir, "mangue42").unwrap();
        fs::write(&src, "SECRET ".repeat(30_000)).unwrap();
        let i = v.add(&src, "passeport.pdf", "application/pdf", 1, None).unwrap();
        let p = v.path(&i.id).unwrap();
        let b = fs::read(&p).unwrap();
        let has = |x: &[u8]| b.windows(x.len()).any(|w| w == x);
        assert!(!has(b"SECRET") && !has(b"passeport") && !has(b"mangue42"));
        // Coupé juste après un morceau, ou un seul octet changé : refusé, rien n'est écrit.
        let mut cut = b.clone();
        cut.truncate(b.len() - (b.len() - (MAGIC.len() + LOCK + PREFIX)) % (CHUNK + TAG));
        let mut flip = b.clone();
        *flip.last_mut().unwrap() ^= 1;
        for x in [cut, flip] {
            fs::write(&p, x).unwrap();
            assert!(v.extract(&i.id, &out).is_err());
            assert!(!out.exists());
        }
    }

    #[test]
    fn refusals() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("coffre");
        assert!(!exists(&dir));
        assert!(Vault::create(&dir, "court").is_err());
        let v = Vault::create(&dir, "assez long").unwrap();
        assert!(Vault::create(&dir, "un autre coffre").is_err());
        assert!(v.delete("../../etc/passwd").is_err());
        assert!(v.extract("00", d.path()).is_err());
        // Un fichier d'un autre coffre est ignoré, pas détruit.
        let other = Vault::create(&d.path().join("autre"), "mot de passe").unwrap();
        write(&d.path().join("a"), 10);
        let i = other.add(&d.path().join("a"), "x", "", 0, None).unwrap();
        fs::copy(other.path(&i.id).unwrap(), v.path(&i.id).unwrap()).unwrap();
        assert!(v.list().unwrap().is_empty());
        assert!(v.path(&i.id).unwrap().exists());
    }
}

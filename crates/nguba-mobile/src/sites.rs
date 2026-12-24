//! Sites d'arnaque connus (hameçonnage). Seule une empreinte de chaque domaine
//! est gardée : la liste entière tient dans 2 Mo.
//! Liste intégrée, remplaçable par une version plus récente signée par NGUBA.

use nguba_engine::bundle;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs;
use std::io;
use std::path::Path;

const FILE: &str = "sites-arnaque.bin";
const SIG: &str = "sites-arnaque.bin.sig";
const MAGIC: &[u8] = b"NGSITES1";
const HEADER: usize = 16;
/// Octets gardés par empreinte : une confusion sur 2,9 millions de questions.
const LEN: usize = 5;

pub struct Sites {
    pub version: u64,
    data: Cow<'static, [u8]>,
}

impl Sites {
    fn parse(data: Cow<'static, [u8]>) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "liste de sites illisible");
        let body = data.get(HEADER..).ok_or_else(invalid)?;
        if !data.starts_with(MAGIC) || body.len() % LEN != 0 || !body.as_chunks::<LEN>().0.is_sorted() {
            return Err(invalid());
        }
        let version = u64::from_le_bytes(data[8..HEADER].try_into().expect("longueur fixe"));
        Ok(Self { version, data })
    }

    pub fn embedded() -> Self {
        Self::parse(Cow::Borrowed(include_bytes!("../indicators/sites-arnaque.bin"))).expect("liste intégrée invalide")
    }

    /// La plus récente entre la liste intégrée et celle installée, revérifiée à chaque chargement.
    pub fn load(data_dir: &Path) -> Self {
        let own = Self::embedded();
        let installed = || {
            let b = fs::read(data_dir.join(FILE)).ok()?;
            let sig = fs::read_to_string(data_dir.join(SIG)).ok()?;
            bundle::verify_detached_with(&b, &sig, bundle::PUBLIC_KEY_HEX).ok()?;
            Self::parse(b.into()).ok()
        };
        match installed() {
            Some(i) if i.version > own.version => i,
            _ => own,
        }
    }

    pub fn install(data_dir: &Path, bytes: &[u8], sig: &str) -> io::Result<u64> {
        bundle::verify_detached_with(bytes, sig, bundle::PUBLIC_KEY_HEX)?;
        let v = Self::parse(bytes.to_vec().into())?.version;
        if v > Self::load(data_dir).version {
            let tmp = data_dir.join("sites-arnaque.tmp");
            fs::write(&tmp, bytes)?;
            fs::write(data_dir.join(SIG), sig.trim())?;
            fs::rename(&tmp, data_dir.join(FILE))?;
        }
        Ok(v)
    }

    pub fn len(&self) -> usize {
        (self.data.len() - HEADER) / LEN
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn has(&self, domain: &str) -> bool {
        let body = &self.data[HEADER..];
        let h = Sha256::digest(domain.as_bytes());
        let (mut a, mut b) = (0, self.len());
        while a < b {
            let m = (a + b) / 2;
            match body[m * LEN..(m + 1) * LEN].cmp(&h[..LEN]) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => a = m + 1,
                std::cmp::Ordering::Greater => b = m,
            }
        }
        false
    }

    /// `host` ou l'un de ses domaines parents est-il un site d'arnaque connu ?
    pub fn contains(&self, host: &str) -> bool {
        let host = host.trim_matches('.').to_ascii_lowercase();
        let mut h = host.as_str();
        while let Some((_, parent)) = h.split_once('.') {
            if self.has(h) {
                return true;
            }
            h = parent;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_list_works() {
        let s = Sites::embedded();
        assert!(s.len() > 300_000);
        assert!(s.contains("mon-espace-orange.info"));
        assert!(s.contains("WWW.mon-espace-orange.info."));
        for good in ["www.google.com", "orange.cm", "mtn.cm", "github.io", "pages.dev", "com", "", "sites.google.com", "web.whatsapp.com", "example.com"] {
            assert!(!s.contains(good), "{good}");
        }
    }

    #[test]
    fn broken_or_unsigned_lists_are_refused() {
        assert!(Sites::parse(Cow::Borrowed(b"NGSITES1")).is_err());
        let mut l = [MAGIC, &1u64.to_le_bytes(), &[2; LEN], &[1; LEN]].concat();
        assert!(Sites::parse(l.clone().into()).is_err());
        l.truncate(HEADER + LEN);
        assert_eq!(Sites::parse(l.clone().into()).unwrap().len(), 1);
        let d = tempfile::tempdir().unwrap();
        assert!(Sites::install(d.path(), &l, &"00".repeat(64)).is_err());
        assert!(!d.path().join(FILE).exists());
    }
}

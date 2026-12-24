//! Lecture d'un APK : archive ZIP, certificats de signature, chaînes DEX.
//!
//! Le lecteur ZIP est volontairement tolérant : les applications malveillantes
//! abîment exprès leur archive (faux chiffrement, méthode de compression
//! inconnue) pour qu'Android l'installe mais que les outils d'analyse échouent.

use flate2::read::DeflateDecoder;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom};

const MAX_CENTRAL_DIR: u64 = 64 * 1024 * 1024;
const MAX_SIGNING_BLOCK: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 400_000;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

pub(crate) fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    method: u16,
    csize: u64,
    /// Taille décompressée annoncée (peut mentir).
    pub size: u64,
    offset: u64,
}

pub struct Apk<R> {
    r: R,
    pub entries: Vec<Entry>,
    cd_offset: u64,
}

impl<R: Read + Seek> Apk<R> {
    /// Ouvre une archive ZIP (APK, JAR...). Erreur si ce n'en est pas une.
    pub fn open(mut r: R) -> io::Result<Self> {
        let len = r.seek(SeekFrom::End(0))?;
        let tail_len = len.min(65_557);
        r.seek(SeekFrom::Start(len - tail_len))?;
        let mut tail = vec![0; tail_len as usize];
        r.read_exact(&mut tail)?;
        // Fin de répertoire central : la dernière signature dont le répertoire tient dans le fichier.
        let (cd_size, cd_offset) = (0..tail.len().saturating_sub(21))
            .rev()
            .filter(|&i| tail[i..].starts_with(b"PK\x05\x06"))
            .find_map(|i| {
                let size = u32_at(&tail, i + 12)? as u64;
                let off = u32_at(&tail, i + 16)? as u64;
                (size <= MAX_CENTRAL_DIR && off + size <= len).then_some((size, off))
            })
            .ok_or_else(|| bad("pas une archive ZIP"))?;
        r.seek(SeekFrom::Start(cd_offset))?;
        let mut cd = vec![0; cd_size as usize];
        r.read_exact(&mut cd)?;
        let mut entries = Vec::new();
        let mut o = 0;
        while cd.get(o..o + 4) == Some(b"PK\x01\x02") && entries.len() < MAX_ENTRIES {
            let f = |x| u16_at(&cd, o + x).map(usize::from);
            let (Some(n), Some(e), Some(c)) = (f(28), f(30), f(32)) else { break };
            let (Some(csize), Some(size), Some(offset)) = (u32_at(&cd, o + 20), u32_at(&cd, o + 24), u32_at(&cd, o + 42)) else { break };
            let Some(name) = cd.get(o + 46..o + 46 + n) else { break };
            entries.push(Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                method: f(10).unwrap_or(0) as u16,
                csize: csize as u64,
                size: size as u64,
                offset: offset as u64,
            });
            o += 46 + n + e + c;
        }
        Ok(Self { r, entries, cd_offset })
    }

    pub fn find(&self, name: &str) -> Option<Entry> {
        self.entries.iter().find(|e| e.name == name).cloned()
    }

    /// Contenu décompressé, limité à `max` octets (protection contre les
    /// « bombes » de décompression).
    pub fn read(&mut self, e: &Entry, max: u64) -> io::Result<Vec<u8>> {
        self.r.seek(SeekFrom::Start(e.offset))?;
        let mut h = [0u8; 30];
        self.r.read_exact(&mut h)?;
        if &h[..4] != b"PK\x03\x04" {
            return Err(bad("entrée ZIP invalide"));
        }
        let skip = u16_at(&h, 26).unwrap_or(0) as u64 + u16_at(&h, 28).unwrap_or(0) as u64;
        let start = e.offset + 30 + skip;
        self.r.seek(SeekFrom::Start(start))?;
        let mut out = Vec::new();
        // Méthode inconnue : Android traite l'entrée comme non compressée.
        if e.method == 8 || (e.method != 0 && e.csize != e.size) {
            let res = DeflateDecoder::new((&mut self.r).take(e.csize)).take(max).read_to_end(&mut out);
            // Un flux abîmé rend quand même ce qui a pu être lu.
            return if out.is_empty() { res.map(|_| out) } else { Ok(out) };
        }
        (&mut self.r).take(e.csize.max(e.size).min(max)).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Certificats (DER) des signataires : blocs v2/v3, sinon signature v1.
    pub fn certificates(&mut self) -> Vec<Vec<u8>> {
        let mut certs = self.signing_block().map(|b| block_certs(&b)).unwrap_or_default();
        if certs.is_empty() {
            let v1: Vec<Entry> = self
                .entries
                .iter()
                .filter(|e| {
                    let n = e.name.to_ascii_uppercase();
                    n.starts_with("META-INF/") && [".RSA", ".DSA", ".EC"].iter().any(|x| n.ends_with(x))
                })
                .take(8)
                .cloned()
                .collect();
            for e in v1 {
                if let Some(c) = self.read(&e, 1024 * 1024).ok().and_then(|d| pkcs7_first_cert(&d)) {
                    certs.push(c);
                }
            }
        }
        certs.sort();
        certs.dedup();
        certs
    }

    fn signing_block(&mut self) -> Option<Vec<u8>> {
        let end = self.cd_offset;
        let mut foot = [0u8; 24];
        self.r.seek(SeekFrom::Start(end.checked_sub(24)?)).ok()?;
        self.r.read_exact(&mut foot).ok()?;
        if &foot[8..] != b"APK Sig Block 42" {
            return None;
        }
        let size = u64::from_le_bytes(foot[..8].try_into().ok()?);
        if !(24..=MAX_SIGNING_BLOCK).contains(&size) || size > end {
            return None;
        }
        self.r.seek(SeekFrom::Start(end - size)).ok()?;
        let mut b = vec![0; size as usize - 24];
        self.r.read_exact(&mut b).ok()?;
        Some(b)
    }

    pub fn into_inner(self) -> R {
        self.r
    }
}

/// Découpe `d` en (premier bloc préfixé par sa longueur, reste).
fn prefixed(d: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32_at(d, 0)? as usize;
    Some((d.get(4..n.checked_add(4)?)?, &d[4 + n..]))
}

fn block_certs(mut pairs: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while pairs.len() >= 12 {
        let n = u64::from_le_bytes(pairs[..8].try_into().unwrap()) as usize;
        let Some(body) = n.checked_add(8).and_then(|end| pairs.get(8..end)) else { break };
        if matches!(u32_at(body, 0), Some(0x7109_871a | 0xf053_68c0 | 0x1b93_ad61)) {
            let mut signers = prefixed(&body[4..]).map(|x| x.0).unwrap_or(&[]);
            while let Some((signer, rest)) = prefixed(signers) {
                signers = rest;
                // signataire > données signées > (empreintes, certificats, ...)
                let first = prefixed(signer)
                    .and_then(|(signed, _)| prefixed(signed))
                    .and_then(|(_, after)| prefixed(after))
                    .and_then(|(certs, _)| prefixed(certs));
                if let Some((c, _)) = first {
                    out.push(c.to_vec());
                }
            }
        }
        pairs = &pairs[8 + n..];
    }
    out
}

/// Élément DER : (étiquette, contenu, taille totale).
fn der(d: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *d.first()?;
    let l = *d.get(1)? as usize;
    let (len, h) = if l < 0x80 {
        (l, 2)
    } else {
        let n = l & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        (d.get(2..2 + n)?.iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    Some((tag, d.get(h..h.checked_add(len)?)?, h + len))
}

/// Premier certificat d'une signature PKCS#7 (`META-INF/*.RSA`).
fn pkcs7_first_cert(d: &[u8]) -> Option<Vec<u8>> {
    let (_, content_info, _) = der(d)?;
    let (_, _, oid) = der(content_info)?;
    let (_, explicit, _) = der(&content_info[oid..])?;
    let (_, mut signed, _) = der(explicit)?;
    while !signed.is_empty() {
        let (tag, body, n) = der(signed)?;
        if tag == 0xA0 {
            let (_, _, c) = der(body)?;
            return Some(body[..c].to_vec());
        }
        signed = &signed[n..];
    }
    None
}

/// Appelle `f` pour chaque chaîne de la table d'un fichier DEX.
pub fn dex_strings(d: &[u8], mut f: impl FnMut(&[u8])) {
    if !d.starts_with(b"dex\n") {
        return;
    }
    let (Some(n), Some(off)) = (u32_at(d, 0x38), u32_at(d, 0x3c)) else { return };
    for i in 0..n as usize {
        let Some(p) = i.checked_mul(4).and_then(|x| x.checked_add(off as usize)).and_then(|x| u32_at(d, x)) else { return };
        let mut p = p as usize;
        // Longueur ULEB128, puis les octets jusqu'au zéro final.
        while d.get(p).is_some_and(|b| b & 0x80 != 0) {
            p += 1;
        }
        let Some(rest) = d.get(p + 1..) else { continue };
        let end = rest.iter().take(4096).position(|&b| b == 0).unwrap_or(rest.len().min(4096));
        f(&rest[..end]);
    }
}

/// Empreintes et taille d'un fichier, sans le charger en mémoire.
pub struct FileHash {
    pub sha256: String,
    pub sha1: String,
    pub size: u64,
}

pub fn hash_reader(mut r: impl Read) -> io::Result<FileHash> {
    let (mut a, mut b) = (Sha256::new(), Sha1::new());
    let mut buf = vec![0u8; 128 * 1024];
    let mut size = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(FileHash { sha256: hex::encode(a.finalize()), sha1: hex::encode(b.finalize()), size });
        }
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        size += n as u64;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Fabrique une archive ZIP (entrées non compressées). `method` permet de
    /// mentir sur la méthode de compression, comme le font certains maliciels.
    pub fn zip(files: &[(&str, &[u8])], method: u16, block: &[u8]) -> Vec<u8> {
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let off = out.len() as u32;
            let mut common = Vec::new();
            common.extend(20u16.to_le_bytes());
            common.extend(1u16.to_le_bytes()); // « chiffré » : mensonge ignoré par Android
            common.extend(method.to_le_bytes());
            common.extend([0; 8]);
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend(0u16.to_le_bytes());
            out.extend(b"PK\x03\x04");
            out.extend(&common);
            out.extend(name.as_bytes());
            out.extend(*data);
            cd.extend(b"PK\x01\x02\x14\x00");
            cd.extend(&common);
            cd.extend([0; 10]);
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        out.extend(block);
        let off = out.len() as u32;
        out.extend(&cd);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend([(files.len() as u16).to_le_bytes(); 2].concat());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(off.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    fn pre(d: &[u8]) -> Vec<u8> {
        [&(d.len() as u32).to_le_bytes()[..], d].concat()
    }

    /// Bloc de signature v2 minimal contenant `cert`.
    pub fn v2_block(cert: &[u8]) -> Vec<u8> {
        let signed = [pre(b"digest"), pre(&pre(cert))].concat();
        let signers = pre(&pre(&pre(&signed)));
        let value = [&0x7109_871au32.to_le_bytes()[..], &signers].concat();
        let pair = [&(value.len() as u64).to_le_bytes()[..], &value].concat();
        let size = (pair.len() as u64 + 24).to_le_bytes();
        [&size[..], &pair, &size, b"APK Sig Block 42"].concat()
    }

    /// DEX réduit à sa table de chaînes.
    pub fn dex(strings: &[&str]) -> Vec<u8> {
        let mut d = b"dex\n035\0".to_vec();
        d.resize(0x70, 0);
        d[0x38..0x3c].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        d[0x3c..0x40].copy_from_slice(&0x70u32.to_le_bytes());
        let mut off = 0x70 + 4 * strings.len();
        let mut data = Vec::new();
        for s in strings {
            d.extend((off as u32).to_le_bytes());
            data.push(s.len() as u8 & 0x7f);
            data.extend(s.as_bytes());
            data.push(0);
            off += s.len() + 2;
        }
        d.extend(data);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_entries_even_with_lying_headers() {
        for method in [0, 0x4d2] {
            let z = zip(&[("a.txt", b"bonjour"), ("b/c", b"xyz")], method, b"");
            let mut a = Apk::open(Cursor::new(z)).unwrap();
            assert_eq!(a.entries.len(), 2);
            let e = a.find("a.txt").unwrap();
            assert_eq!(a.read(&e, 100).unwrap(), b"bonjour", "méthode {method}");
            assert_eq!(a.read(&e, 3).unwrap(), b"bon");
        }
    }

    #[test]
    fn finds_v2_certificate() {
        let z = zip(&[("a", b"1")], 0, &v2_block(b"CERTIFICAT"));
        assert_eq!(Apk::open(Cursor::new(z)).unwrap().certificates(), vec![b"CERTIFICAT".to_vec()]);
    }

    #[test]
    fn dex_strings_are_listed() {
        let mut v = Vec::new();
        dex_strings(&dex(&["abc", "Lx/Y;"]), |s| v.push(String::from_utf8_lossy(s).into_owned()));
        assert_eq!(v, ["abc", "Lx/Y;"]);
    }

    /// Aucun contenu piégé ne doit faire paniquer le lecteur.
    #[test]
    fn damaged_input_never_panics() {
        let good = zip(&[("classes.dex", &dex(&["abc"])), ("b", b"xyz")], 8, &v2_block(b"CERT"));
        let mut seed = 12345u32;
        for _ in 0..3000 {
            let mut d = good.clone();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = (seed >> 8) as usize % d.len();
                d[i] = seed as u8;
            }
            d.truncate(d.len() - (seed >> 5) as usize % 8);
            dex_strings(&d, |_| {});
            if let Ok(mut a) = Apk::open(Cursor::new(d)) {
                a.certificates();
                for e in a.entries.clone() {
                    let _ = a.read(&e, 4096);
                }
            }
        }
    }
}

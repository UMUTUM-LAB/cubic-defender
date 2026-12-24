//! Lecture du manifeste Android compilé (`AndroidManifest.xml` binaire).

use crate::apk::{u16_at, u32_at};
use std::collections::BTreeSet;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Manifest {
    pub package: String,
    pub version_name: String,
    pub target_sdk: u32,
    pub debuggable: bool,
    /// Morceau d'application (langue, écran, processeur) : ne se juge pas seul.
    pub split: bool,
    pub permissions: BTreeSet<String>,
    /// Actions et catégories écoutées par les composants.
    pub intents: BTreeSet<String>,
    /// Permissions exigées par les services et récepteurs (`BIND_...`).
    pub guards: BTreeSet<String>,
}

const NO_STRING: u32 = u32::MAX;
// Identifiants des attributs `android:` : fiables même si leur nom est effacé.
const NAME: u32 = 0x0101_0003;
const PERMISSION: u32 = 0x0101_0006;
const DEBUGGABLE: u32 = 0x0101_000f;
const MIN_SDK: u32 = 0x0101_020c;
const TARGET_SDK: u32 = 0x0101_0270;
const VERSION_NAME: u32 = 0x0101_021c;

struct Pool<'a> {
    d: &'a [u8],
    utf8: bool,
    count: u32,
    strings: usize,
}

impl<'a> Pool<'a> {
    fn parse(d: &'a [u8]) -> Option<Self> {
        Some(Self { d, count: u32_at(d, 8)?, utf8: u32_at(d, 16)? & 0x100 != 0, strings: u32_at(d, 20)? as usize })
    }

    fn get(&self, i: u32) -> Option<String> {
        if i >= self.count {
            return None;
        }
        let mut p = self.strings.checked_add(u32_at(self.d, 28 + i as usize * 4)? as usize)?;
        if self.utf8 {
            // Deux longueurs (caractères puis octets), sur 1 ou 2 octets.
            p += if self.d.get(p)? & 0x80 != 0 { 2 } else { 1 };
            let b = *self.d.get(p)? as usize;
            let (n, h) = if b & 0x80 != 0 { ((b & 0x7f) << 8 | *self.d.get(p + 1)? as usize, 2) } else { (b, 1) };
            Some(String::from_utf8_lossy(self.d.get(p + h..p + h + n)?).into_owned())
        } else {
            let b = u16_at(self.d, p)? as usize;
            let (n, h) = if b & 0x8000 != 0 { ((b & 0x7fff) << 16 | u16_at(self.d, p + 2)? as usize, 4) } else { (b, 2) };
            let raw = self.d.get(p + h..(p + h).checked_add(n * 2)?)?;
            let u: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            Some(String::from_utf16_lossy(&u))
        }
    }
}

pub fn parse(d: &[u8]) -> Option<Manifest> {
    let mut m = Manifest::default();
    let mut min_sdk = 0;
    let mut pool: Option<Pool> = None;
    let mut ids: &[u8] = &[];
    // Android ne vérifie pas le type du fichier : on lit les blocs quoi qu'il en soit.
    let mut o = u16_at(d, 2)?.max(8) as usize;
    while let (Some(kind), Some(size)) = (u16_at(d, o), u32_at(d, o + 4)) {
        let size = size as usize;
        if size < 8 {
            break;
        }
        let chunk = &d[o..o.saturating_add(size).min(d.len())];
        match kind {
            0x0001 if pool.is_none() => pool = Pool::parse(chunk),
            0x0180 => ids = chunk.get(8..).unwrap_or(&[]),
            0x0102 => {
                if let Some(p) = &pool {
                    start_element(chunk, p, ids, &mut m, &mut min_sdk);
                }
            }
            _ => {}
        }
        o += size;
    }
    if m.target_sdk == 0 {
        m.target_sdk = min_sdk.max(1);
    }
    (!m.package.is_empty()).then_some(m)
}

fn start_element(c: &[u8], pool: &Pool, ids: &[u8], m: &mut Manifest, min_sdk: &mut u32) -> Option<()> {
    let ext = u16_at(c, 2)? as usize;
    let tag = pool.get(u32_at(c, ext + 4)?)?;
    let first = ext + u16_at(c, ext + 8)? as usize;
    let step = (u16_at(c, ext + 10)? as usize).max(20);
    for i in 0..u16_at(c, ext + 12)? as usize {
        let a = first + i * step;
        let name_idx = u32_at(c, a + 4)?;
        let id = u32_at(ids, name_idx as usize * 4).unwrap_or(0);
        let raw = u32_at(c, a + 8)?;
        let ty = *c.get(a + 15)?;
        let data = u32_at(c, a + 16)?;
        let text = || pool.get(if raw != NO_STRING { raw } else if ty == 3 { data } else { NO_STRING }).unwrap_or_default();
        match (tag.as_str(), id) {
            ("manifest", 0) if pool.get(name_idx).as_deref() == Some("package") => m.package = text(),
            ("manifest", 0) if pool.get(name_idx).as_deref() == Some("split") => m.split = !text().is_empty(),
            ("manifest", VERSION_NAME) => m.version_name = text(),
            ("uses-sdk", MIN_SDK) => *min_sdk = data,
            ("uses-sdk", TARGET_SDK) => m.target_sdk = data,
            ("application", DEBUGGABLE) => m.debuggable = data != 0,
            ("uses-permission" | "uses-permission-sdk-23", NAME) => {
                m.permissions.insert(text());
            }
            ("action" | "category", NAME) => {
                m.intents.insert(text());
            }
            ("service" | "receiver", PERMISSION) => {
                m.guards.insert(text());
            }
            _ => {}
        }
    }
    Some(())
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Attribut : (identifiant Android ou 0 pour `package`, valeur).
    pub enum Val<'a> {
        S(&'a str),
        I(u32),
    }
    /// Identifiant fictif de l'attribut `split`, qui n'en a pas.
    pub const SPLIT: u32 = u32::MAX;
    pub type Tag<'a> = (&'a str, Vec<(u32, Val<'a>)>);

    /// Fabrique un manifeste binaire (chaînes UTF-16).
    pub fn axml(tags: &[Tag]) -> Vec<u8> {
        let mut ids: Vec<u32> = tags.iter().flat_map(|t| t.1.iter().map(|a| a.0)).filter(|i| *i != 0 && *i != SPLIT).collect();
        ids.sort();
        ids.dedup();
        let mut strs: Vec<String> = ids.iter().map(|_| String::new()).collect();
        let mut idx = |s: &str| {
            strs.push(s.to_string());
            strs.len() as u32 - 1
        };
        let mut body = Vec::new();
        for (tag, attrs) in tags {
            let mut a = Vec::new();
            for (id, v) in attrs {
                let n = if *id == 0 { idx("package") } else if *id == SPLIT { idx("split") } else { ids.iter().position(|x| x == id).unwrap() as u32 };
                let (raw, ty, data) = match v {
                    Val::S(s) => {
                        let i = idx(s);
                        (i, 3u32, i)
                    }
                    Val::I(i) => (u32::MAX, 0x10, *i),
                };
                for x in [u32::MAX, n, raw, ty << 24 | 8, data] {
                    a.extend(x.to_le_bytes());
                }
            }
            let t = idx(tag);
            body.extend(0x0010_0102u32.to_le_bytes());
            body.extend((36 + a.len() as u32).to_le_bytes());
            for x in [1, u32::MAX, u32::MAX, t, 20 | 20 << 16, attrs.len() as u32, 0] {
                body.extend(x.to_le_bytes());
            }
            body.extend(a);
        }
        let (mut offs, mut data) = (Vec::new(), Vec::new());
        for s in &strs {
            offs.extend((data.len() as u32).to_le_bytes());
            let u: Vec<u16> = s.encode_utf16().collect();
            data.extend((u.len() as u16).to_le_bytes());
            u.iter().for_each(|c| data.extend(c.to_le_bytes()));
            data.extend([0, 0]);
        }
        data.resize(data.len().next_multiple_of(4), 0);
        let mut out = Vec::new();
        let start = 28 + offs.len() as u32;
        for x in [0x001c_0001, start + data.len() as u32, strs.len() as u32, 0, 0, start, 0] {
            out.extend(x.to_le_bytes());
        }
        out.extend(offs);
        out.extend(data);
        out.extend(0x0008_0180u32.to_le_bytes());
        out.extend((8 + 4 * ids.len() as u32).to_le_bytes());
        ids.iter().for_each(|i| out.extend(i.to_le_bytes()));
        out.extend(body);
        let mut head = 0x0008_0003u32.to_le_bytes().to_vec();
        head.extend((out.len() as u32 + 8).to_le_bytes());
        head.extend(out);
        head
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{axml, Val::*};
    use super::*;

    fn sample() -> Vec<u8> {
        axml(&[
            ("manifest", vec![(0, S("com.exemple.é")), (VERSION_NAME, S("1.2"))]),
            ("uses-sdk", vec![(MIN_SDK, I(21)), (TARGET_SDK, I(34))]),
            ("uses-permission", vec![(NAME, S("android.permission.INTERNET"))]),
            ("application", vec![(DEBUGGABLE, I(u32::MAX))]),
            ("service", vec![(NAME, S(".S")), (PERMISSION, S("android.permission.BIND_ACCESSIBILITY_SERVICE"))]),
            ("action", vec![(NAME, S("android.intent.action.BOOT_COMPLETED"))]),
        ])
    }

    #[test]
    fn parses_binary_manifest() {
        let m = parse(&sample()).unwrap();
        assert_eq!((m.package.as_str(), m.version_name.as_str(), m.target_sdk, m.debuggable), ("com.exemple.é", "1.2", 34, true));
        assert!(m.permissions.contains("android.permission.INTERNET"));
        assert!(m.guards.contains("android.permission.BIND_ACCESSIBILITY_SERVICE"));
        assert!(m.intents.contains("android.intent.action.BOOT_COMPLETED"));
    }

    #[test]
    fn damaged_manifest_never_panics() {
        let good = sample();
        for i in 0..good.len() {
            for v in [0, 0x7f, 0xff] {
                let mut d = good.clone();
                d[i] = v;
                parse(&d);
            }
            parse(&good[..i]);
        }
    }
}

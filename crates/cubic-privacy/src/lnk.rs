//! Lecture minimale d'un raccourci Windows (.lnk, format MS-SHLLINK) :
//! on n'en extrait que la cible et les arguments.

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shortcut {
    pub target: Option<String>,
    pub arguments: Option<String>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn cstr(b: &[u8], o: usize) -> Option<String> {
    let rest = b.get(o..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    // Page de code ANSI : les caractères non ASCII sont rares dans les chemins d'installation.
    Some(rest[..end].iter().map(|&c| c as char).collect())
}

fn wstr(b: &[u8], o: usize) -> Option<String> {
    let mut u = Vec::new();
    let mut i = o;
    loop {
        let c = u16_at(b, i)?;
        if c == 0 {
            break;
        }
        u.push(c);
        i += 2;
    }
    Some(String::from_utf16_lossy(&u))
}

pub fn parse(b: &[u8]) -> Option<Shortcut> {
    if u32_at(b, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(b, 20)?;
    let unicode = flags & 0x80 != 0;
    let mut pos = 0x4C;
    if flags & 0x1 != 0 {
        pos += 2 + u16_at(b, pos)? as usize;
    }
    let mut out = Shortcut::default();
    if flags & 0x2 != 0 {
        let li = pos;
        let size = u32_at(b, li)? as usize;
        let hsize = u32_at(b, li + 4)?;
        let liflags = u32_at(b, li + 8)?;
        if liflags & 0x1 != 0 {
            let (base, suffix) = if hsize >= 0x24 {
                (wstr(b, li + u32_at(b, li + 28)? as usize), wstr(b, li + u32_at(b, li + 32)? as usize))
            } else {
                (cstr(b, li + u32_at(b, li + 16)? as usize), cstr(b, li + u32_at(b, li + 24)? as usize))
            };
            if let Some(base) = base {
                out.target = Some(format!("{base}{}", suffix.unwrap_or_default()));
            }
        }
        pos += size;
    }
    // Chaînes : nom, chemin relatif, dossier de travail, arguments, icône.
    let mut strings = Vec::new();
    for bit in [0x4u32, 0x8, 0x10, 0x20, 0x40] {
        if flags & bit == 0 {
            strings.push(None);
            continue;
        }
        let n = u16_at(b, pos)? as usize;
        pos += 2;
        let s = if unicode {
            let u: Vec<u16> = (0..n).filter_map(|i| u16_at(b, pos + 2 * i)).collect();
            pos += 2 * n;
            String::from_utf16_lossy(&u)
        } else {
            let s: String = b.get(pos..pos + n)?.iter().map(|&c| c as char).collect();
            pos += n;
            s
        };
        strings.push(Some(s));
    }
    if out.target.is_none() {
        out.target = strings[1].clone(); // chemin relatif
    }
    out.arguments = strings[3].clone().filter(|s| !s.is_empty());
    Some(out)
}

pub fn read(path: &std::path::Path) -> Option<Shortcut> {
    parse(&std::fs::read(path).ok()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Construit un .lnk minimal (LinkInfo ANSI + arguments Unicode).
    pub fn build(target: &str, args: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0x4C];
        b[0] = 0x4C;
        let flags: u32 = 0x2 | 0x20 | 0x80;
        b[20..24].copy_from_slice(&flags.to_le_bytes());
        // LinkInfo : en-tête 0x1C, chemin local puis suffixe vide.
        let base = 0x1C;
        let path_off = base;
        let suffix_off = path_off + target.len() + 1;
        let size = suffix_off + 1;
        let mut li = vec![0u8; size];
        li[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        li[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        li[8..12].copy_from_slice(&1u32.to_le_bytes());
        li[16..20].copy_from_slice(&(path_off as u32).to_le_bytes());
        li[24..28].copy_from_slice(&(suffix_off as u32).to_le_bytes());
        li[path_off..path_off + target.len()].copy_from_slice(target.as_bytes());
        b.extend(li);
        let a: Vec<u16> = args.encode_utf16().collect();
        b.extend((a.len() as u16).to_le_bytes());
        for c in a {
            b.extend(c.to_le_bytes());
        }
        b
    }

    #[test]
    fn parses_target_and_arguments() {
        let l = build(r"C:\Program Files\App\app.exe", "--minimized");
        let s = parse(&l).unwrap();
        assert_eq!(s.target.as_deref(), Some(r"C:\Program Files\App\app.exe"));
        assert_eq!(s.arguments.as_deref(), Some("--minimized"));
        assert!(parse(b"not a link").is_none());
    }
}

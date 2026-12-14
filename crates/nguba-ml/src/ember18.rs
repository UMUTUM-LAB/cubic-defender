//! Caractéristiques « EMBER v2 » (2381 valeurs), le format des jeux de
//! données EMBER 2018 et SOREL-20M.
//!
//! Les vecteurs de SOREL-20M ont été calculés par Sophos avec la fonction
//! `PEFeatureExtractor.feature_vector()` d'EMBER et la bibliothèque LIEF
//! 0.10.1 (vérifié : les fonctions exportées y sont hachées sous la forme
//! `str(Function)`, propre à LIEF 0.10). Ce module reproduit ce calcul :
//! l'analyse du PE suit pas à pas le code de LIEF 0.10.1 (`src/PE/Parser.cpp`,
//! `Parser.tcc`, `Binary.cpp`, `BinaryStream`), y compris ses cas où
//! l'analyse entière échoue (le vecteur ne garde alors que les octets et les
//! chaînes, comme dans EMBER).
//!
//! Le modèle entraîné sur SOREL-20M ne peut pas être distribué sans l'accord
//! écrit de Sophos : ce module ne sert qu'à le préparer.

use crate::lief_ord::TABLES;
use std::collections::HashSet;

pub const DIM: usize = 2381;

// ---------------------------------------------------------------------------
// Hachage de caractéristiques (sklearn FeatureHasher, MurmurHash3 32 bits)
// ---------------------------------------------------------------------------

pub fn murmur3_32(data: &[u8], seed: u32) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (chunks, tail) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let mut k = 0u32;
    if tail.len() >= 3 {
        k ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k ^= tail[0] as u32;
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

fn hash_add(out: &mut [f64], name: &[u8], value: f64) {
    let n = out.len() as i64;
    let h = murmur3_32(name, 0);
    let idx = if h == i32::MIN { (i32::MAX as i64 - (n - 1)) % n } else { (h as i64).abs() % n };
    out[idx as usize] += if h >= 0 { value } else { -value };
}

fn hash_strings<'a>(n: usize, items: impl IntoIterator<Item = &'a [u8]>) -> Vec<f64> {
    let mut v = vec![0.0; n];
    for it in items {
        hash_add(&mut v, it, 1.0);
    }
    v
}

// ---------------------------------------------------------------------------
// Flux d'octets avec les règles de lecture de LIEF (VectorStream)
// ---------------------------------------------------------------------------

/// Lecture hors du fichier là où LIEF lève `read_out_of_bound`.
#[derive(Debug)]
struct OutOfBound;

struct Stream<'a> {
    d: &'a [u8],
}

impl<'a> Stream<'a> {
    fn size(&self) -> u64 {
        self.d.len() as u64
    }
    /// `read_at` : échoue si `offset > size` ou `offset + size > size`.
    fn at(&self, off: u64, len: u64) -> Option<&'a [u8]> {
        let end = off.checked_add(len)?;
        if off > self.size() || end > self.size() {
            return None;
        }
        Some(&self.d[off as usize..end as usize])
    }
    fn can(&self, off: u64, len: u64) -> bool {
        self.at(off, len).is_some()
    }
    fn u16(&self, off: u64) -> Option<u16> {
        self.at(off, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&self, off: u64) -> Option<u32> {
        self.at(off, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&self, off: u64) -> Option<u64> {
        self.at(off, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    /// `peek_string_at` : chaîne vide si le premier octet est illisible ;
    /// `read_out_of_bound` si la chaîne atteint la fin du fichier sans zéro.
    fn string_at(&self, off: u64) -> Result<Vec<u8>, OutOfBound> {
        if !self.can(off, 1) {
            return Ok(Vec::new());
        }
        let rest = &self.d[off as usize..];
        match rest.iter().position(|&c| c == 0) {
            Some(p) => Ok(rest[..p].to_vec()),
            None => Err(OutOfBound),
        }
    }
}

// ---------------------------------------------------------------------------
// Binaire PE vu par LIEF 0.10.1
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Section {
    name: Vec<u8>,
    vsize: u32,
    va: u32,
    size: u32,
    offset: u32,
    characteristics: u32,
    content_len: Option<(usize, usize)>,
}

struct Import {
    name: Vec<u8>,
    /// Nom des fonctions, ou ordinal (`None` = importée par ordinal).
    entries: Vec<(Option<Vec<u8>>, u16)>,
}

struct Lief {
    pe64: bool,
    lfanew: u32,
    // En-tête COFF
    machine: u16,
    timestamp: u32,
    characteristics: u16,
    nsyms: u32,
    symtab: u32,
    sizeof_opt: u16,
    // En-tête optionnel
    major_linker: u8,
    minor_linker: u8,
    sizeof_code: u32,
    aep: u32,
    imagebase: u64,
    section_alignment: u32,
    file_alignment: u32,
    os_ver: (u16, u16),
    img_ver: (u16, u16),
    sub_ver: (u16, u16),
    sizeof_image: u32,
    sizeof_headers: u32,
    subsystem: u16,
    dll_characteristics: u16,
    heap_commit: u64,
    dirs: Vec<(u32, u32)>,
    sections: Vec<Section>,
    imports: Vec<Import>,
    has_imports: bool,
    exports: Vec<(Vec<u8>, u32)>,
    has_exports: bool,
    has_signature: bool,
    has_tls: bool,
    has_relocations: bool,
    has_debug: bool,
    has_resources: bool,
    symbols: usize,
}

fn align(v: u64, a: u64) -> u64 {
    if a > 0 && !v.is_multiple_of(a) {
        v + (a - v % a)
    } else {
        v
    }
}

impl Lief {
    /// `is_pe` puis `get_type` : `None` quand LIEF lève `bad_format` ou
    /// `read_out_of_bound` (EMBER passe alors sans analyse PE).
    fn parse(d: &[u8]) -> Option<Lief> {
        let s = Stream { d };
        if d.len() < 64 || d[0] != b'M' || d[1] != b'Z' {
            return None;
        }
        let lfanew = s.u32(0x3c)?;
        if lfanew as u64 + 24 >= s.size() {
            return None;
        }
        if s.at(lfanew as u64, 4)? != b"PE\0\0" {
            return None;
        }
        // get_type lit un en-tête optionnel PE32 complet (96 octets).
        let oh = lfanew as u64 + 24;
        s.at(oh, 96)?;
        let magic = s.u16(oh)?;
        let pe64 = match magic {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        // parse_headers : en-tête optionnel complet (96 ou 112 octets).
        let opt_size: u64 = if pe64 { 112 } else { 96 };
        if !s.can(oh, opt_size) {
            return None;
        }
        let fh = lfanew as u64 + 4;
        let rd16 = |o: u64| s.u16(o).unwrap_or(0);
        let rd32 = |o: u64| s.u32(o).unwrap_or(0);
        let rd64 = |o: u64| s.u64(o).unwrap_or(0);
        let mut b = Lief {
            pe64,
            lfanew,
            machine: rd16(fh),
            timestamp: rd32(fh + 4),
            symtab: rd32(fh + 8),
            nsyms: rd32(fh + 12),
            sizeof_opt: rd16(fh + 16),
            characteristics: rd16(fh + 18),
            major_linker: d[(oh + 2) as usize],
            minor_linker: d[(oh + 3) as usize],
            sizeof_code: rd32(oh + 4),
            aep: rd32(oh + 16),
            imagebase: if pe64 { rd64(oh + 24) } else { rd32(oh + 28) as u64 },
            section_alignment: rd32(oh + 32),
            file_alignment: rd32(oh + 36),
            os_ver: (rd16(oh + 40), rd16(oh + 42)),
            img_ver: (rd16(oh + 44), rd16(oh + 46)),
            sub_ver: (rd16(oh + 48), rd16(oh + 50)),
            sizeof_image: rd32(oh + 56),
            sizeof_headers: rd32(oh + 60),
            subsystem: rd16(oh + 68),
            dll_characteristics: rd16(oh + 70),
            heap_commit: if pe64 { rd64(oh + 96) } else { rd32(oh + 84) as u64 },
            dirs: Vec::new(),
            sections: Vec::new(),
            imports: Vec::new(),
            has_imports: false,
            exports: Vec::new(),
            has_exports: false,
            has_signature: false,
            has_tls: false,
            has_relocations: false,
            has_debug: false,
            has_resources: false,
            symbols: 0,
        };
        b.parse_sections(&s);
        b.parse_data_directories(&s);
        // parse_symbols n'intercepte que `corrupted` : un nom de symbole
        // illisible fait échouer toute l'analyse.
        if b.parse_symbols(&s).is_err() {
            return None;
        }
        Some(b)
    }

    fn parse_sections(&mut self, s: &Stream) {
        let off = self.lfanew as u64 + 24 + self.sizeof_opt as u64;
        let n = self.coff_nsections(s) as u64;
        let Some(raw) = s.at(off, n * 40) else { return };
        for i in 0..n as usize {
            let h = &raw[i * 40..i * 40 + 40];
            let r32 = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
            let name_full = &h[..8];
            let name = py_name(&name_full[..name_full.iter().position(|&c| c == 0).unwrap_or(8)]);
            let (vsize, va, size, offset) = (r32(8), r32(12), r32(16), r32(20));
            let mut to_read = if vsize > 0 { vsize.min(size) } else { size };
            let end = offset.wrapping_add(to_read);
            if end as u64 > s.size() {
                let delta = end.wrapping_sub(s.size() as u32);
                to_read = to_read.wrapping_sub(delta);
            }
            let content_len = if to_read as u64 > 3 * 1024 * 1024 * 1024 {
                None
            } else {
                s.at(offset as u64, to_read as u64).map(|_| (offset as usize, to_read as usize))
            };
            self.sections.push(Section { name, vsize, va, size, offset, characteristics: r32(36), content_len });
        }
    }

    fn coff_nsections(&self, s: &Stream) -> u16 {
        s.u16(self.lfanew as u64 + 6).unwrap_or(0)
    }

    fn rva_to_offset(&self, rva: u64) -> u64 {
        let sec = self.sections.iter().find(|x| rva >= x.va as u64 && rva < x.va as u64 + x.vsize as u64);
        let Some(sec) = sec else { return rva as u32 as u64 };
        let mut sa = self.section_alignment as u64;
        let fa = self.file_alignment as u64;
        if sa < 0x1000 {
            sa = fa;
        }
        let va = align(sec.va as u64, sa);
        let off = align(sec.offset as u64, fa);
        rva.wrapping_sub(va).wrapping_add(off)
    }

    fn section_from_offset(&self, off: u64) -> Option<&Section> {
        // pointerto_raw_data() + sizeof_raw_data() : somme en 32 bits dans LIEF.
        self.sections.iter().find(|x| off >= x.offset as u64 && off < x.offset.wrapping_add(x.size) as u64)
    }

    /// Le répertoire `i` a une adresse non nulle et tombe dans une section.
    fn dir_in_section(&self, i: usize) -> Option<u64> {
        let (rva, _) = *self.dirs.get(i)?;
        if rva == 0 {
            return None;
        }
        let off = self.rva_to_offset(rva as u64);
        self.section_from_offset(off).map(|_| off)
    }

    fn parse_data_directories(&mut self, s: &Stream) {
        let opt_size: u64 = if self.pe64 { 112 } else { 96 };
        let off = self.lfanew as u64 + 24 + opt_size;
        let Some(raw) = s.at(off, 15 * 8) else { return };
        for i in 0..15 {
            let r = &raw[i * 8..i * 8 + 8];
            self.dirs.push((u32::from_le_bytes([r[0], r[1], r[2], r[3]]), u32::from_le_bytes([r[4], r[5], r[6], r[7]])));
        }
        if self.dirs[1].0 > 0 {
            let _ = self.parse_imports(s);
        }
        if self.dirs[0].0 > 0 {
            let _ = self.parse_exports(s);
        }
        if self.dirs[4].0 > 0 {
            self.parse_signature(s);
        }
        if let Some(off) = self.dir_in_section(9) {
            let n = if self.pe64 { 40 } else { 24 };
            self.has_tls = s.can(off, n);
        }
        if let Some(off) = self.dir_in_section(5) {
            self.has_relocations = self.parse_relocations(s, off as u32).unwrap_or(false);
        }
        if self.dir_in_section(6).is_some() {
            self.has_debug = true;
        }
        if let Some(off) = self.dir_in_section(2) {
            let off = off as u32 as u64;
            self.has_resources = s.can(off, 16) && s.can(off + 16, 8);
        }
    }

    fn parse_imports(&mut self, s: &Stream) -> Result<(), OutOfBound> {
        let w: u64 = if self.pe64 { 8 } else { 4 };
        let rd = |o: u64| if self.pe64 { s.u64(o) } else { s.u32(o).map(|v| v as u64) };
        let mut pos = self.rva_to_offset(self.dirs[1].0 as u64);
        if !s.can(pos, 20) {
            return Ok(());
        }
        let mut out = Vec::new();
        let res = (|| {
            while let Some(h) = s.at(pos, 20) {
                pos += 20;
                let r32 = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
                let (ilt, name_rva, iat) = (r32(0), r32(12), r32(16));
                if name_rva == 0 {
                    break;
                }
                let name = s.string_at(self.rva_to_offset(name_rva as u64))?;
                if !(4..=255).contains(&name.len()) || !printable(&name) {
                    continue;
                }
                let mut lt_off = if ilt > 0 { self.rva_to_offset(ilt as u64) } else { 0 };
                let mut iat_off = if iat > 0 { self.rva_to_offset(iat as u64) } else { 0 };
                let (mut iat_v, mut table) = (0u64, 0u64);
                if iat_off > 0 {
                    if let Some(v) = rd(iat_off) {
                        iat_v = v;
                        table = v;
                        iat_off += w;
                    }
                }
                if lt_off > 0 {
                    if let Some(v) = rd(lt_off) {
                        table = v;
                        lt_off += w;
                    }
                }
                let mut entries = Vec::new();
                while table != 0 || iat_v != 0 {
                    let data = if table > 0 { table } else { iat_v };
                    // ImportEntry::is_ordinal (0.10) : bit 31/63 levé ET bits 15 à 30/62 nuls.
                    let mask: u64 = if self.pe64 { 1 << 63 } else { 0x8000_0000 };
                    let ordinal = data & mask != 0 && (data & !mask) >> 15 == 0;
                    if ordinal {
                        entries.push((None, (data & 0xffff) as u16));
                    } else {
                        let hint = self.rva_to_offset(data);
                        let nm = s.string_at(hint.wrapping_add(2))?;
                        if !nm.is_empty() && nm.len() <= 0x1000 && printable(&nm) {
                            entries.push((Some(nm), 0));
                        }
                    }
                    iat_v = if iat_off > 0 {
                        match rd(iat_off) {
                            Some(v) => {
                                iat_off += w;
                                v
                            }
                            None => 0,
                        }
                    } else {
                        0
                    };
                    table = if lt_off > 0 {
                        match rd(lt_off) {
                            Some(v) => {
                                lt_off += w;
                                v
                            }
                            None => 0,
                        }
                    } else {
                        0
                    };
                }
                out.push(Import { name, entries });
            }
            Ok(())
        })();
        self.has_imports = res.is_ok() && !out.is_empty();
        self.imports = out;
        res
    }

    fn parse_exports(&mut self, s: &Stream) -> Result<(), OutOfBound> {
        const LIMIT: u32 = 0x100_0000;
        let (rva, size) = self.dirs[0];
        let off = self.rva_to_offset(rva as u64) as u32 as u64;
        let range = (rva, rva.wrapping_add(size));
        let Some(h) = s.at(off, 40) else { return Ok(()) };
        let r32 = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
        let (ord_base, n_addr, n_names, eat, npt, ot) = (r32(16), r32(20), r32(24), r32(28), r32(32), r32(36));
        s.string_at(self.rva_to_offset(r32(12) as u64) as u32 as u64)?;
        let ord_off = self.rva_to_offset(ot as u64) as u32 as u64;
        let ord_tab = s.at(ord_off, n_names as u64 * 2);
        if n_names > LIMIT {
            return Ok(());
        }
        let Some(ord_tab) = ord_tab else { return Ok(()) };
        if n_addr > LIMIT {
            return Ok(());
        }
        let Some(addr_tab) = s.at(self.rva_to_offset(eat as u64) as u32 as u64, n_addr as u64 * 4) else { return Ok(()) };
        if n_addr < n_names {
            return Ok(());
        }
        let Some(name_tab) = s.at(self.rva_to_offset(npt as u64) as u32 as u64, n_names as u64 * 4) else { return Ok(()) };
        let a32 = |t: &[u8], i: usize| u32::from_le_bytes([t[4 * i], t[4 * i + 1], t[4 * i + 2], t[4 * i + 3]]);
        // (nom, adresse, ordinal)
        let mut entries: Vec<(Vec<u8>, u32, u16)> = Vec::with_capacity(n_addr as usize);
        let mut corrupted: HashSet<u16> = HashSet::new();
        for i in 0..n_addr as usize {
            let value = a32(addr_tab, i);
            let ordinal = (i as u32).wrapping_add(ord_base) as u16; // uint16_t dans LIEF
            if value >= range.0 && value < range.1 {
                let name = s.string_at(self.rva_to_offset(value as u64) as u32 as u64)?;
                entries.push((name, 0, ordinal));
            } else {
                if value == 0 {
                    corrupted.insert(ordinal);
                }
                entries.push((Vec::new(), value, ordinal));
            }
        }
        for i in 0..n_names as usize {
            let o = u16::from_le_bytes([ord_tab[2 * i], ord_tab[2 * i + 1]]) as usize;
            if o >= entries.len() {
                break;
            }
            let name = s.string_at(self.rva_to_offset(a32(name_tab, i) as u64) as u32 as u64)?;
            if name.len() > 300 {
                corrupted.insert(entries[o].2);
            }
            entries[o].0 = name;
        }
        self.exports = entries.into_iter().filter(|e| !corrupted.contains(&e.2)).map(|e| (e.0, e.1)).collect();
        self.has_exports = true;
        Ok(())
    }

    /// `parse_signature` : le constructeur de `SignatureParser` intercepte
    /// toutes ses erreurs, donc seule la lecture du bloc compte.
    fn parse_signature(&mut self, s: &Stream) {
        let (off, size) = self.dirs[4];
        self.has_signature = s.can(off as u64, size as u64);
    }

    fn parse_relocations(&self, s: &Stream, off: u32) -> Result<bool, OutOfBound> {
        let max = off.wrapping_add(self.dirs[5].1);
        if !s.can(off as u64, 8) {
            return Ok(false);
        }
        let mut cur = off;
        let mut page = s.u32(cur as u64).unwrap();
        let mut bsize = s.u32(cur as u64 + 4).unwrap();
        while cur < max && page != 0 {
            if bsize < 8 || bsize > self.sizeof_image {
                break;
            }
            let n = (bsize - 8) / 2;
            if !s.can(cur as u64 + 8, n as u64 * 2) {
                break;
            }
            cur = cur.wrapping_add(bsize);
            page = s.u32(cur as u64).ok_or(OutOfBound)?;
            bsize = s.u32(cur as u64 + 4).ok_or(OutOfBound)?;
        }
        Ok(true)
    }

    fn parse_symbols(&mut self, s: &Stream) -> Result<(), OutOfBound> {
        // Calcul de LIEF en 32 bits non signés (débordement compris).
        let strtab = self.symtab.wrapping_add(self.nsyms.wrapping_mul(18));
        let mut cur = self.symtab;
        let mut idx = 0u32;
        while idx < self.nsyms {
            let Some(sym) = s.at(cur as u64, 18) else { break };
            if u16::from_le_bytes([sym[0], sym[1]]) == 0 {
                let o = u32::from_le_bytes([sym[4], sym[5], sym[6], sym[7]]);
                s.string_at(strtab.wrapping_add(o) as u64)?;
            }
            let aux = sym[17] as u32;
            cur = cur.wrapping_add(18 * aux).wrapping_add(18);
            idx = idx.wrapping_add(1 + aux);
            self.symbols += 1;
        }
        Ok(())
    }

    fn virtual_size(&self) -> u64 {
        let mut size = self.lfanew as u64 + 24 + if self.pe64 { 112 } else { 96 };
        for x in &self.sections {
            size = size.max(x.va as u64 + x.vsize as u64);
        }
        align(size, self.section_alignment as u64)
    }

    fn imported_functions(&self) -> usize {
        if !self.has_imports {
            return 0;
        }
        let mut n = 0;
        for imp in &self.imports {
            let has_ord = imp.entries.iter().any(|e| e.0.is_none());
            let table = if has_ord {
                let lower = String::from_utf8_lossy(&imp.name).to_ascii_lowercase();
                TABLES.iter().find(|t| t.0 == lower).map(|t| t.1)
            } else {
                None
            };
            for e in &imp.entries {
                n += match &e.0 {
                    Some(_) => 1,
                    None => table.is_some_and(|t| t.binary_search(&(e.1 as u32)).is_ok()) as usize,
                };
            }
        }
        n
    }

    /// `str(Function)` de LIEF 0.10 pour les fonctions exportées nommées.
    fn exported_functions(&self) -> Vec<Vec<u8>> {
        if !self.has_exports {
            return Vec::new();
        }
        self.exports
            .iter()
            .filter(|e| !e.0.is_empty())
            .map(|(name, addr)| {
                let mut n: Vec<u8> = name.iter().map(|&c| if c > 32 && c < 127 { c } else { b' ' }).collect();
                if n.len() > 20 {
                    n.truncate(17);
                    n.extend_from_slice(b"...");
                }
                if *addr > 0 {
                    n.extend_from_slice(format!(" - {addr:#x}").as_bytes());
                }
                n
            })
            .collect()
    }
}

/// Nom vu depuis Python : `safe_string_converter` de LIEF 0.10 finit
/// toujours par `bytes.decode('ascii', 'backslashreplace')`.
fn py_name(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    for &c in b {
        if c < 0x80 {
            out.push(c);
        } else {
            out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
        }
    }
    out
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|&c| (0x20..0x7f).contains(&c))
}

// ---------------------------------------------------------------------------
// Noms des énumérations LIEF 0.10 (str(enum).split('.')[-1])
// ---------------------------------------------------------------------------

const MACHINES: &[(u16, &str)] = &[
    (0xffff, "INVALID"), (0, "UNKNOWN"), (0x13, "AM33"), (0x8664, "AMD64"), (0x1c0, "ARM"), (0x1c4, "ARMNT"),
    (0xaa64, "ARM64"), (0xebc, "EBC"), (0x14c, "I386"), (0x200, "IA64"), (0x9041, "M32R"), (0x266, "MIPS16"),
    (0x366, "MIPSFPU"), (0x466, "MIPSFPU16"), (0x1f0, "POWERPC"), (0x1f1, "POWERPCFP"), (0x166, "R4000"),
    (0x1a2, "SH3"), (0x1a3, "SH3DSP"), (0x1a6, "SH4"), (0x1a8, "SH5"), (0x1c2, "THUMB"), (0x169, "WCEMIPSV2"),
];
const SUBSYSTEMS: &[(u16, &str)] = &[
    (0, "UNKNOWN"), (1, "NATIVE"), (2, "WINDOWS_GUI"), (3, "WINDOWS_CUI"), (5, "OS2_CUI"), (7, "POSIX_CUI"),
    (8, "NATIVE_WINDOWS"), (9, "WINDOWS_CE_GUI"), (10, "EFI_APPLICATION"), (11, "EFI_BOOT_SERVICE_DRIVER"),
    (12, "EFI_RUNTIME_DRIVER"), (13, "EFI_ROM"), (14, "XBOX"), (16, "WINDOWS_BOOT_APPLICATION"),
];
const HEADER_CHARACTERISTICS: &[(u32, &str)] = &[
    (0x1, "RELOCS_STRIPPED"), (0x2, "EXECUTABLE_IMAGE"), (0x4, "LINE_NUMS_STRIPPED"), (0x8, "LOCAL_SYMS_STRIPPED"),
    (0x10, "AGGRESSIVE_WS_TRIM"), (0x20, "LARGE_ADDRESS_AWARE"), (0x80, "BYTES_REVERSED_LO"),
    (0x100, "CHARA_32BIT_MACHINE"), (0x200, "DEBUG_STRIPPED"), (0x400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x800, "NET_RUN_FROM_SWAP"), (0x1000, "SYSTEM"), (0x2000, "DLL"), (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
];
const DLL_CHARACTERISTICS: &[(u32, &str)] = &[
    (0x20, "HIGH_ENTROPY_VA"), (0x40, "DYNAMIC_BASE"), (0x80, "FORCE_INTEGRITY"), (0x100, "NX_COMPAT"),
    (0x200, "NO_ISOLATION"), (0x400, "NO_SEH"), (0x800, "NO_BIND"), (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE"),
];
const SECTION_CHARACTERISTICS: &[(u32, &str)] = &[
    (0x8, "TYPE_NO_PAD"), (0x20, "CNT_CODE"), (0x40, "CNT_INITIALIZED_DATA"), (0x80, "CNT_UNINITIALIZED_DATA"),
    (0x100, "LNK_OTHER"), (0x200, "LNK_INFO"), (0x800, "LNK_REMOVE"), (0x1000, "LNK_COMDAT"), (0x8000, "GPREL"),
    (0x10000, "MEM_PURGEABLE"), (0x20000, "MEM_16BIT"), (0x40000, "MEM_LOCKED"), (0x80000, "MEM_PRELOAD"), (0x100000, "ALIGN_1BYTES"),
    (0x200000, "ALIGN_2BYTES"), (0x300000, "ALIGN_4BYTES"), (0x400000, "ALIGN_8BYTES"), (0x500000, "ALIGN_16BYTES"),
    (0x600000, "ALIGN_32BYTES"), (0x700000, "ALIGN_64BYTES"), (0x800000, "ALIGN_128BYTES"),
    (0x900000, "ALIGN_256BYTES"), (0xa00000, "ALIGN_512BYTES"), (0xb00000, "ALIGN_1024BYTES"),
    (0xc00000, "ALIGN_2048BYTES"), (0xd00000, "ALIGN_4096BYTES"), (0xe00000, "ALIGN_8192BYTES"),
    (0x1000000, "LNK_NRELOC_OVFL"), (0x2000000, "MEM_DISCARDABLE"), (0x4000000, "MEM_NOT_CACHED"),
    (0x8000000, "MEM_NOT_PAGED"), (0x10000000, "MEM_SHARED"), (0x20000000, "MEM_EXECUTE"),
    (0x40000000, "MEM_READ"), (0x80000000, "MEM_WRITE"),
];

fn enum_name(table: &[(u16, &'static str)], v: u16) -> &'static str {
    table.iter().find(|x| x.0 == v).map(|x| x.1).unwrap_or("???")
}

fn flags(table: &[(u32, &'static str)], v: u32) -> Vec<&'static str> {
    table.iter().filter(|x| v & x.0 > 0).map(|x| x.1).collect()
}

// ---------------------------------------------------------------------------
// Vecteur
// ---------------------------------------------------------------------------

/// Somme d'un tableau `float32` comme `np.sum` (sommation par paires).
fn np_sum_f32(v: &[f32]) -> f32 {
    if v.len() < 8 {
        let mut r = 0f32;
        for &x in v {
            r += x;
        }
        return r;
    }
    if v.len() <= 128 {
        let mut r = [0f32; 8];
        r.copy_from_slice(&v[..8]);
        let mut i = 8;
        while i + 8 <= v.len() {
            for k in 0..8 {
                r[k] += v[i + k];
            }
            i += 8;
        }
        let mut res = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
        while i < v.len() {
            res += v[i];
            i += 1;
        }
        return res;
    }
    let n2 = (v.len() / 2) & !7;
    np_sum_f32(&v[..n2]) + np_sum_f32(&v[n2..])
}

fn strings_block(d: &[u8], out: &mut Vec<f32>) {
    // Chaînes imprimables [\x20-\x7f]{5,}
    let mut counts = [0u64; 96];
    let (mut num, mut total_len, mut run) = (0u64, 0u64, 0usize);
    let flush = |run: usize, end: usize, counts: &mut [u64; 96], num: &mut u64, total: &mut u64| {
        if run >= 5 {
            *num += 1;
            *total += run as u64;
            for &c in &d[end - run..end] {
                counts[(c - 0x20) as usize] += 1;
            }
        }
    };
    for (i, &c) in d.iter().enumerate() {
        if (0x20..=0x7f).contains(&c) {
            run += 1;
        } else {
            flush(run, i, &mut counts, &mut num, &mut total_len);
            run = 0;
        }
    }
    flush(run, d.len(), &mut counts, &mut num, &mut total_len);
    let printables: u64 = counts.iter().sum();
    let av = if num > 0 { total_len as f64 / num as f64 } else { 0.0 };
    let entropy = if num > 0 {
        let terms: Vec<f32> = counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f32 / printables as f32;
                -p * p.log2()
            })
            .collect();
        np_sum_f32(&terms) as f64
    } else {
        0.0
    };
    let count = |pat: &[u8], ci: bool| -> f32 {
        let (mut n, mut i) = (0u32, 0usize);
        while i + pat.len() <= d.len() {
            let w = &d[i..i + pat.len()];
            if (ci && w.eq_ignore_ascii_case(pat)) || (!ci && w == pat) {
                n += 1;
                i += pat.len();
            } else {
                i += 1;
            }
        }
        n as f32
    };
    let urls = {
        // https?:// sans recouvrement, casse ignorée
        let (mut n, mut i) = (0u32, 0usize);
        while i + 7 <= d.len() {
            if d[i..i + 4].eq_ignore_ascii_case(b"http") {
                let j = if d.get(i + 4).is_some_and(|c| c.eq_ignore_ascii_case(&b's')) { i + 5 } else { i + 4 };
                if d.get(j..j + 3) == Some(b"://") {
                    n += 1;
                    i = j + 3;
                    continue;
                }
            }
            i += 1;
        }
        n as f32
    };
    out.push(num as f32);
    out.push(av as f32);
    out.push(printables as f32);
    let div = if printables > 0 { printables as f64 } else { 1.0 };
    out.extend(counts.iter().map(|&c| (c as f64 / div) as f32));
    out.push(entropy as f32);
    out.push(count(b"c:\\", true));
    out.push(urls);
    out.push(count(b"HKEY_", false));
    out.push(count(b"MZ", false));
}

/// Vecteur EMBER v2 / SOREL-20M (2381 valeurs).
pub fn vector(d: &[u8]) -> Vec<f32> {
    let mut v: Vec<f32> = Vec::with_capacity(DIM);
    // Histogramme d'octets
    let mut hist = [0u64; 256];
    for &b in d {
        hist[b as usize] += 1;
    }
    let total = d.len().max(1) as f32;
    v.extend(hist.iter().map(|&c| c as f32 / total));
    // Histogramme octet/entropie
    let be = crate::raw::byte_entropy_hist(d);
    let s: f64 = be.iter().sum();
    v.extend(be.iter().map(|&c| (c as f32) / (s as f32)));
    strings_block(d, &mut v);

    let lb = Lief::parse(d);
    let Some(b) = lb else {
        v.push(d.len() as f32);
        v.extend(std::iter::repeat_n(0f32, 9));
        // En-tête : horodatage 0 ; machine, sous-système et type valent "",
        // les deux listes de caractéristiques sont vides.
        v.push(0.0);
        for empty in [false, true, false, true, false] {
            let h = if empty { vec![0.0; 10] } else { hash_strings(10, [b"".as_slice()]) };
            v.extend(h.iter().map(|&x| x as f32));
        }
        v.extend(std::iter::repeat_n(0f32, 11));
        // Sections : rien, nom d'entrée vide (hachage des caractères : aucun).
        v.extend(std::iter::repeat_n(0f32, 255 + 1280 + 128 + 30));
        return v;
    };

    // Informations générales
    let exports = b.exported_functions();
    v.extend([
        d.len() as f32,
        b.virtual_size() as f32,
        b.has_debug as u8 as f32,
        exports.len() as f32,
        b.imported_functions() as f32,
        b.has_relocations as u8 as f32,
        b.has_resources as u8 as f32,
        b.has_signature as u8 as f32,
        b.has_tls as u8 as f32,
        b.symbols as f32,
    ]);

    // En-tête
    let push = |v: &mut Vec<f32>, h: Vec<f64>| v.extend(h.iter().map(|&x| x as f32));
    v.push(b.timestamp as f32);
    push(&mut v, hash_strings(10, [enum_name(MACHINES, b.machine).as_bytes()]));
    push(&mut v, hash_strings(10, flags(HEADER_CHARACTERISTICS, b.characteristics as u32).iter().map(|x| x.as_bytes())));
    push(&mut v, hash_strings(10, [enum_name(SUBSYSTEMS, b.subsystem).as_bytes()]));
    push(&mut v, hash_strings(10, flags(DLL_CHARACTERISTICS, b.dll_characteristics as u32).iter().map(|x| x.as_bytes())));
    push(&mut v, hash_strings(10, [if b.pe64 { b"PE32_PLUS".as_slice() } else { b"PE32".as_slice() }]));
    v.extend([
        b.img_ver.0 as f32,
        b.img_ver.1 as f32,
        b.major_linker as f32,
        b.minor_linker as f32,
        b.os_ver.0 as f32,
        b.os_ver.1 as f32,
        b.sub_ver.0 as f32,
        b.sub_ver.1 as f32,
        b.sizeof_code as f32,
        b.sizeof_headers as f32,
        b.heap_commit as f32,
    ]);

    // Sections
    let props: Vec<Vec<&str>> = b.sections.iter().map(|x| flags(SECTION_CHARACTERISTICS, x.characteristics)).collect();
    let entry: Vec<u8> = match b.section_from_offset(b.imagebase.wrapping_add(b.aep as u64)) {
        Some(x) => x.name.clone(),
        None => b
            .sections
            .iter()
            .zip(&props)
            .find(|(_, p)| p.contains(&"MEM_EXECUTE"))
            .map(|(x, _)| x.name.clone())
            .unwrap_or_default(),
    };
    let secs = &b.sections;
    v.extend([
        secs.len() as f32,
        secs.iter().filter(|x| x.size == 0).count() as f32,
        secs.iter().filter(|x| x.name.is_empty()).count() as f32,
        props.iter().filter(|p| p.contains(&"MEM_READ") && p.contains(&"MEM_EXECUTE")).count() as f32,
        props.iter().filter(|p| p.contains(&"MEM_WRITE")).count() as f32,
    ]);
    let pairs = |f: &dyn Fn(&Section) -> f64| {
        let mut h = vec![0.0; 50];
        for x in secs {
            hash_add(&mut h, &x.name, f(x));
        }
        h
    };
    push(&mut v, pairs(&|x| x.size as f64));
    push(&mut v, pairs(&|x| section_entropy(d, x)));
    push(&mut v, pairs(&|x| x.vsize as f64));
    // FeatureHasher reçoit le nom de la section d'entrée comme une chaîne :
    // il en hache chaque caractère (particularité d'EMBER).
    let ent_str = String::from_utf8_lossy(&entry).into_owned();
    let mut ch = vec![0.0; 50];
    for c in ent_str.chars() {
        let mut buf = [0u8; 4];
        hash_add(&mut ch, c.encode_utf8(&mut buf).as_bytes(), 1.0);
    }
    push(&mut v, ch);
    let eprops: Vec<&[u8]> = secs.iter().zip(&props).filter(|(x, _)| x.name == entry).flat_map(|(_, p)| p.iter().map(|s| s.as_bytes())).collect();
    push(&mut v, hash_strings(50, eprops));

    // Importations : clés du dictionnaire Python = nom exact de la bibliothèque.
    let mut libs: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    for imp in &b.imports {
        let list: Vec<Vec<u8>> = imp
            .entries
            .iter()
            .map(|e| match &e.0 {
                Some(n) => n.clone(),
                None => format!("ordinal{}", e.1).into_bytes(),
            })
            .collect();
        match libs.iter_mut().find(|l| l.0 == imp.name) {
            Some(l) => l.1.extend(list),
            None => libs.push((imp.name.clone(), list)),
        }
    }
    let lower = |n: &[u8]| String::from_utf8_lossy(n).to_lowercase().into_bytes();
    let lib_set: HashSet<Vec<u8>> = libs.iter().map(|l| lower(&l.0)).collect();
    push(&mut v, hash_strings(256, lib_set.iter().map(|x| x.as_slice())));
    let mut fns = Vec::new();
    for (lib, list) in &libs {
        let l = lower(lib);
        for e in list {
            let mut s = l.clone();
            s.push(b':');
            s.extend_from_slice(e);
            fns.push(s);
        }
    }
    push(&mut v, hash_strings(1024, fns.iter().map(|x| x.as_slice())));

    // Exportations
    push(&mut v, hash_strings(128, exports.iter().map(|x| x.as_slice())));

    // Répertoires de données
    for i in 0..15 {
        let (rva, size) = b.dirs.get(i).copied().unwrap_or((0, 0));
        v.push(size as f32);
        v.push(rva as f32);
    }
    debug_assert_eq!(v.len(), DIM);
    v
}

/// `Section::entropy` de LIEF sur le contenu lu par `parse_sections`.
fn section_entropy(d: &[u8], x: &Section) -> f64 {
    let Some((off, len)) = x.content_len else { return 0.0 };
    let c = &d[off..off + len];
    let mut f = [0u64; 256];
    for &b in c {
        f[b as usize] += 1;
    }
    let mut e = 0.0f64;
    for &p in &f {
        if p > 0 {
            let q = p as f64 / c.len() as f64;
            e += q * q.log2();
        }
    }
    -e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur_reference_values() {
        // Valeurs de sklearn.utils.murmurhash3_32(s, positive=False)
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"foo", 0), -156908512);
        assert_eq!(murmur3_32(b"AMD64", 0), murmur3_32("AMD64".as_bytes(), 0));
    }

    #[test]
    fn not_a_pe_keeps_byte_features() {
        let v = vector(b"hello world, this is not a PE file at all");
        assert_eq!(v.len(), DIM);
        assert_eq!(v[512 + 104], 41.0);
    }

    #[test]
    fn exported_function_string_like_lief_010() {
        let b = Lief {
            exports: vec![(b"adler32".to_vec(), 0x19f0), (b"averyveryverylongexportname".to_vec(), 0x10), (Vec::new(), 5), (b"fwd".to_vec(), 0)],
            has_exports: true,
            ..dummy()
        };
        assert_eq!(b.exported_functions(), vec![b"adler32 - 0x19f0".to_vec(), b"averyveryverylong... - 0x10".to_vec(), b"fwd".to_vec()]);
    }

    fn dummy() -> Lief {
        Lief {
            pe64: false, lfanew: 0, machine: 0, timestamp: 0, characteristics: 0, nsyms: 0, symtab: 0, sizeof_opt: 0,
            major_linker: 0, minor_linker: 0, sizeof_code: 0, aep: 0, imagebase: 0, section_alignment: 0, file_alignment: 0,
            os_ver: (0, 0), img_ver: (0, 0), sub_ver: (0, 0), sizeof_image: 0, sizeof_headers: 0, subsystem: 0,
            dll_characteristics: 0, heap_commit: 0, dirs: vec![], sections: vec![], imports: vec![], has_imports: false,
            exports: vec![], has_exports: false, has_signature: false, has_tls: false, has_relocations: false,
            has_debug: false, has_resources: false, symbols: 0,
        }
    }
}

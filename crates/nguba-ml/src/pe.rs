//! Lecture du format PE, calquée sur la bibliothèque Python `pefile`.
//!
//! Le modèle est entraîné sur les caractéristiques du jeu de données
//! EMBER2024, extraites avec `pefile`. Pour que le modèle voie exactement
//! les mêmes valeurs sur la machine de l'utilisateur, ce module reproduit
//! les choix de `pefile` (alignements, sections tronquées, limites, tri des
//! sections, cas d'erreur), y compris quand ils diffèrent du chargeur de
//! Windows. Seuls les éléments utilisés par les caractéristiques sont lus.

use std::cell::Cell;

const MAX_SECTIONS: usize = 0x800;
const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
const MAX_IMPORT_NAME_LENGTH: usize = 0x200;
const MAX_DLL_LENGTH: usize = 0x200;
const MAX_SYMBOL_NAME_LENGTH: usize = 0x200;
const MAX_SYMBOL_EXPORT_COUNT: usize = 0x2000;
const MAX_REPEATED_SYMBOL: u32 = 120;

/// Erreur de lecture (équivalent de `PEFormatError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeError;

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[o..o + 8]);
    u64::from_le_bytes(b)
}

/// Tranche à la Python : bornes négatives ou hors du tableau ramenées dans
/// l'intervalle (pas d'indices négatifs relatifs à la fin : `pefile` ne les
/// produit que sur des fichiers déjà incohérents).
fn pyslice(d: &[u8], start: i64, end: Option<i64>) -> &[u8] {
    let len = d.len() as i64;
    let s = start.clamp(0, len);
    let e = end.unwrap_or(len).clamp(0, len);
    if e <= s {
        &[]
    } else {
        &d[s as usize..e as usize]
    }
}

#[derive(Debug, Clone, Default)]
pub struct DosHeader {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_lfanew: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

#[derive(Debug, Clone, Default)]
pub struct OptionalHeader {
    pub file_offset: usize,
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub number_of_rva_and_sizes: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
    next_section_va: Option<u32>,
    bounds: Cell<Option<(i64, i64)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeType {
    Pe32,
    Pe32Plus,
    Unknown,
}

/// Fonction importée : nom, ou numéro d'ordre si importée sans nom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSymbol {
    Name(Vec<u8>),
    Ordinal(u16),
}

#[derive(Debug, Clone)]
pub struct ImportDll {
    pub dll: Vec<u8>,
    pub symbols: Vec<ImportSymbol>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportSymbol {
    Name(Vec<u8>),
    Ordinal(u32),
}

pub struct Pe<'a> {
    data: &'a [u8],
    header_len: usize,
    pe_type: PeType,
    pub dos: DosHeader,
    pub file: FileHeader,
    pub opt: OptionalHeader,
    pub data_directories: Vec<DataDirectory>,
    /// Triées par adresse virtuelle, comme dans `pefile`.
    pub sections: Vec<Section>,
    last_section: Cell<Option<usize>>,
    total_import_symbols: Cell<u32>,
}

impl Section {
    /// Nom tel que l'écrit EMBER : octets nuls retirés aux deux bouts,
    /// UTF-8 invalide ignoré, minuscules.
    pub fn display_name(&self) -> String {
        let mut s: &[u8] = &self.name;
        while let [0, rest @ ..] = s {
            s = rest;
        }
        while let [rest @ .., 0] = s {
            s = rest;
        }
        decode_ignore(s).to_lowercase()
    }
}

/// Décodage UTF-8 qui saute les séquences invalides (`errors="ignore"`).
pub fn decode_ignore(mut b: &[u8]) -> String {
    let mut out = String::new();
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let good = e.valid_up_to();
                out.push_str(std::str::from_utf8(&b[..good]).unwrap_or(""));
                let skip = e.error_len().unwrap_or(b.len() - good);
                b = &b[good + skip..];
            }
        }
    }
}

fn is_valid_dos_filename(s: &[u8]) -> bool {
    s.iter().all(|&c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(&c))
}

fn is_valid_function_name(s: &[u8], relax: bool) -> bool {
    let extra: &[u8] = if relax { b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@" } else { b"._?@$()<>" };
    s.iter().all(|&c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

impl<'a> Pe<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Pe<'a>, PeError> {
        if data.len() < 64 {
            return Err(PeError);
        }
        let d = data;
        let dos = DosHeader {
            e_magic: u16_at(d, 0),
            e_cblp: u16_at(d, 2),
            e_cp: u16_at(d, 4),
            e_crlc: u16_at(d, 6),
            e_cparhdr: u16_at(d, 8),
            e_minalloc: u16_at(d, 10),
            e_maxalloc: u16_at(d, 12),
            e_ss: u16_at(d, 14),
            e_sp: u16_at(d, 16),
            e_csum: u16_at(d, 18),
            e_ip: u16_at(d, 20),
            e_cs: u16_at(d, 22),
            e_lfarlc: u16_at(d, 24),
            e_ovno: u16_at(d, 26),
            e_oemid: u16_at(d, 36),
            e_oeminfo: u16_at(d, 38),
            e_lfanew: u32_at(d, 60),
        };
        if dos.e_magic != 0x5A4D {
            return Err(PeError);
        }
        if dos.e_lfanew as usize > d.len() {
            return Err(PeError);
        }
        let nt = dos.e_lfanew as usize;
        if d.len() < nt + 4 {
            return Err(PeError);
        }
        let sig = u32_at(d, nt);
        if sig != 0x0000_4550 {
            return Err(PeError);
        }
        if d.len() < nt + 4 + 20 {
            return Err(PeError);
        }
        let fh = nt + 4;
        let file = FileHeader {
            machine: u16_at(d, fh),
            number_of_sections: u16_at(d, fh + 2),
            time_date_stamp: u32_at(d, fh + 4),
            pointer_to_symbol_table: u32_at(d, fh + 8),
            number_of_symbols: u32_at(d, fh + 12),
            size_of_optional_header: u16_at(d, fh + 16),
            characteristics: u16_at(d, fh + 18),
        };
        let oh = fh + 20;
        let sections_offset = oh + file.size_of_optional_header as usize;

        // En-tête optionnel : `pefile` complète par des zéros un en-tête
        // tronqué s'il reste au moins 69 octets (73 en PE32+).
        let avail = d.len().saturating_sub(oh);
        let take = |need: usize, min_pad: usize, window: usize| -> Option<Vec<u8>> {
            let w = avail.min(window);
            if w >= need {
                Some(d[oh..oh + need].to_vec())
            } else if avail.min(0x200) >= min_pad {
                let mut v = d[oh..oh + avail.min(0x200)].to_vec();
                v.resize(v.len() + 128, 0);
                if v.len() >= need {
                    v.truncate(need);
                    Some(v)
                } else {
                    None
                }
            } else {
                None
            }
        };
        let raw32 = take(96, 69, 256).ok_or(PeError)?;
        let magic = u16_at(&raw32, 0);
        let (pe_type, opt_size, raw) = if magic == 0x20b {
            let r = take(112, 73, 0x200).ok_or(PeError)?;
            (PeType::Pe32Plus, 112usize, r)
        } else if magic == 0x10b {
            (PeType::Pe32, 96usize, raw32)
        } else {
            (PeType::Unknown, 96usize, raw32)
        };
        let r = &raw;
        let mut opt = OptionalHeader {
            file_offset: oh,
            magic,
            major_linker_version: r[2],
            minor_linker_version: r[3],
            size_of_code: u32_at(r, 4),
            size_of_initialized_data: u32_at(r, 8),
            size_of_uninitialized_data: u32_at(r, 12),
            address_of_entry_point: u32_at(r, 16),
            base_of_code: u32_at(r, 20),
            ..Default::default()
        };
        let o = if pe_type == PeType::Pe32Plus {
            opt.image_base = u64_at(r, 24);
            32
        } else {
            opt.image_base = u32_at(r, 28) as u64;
            32
        };
        opt.section_alignment = u32_at(r, o);
        opt.file_alignment = u32_at(r, o + 4);
        opt.major_operating_system_version = u16_at(r, o + 8);
        opt.minor_operating_system_version = u16_at(r, o + 10);
        opt.major_image_version = u16_at(r, o + 12);
        opt.minor_image_version = u16_at(r, o + 14);
        opt.major_subsystem_version = u16_at(r, o + 16);
        opt.minor_subsystem_version = u16_at(r, o + 18);
        opt.size_of_image = u32_at(r, o + 24);
        opt.size_of_headers = u32_at(r, o + 28);
        opt.checksum = u32_at(r, o + 32);
        opt.subsystem = u16_at(r, o + 36);
        opt.dll_characteristics = u16_at(r, o + 38);
        if pe_type == PeType::Pe32Plus {
            opt.size_of_stack_reserve = u64_at(r, 72);
            opt.size_of_stack_commit = u64_at(r, 80);
            opt.size_of_heap_reserve = u64_at(r, 88);
            opt.size_of_heap_commit = u64_at(r, 96);
            opt.number_of_rva_and_sizes = u32_at(r, 108);
        } else {
            opt.size_of_stack_reserve = u32_at(r, 72) as u64;
            opt.size_of_stack_commit = u32_at(r, 76) as u64;
            opt.size_of_heap_reserve = u32_at(r, 80) as u64;
            opt.size_of_heap_commit = u32_at(r, 84) as u64;
            opt.number_of_rva_and_sizes = u32_at(r, 92);
        }

        // Répertoires de données (16 au plus).
        let mut data_directories = Vec::new();
        let mut off = oh + opt_size;
        let n = (opt.number_of_rva_and_sizes & 0x7FFF_FFFF) as usize;
        for i in 0..n {
            if d.len() as i64 - off as i64 == 0 {
                break;
            }
            let mut b = [0u8; 8];
            if off < d.len() {
                let k = (d.len() - off).min(8);
                b[..k].copy_from_slice(&d[off..off + k]);
            }
            if i >= 16 {
                break;
            }
            data_directories.push(DataDirectory { virtual_address: u32_at(&b, 0), size: u32_at(&b, 4) });
            off += 8;
            if off >= oh + opt_size + 8 * 16 {
                break;
            }
        }

        let mut pe = Pe {
            data,
            header_len: 0,
            pe_type,
            dos,
            file,
            opt,
            data_directories,
            sections: Vec::new(),
            last_section: Cell::new(None),
            total_import_symbols: Cell::new(0),
        };
        let end_of_headers = pe.parse_sections(sections_offset)?;
        let lowest = pe
            .sections
            .iter()
            .filter(|s| s.pointer_to_raw_data > 0)
            .map(|s| (s.pointer_to_raw_data & !0x1FF) as usize)
            .min();
        pe.header_len = match lowest {
            Some(l) if l != 0 && l >= end_of_headers => l,
            _ => end_of_headers,
        }
        .min(d.len());
        Ok(pe)
    }

    fn parse_sections(&mut self, offset: usize) -> Result<usize, PeError> {
        let d = self.data;
        let fa = self.opt.file_alignment;
        let sa = self.opt.section_alignment;
        for i in 0..self.file.number_of_sections as usize {
            if i >= MAX_SECTIONS {
                break;
            }
            let so = offset + 40 * i;
            let hdr = pyslice(d, so as i64, Some(so as i64 + 40));
            if hdr.len() == 40 && hdr.iter().all(|&b| b == 0) {
                break;
            }
            if hdr.is_empty() {
                break;
            }
            if hdr.len() < 40 {
                // `__unpack__` lève une erreur qui fait échouer toute la lecture.
                return Err(PeError);
            }
            let mut name = [0u8; 8];
            name.copy_from_slice(&hdr[..8]);
            let s = Section {
                name,
                virtual_size: u32_at(hdr, 8),
                virtual_address: u32_at(hdr, 12),
                size_of_raw_data: u32_at(hdr, 16),
                pointer_to_raw_data: u32_at(hdr, 20),
                characteristics: u32_at(hdr, 36),
                next_section_va: None,
                bounds: Cell::new(None),
            };
            let mut errors = 0;
            if s.size_of_raw_data as u64 + s.pointer_to_raw_data as u64 > d.len() as u64 {
                errors += 1;
            }
            if (s.pointer_to_raw_data & !0x1FF) as u64 > d.len() as u64 {
                errors += 1;
            }
            if s.virtual_size > 0x1000_0000 {
                errors += 1;
            }
            if adjust_section_alignment(s.virtual_address, sa, fa) > 0x1000_0000 {
                errors += 1;
            }
            if fa != 0 && !s.pointer_to_raw_data.is_multiple_of(fa) {
                errors += 1;
            }
            if errors >= 3 {
                break;
            }
            self.sections.push(s);
        }
        self.sections.sort_by_key(|s| s.virtual_address);
        let n = self.sections.len();
        for i in 0..n {
            self.sections[i].next_section_va = if i + 1 < n { Some(self.sections[i + 1].virtual_address) } else { None };
        }
        if self.file.number_of_sections > 0 && !self.sections.is_empty() {
            Ok(offset + 40 * self.file.number_of_sections as usize)
        } else {
            Ok(offset)
        }
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn is_pe32_plus(&self) -> bool {
        self.pe_type == PeType::Pe32Plus
    }

    // ----- Sections -----

    pub fn ptr_adj(&self, s: &Section) -> i64 {
        let mut p = (s.pointer_to_raw_data & !0x1FF) as i64;
        if self.opt.section_alignment < 0x1000 && s.pointer_to_raw_data == s.virtual_address {
            p = s.virtual_address as i64;
        }
        p
    }

    pub fn va_adj(&self, s: &Section) -> i64 {
        adjust_section_alignment(s.virtual_address, self.opt.section_alignment, self.opt.file_alignment) as i64
    }

    pub fn contains_rva(&self, s: &Section, rva: i64) -> bool {
        if let Some((lo, hi)) = s.bounds.get() {
            return lo <= rva && rva < hi;
        }
        let va = self.va_adj(s);
        let mut size = if (self.data.len() as i64 - self.ptr_adj(s)) < s.size_of_raw_data as i64 {
            s.virtual_size as i64
        } else {
            s.size_of_raw_data.max(s.virtual_size) as i64
        };
        if let Some(next) = s.next_section_va {
            if next > s.virtual_address && va + size > next as i64 {
                size = next as i64 - va;
            }
        }
        s.bounds.set(Some((va, va + size)));
        va <= rva && rva < va + size
    }

    /// Contenu d'une section (`SectionStructure.get_data`).
    pub fn section_data(&self, s: &Section, start: Option<i64>, length: Option<i64>) -> &'a [u8] {
        let offset = match start {
            None => self.ptr_adj(s),
            Some(rva) => rva - self.va_adj(s) + self.ptr_adj(s),
        };
        let mut end = match length {
            Some(l) => offset + l,
            None => offset + s.size_of_raw_data as i64,
        };
        let lim = s.pointer_to_raw_data as i64 + s.size_of_raw_data as i64;
        if end > lim {
            end = lim;
        }
        pyslice(self.data, offset, Some(end))
    }

    pub fn section_by_rva(&self, rva: i64) -> Option<&Section> {
        if let Some(i) = self.last_section.get() {
            if self.contains_rva(&self.sections[i], rva) {
                return Some(&self.sections[i]);
            }
        }
        for (i, s) in self.sections.iter().enumerate() {
            if self.contains_rva(s, rva) {
                self.last_section.set(Some(i));
                return Some(s);
            }
        }
        None
    }

    /// `PE.get_data(rva, length)`.
    pub fn get_data(&self, rva: i64, length: Option<i64>) -> Result<&'a [u8], PeError> {
        match self.section_by_rva(rva) {
            Some(s) => Ok(self.section_data(s, Some(rva), length)),
            None => {
                let end = length.map(|l| rva + l);
                if rva < self.header_len as i64 {
                    Ok(pyslice(&self.data[..self.header_len], rva, end))
                } else if rva < self.data.len() as i64 {
                    Ok(pyslice(self.data, rva, end))
                } else {
                    Err(PeError)
                }
            }
        }
    }

    pub fn get_offset_from_rva(&self, rva: i64) -> Result<i64, PeError> {
        match self.section_by_rva(rva) {
            Some(s) => Ok(rva - self.va_adj(s) + self.ptr_adj(s)),
            None => {
                if rva < self.data.len() as i64 {
                    Ok(rva)
                } else {
                    Err(PeError)
                }
            }
        }
    }

    pub fn get_string_at_rva(&self, rva: i64, max_length: usize) -> &'a [u8] {
        match self.section_by_rva(rva) {
            None => cstr(pyslice(self.data, rva, Some(rva + max_length as i64))),
            Some(s) => cstr(self.section_data(s, Some(rva), Some(max_length as i64))),
        }
    }

    // ----- Superposition (overlay) -----

    pub fn overlay_start(&self) -> Option<usize> {
        let fsize = self.data.len() as i64;
        let mut largest: (i64, i64) = (0, 0);
        let mut upd = |o: i64, s: i64| {
            if largest.0 + largest.1 < o + s && o + s <= fsize {
                largest = (o, s);
            }
        };
        upd(self.opt.file_offset as i64, self.file.size_of_optional_header as i64);
        for s in &self.sections {
            upd(s.pointer_to_raw_data as i64, s.size_of_raw_data as i64);
        }
        for (i, dd) in self.data_directories.iter().enumerate() {
            if i == 4 {
                continue;
            }
            if let Ok(o) = self.get_offset_from_rva(dd.virtual_address as i64) {
                upd(o, dd.size as i64);
            }
        }
        let end = largest.0 + largest.1;
        if fsize > end {
            Some(end as usize)
        } else {
            None
        }
    }

    // ----- En-tête « Rich » -----

    pub fn rich_values(&self) -> Option<Vec<u32>> {
        const RICH: u32 = 0x6863_6952;
        let d = self.data;
        let end = self.opt.file_offset.min(d.len());
        if end < 0x80 + 4 {
            return None;
        }
        let idx = d[0x80..end].windows(4).position(|w| w == b"Rich")? + 0x80;
        let rd = pyslice(d, 0x80, Some(idx as i64 + 8));
        let rd = &rd[..4 * (rd.len() / 4)];
        let words: Vec<u32> = rd.chunks(4).map(|c| u32_at(c, 0)).collect();
        let pos = words.iter().position(|&w| w == RICH)?;
        let checksum = *words.get(pos + 1)?;
        let rest = &words[4.min(words.len())..];
        let mut values = Vec::new();
        for i in 0..rest.len() / 2 {
            if rest[2 * i] == RICH {
                break;
            }
            values.push(rest[2 * i] ^ checksum);
            values.push(rest[2 * i + 1] ^ checksum);
        }
        Some(values)
    }

    // ----- Imports -----

    /// Bibliothèques importées et leurs fonctions (répertoire d'import
    /// classique, comme EMBER : les imports différés ne sont pas lus).
    pub fn imports(&self) -> Vec<ImportDll> {
        // `parse_data_directories` s'arrête net s'il manque le répertoire
        // d'import dans la table.
        let Some(dd) = self.data_directories.get(1).copied() else { return Vec::new() };
        if dd.virtual_address == 0 {
            return Vec::new();
        }
        self.parse_import_directory(dd.virtual_address as i64)
    }

    fn parse_import_directory(&self, mut rva: i64) -> Vec<ImportDll> {
        let mut out = Vec::new();
        let mut error_count = 0;
        while let (Ok(desc), Ok(file_offset)) = (self.get_data(rva, Some(20)), self.get_offset_from_rva(rva)) {
            if desc.len() < 20 || desc[..20].iter().all(|&b| b == 0) {
                break;
            }
            let oft = u32_at(desc, 0) as i64;
            let name_rva = u32_at(desc, 12) as i64;
            let ft = u32_at(desc, 16) as i64;
            rva += 20;
            let mut max_len = self.data.len() as i64 - file_offset;
            if rva > oft || rva > ft {
                max_len = (rva - oft).max(rva - ft);
            }
            let syms = self.parse_imports(oft, ft, max_len).unwrap_or_default();
            if error_count > 5 {
                break;
            }
            if syms.is_empty() {
                error_count += 1;
                continue;
            }
            let mut dll = self.get_string_at_rva(name_rva, MAX_DLL_LENGTH).to_vec();
            if !is_valid_dos_filename(&dll) {
                dll = b"*invalid*".to_vec();
            }
            if dll.is_empty() {
                continue;
            }
            let lower = dll.to_ascii_lowercase();
            let symbols = syms
                .into_iter()
                .map(|s| match s {
                    ImportSymbol::Ordinal(o) => match crate::ordlookup::lookup(&lower, o) {
                        Some(n) => ImportSymbol::Name(n.as_bytes().to_vec()),
                        None => ImportSymbol::Ordinal(o),
                    },
                    other => other,
                })
                .collect();
            out.push(ImportDll { dll, symbols });
        }
        out
    }

    fn thunk_size(&self) -> i64 {
        if self.pe_type == PeType::Pe32Plus {
            8
        } else {
            4
        }
    }

    fn ordinal_flag(&self) -> u64 {
        if self.pe_type == PeType::Pe32Plus {
            0x8000_0000_0000_0000
        } else {
            0x8000_0000
        }
    }

    /// `get_import_table` : `Ok(None)` pour l'équivalent de `None`.
    fn get_import_table(&self, mut rva: i64, max_length: i64) -> Option<Vec<u64>> {
        let size = self.thunk_size();
        let flag = self.ordinal_flag();
        let mut table = Vec::new();
        let start = rva;
        let mut repeated = 0;
        let mut set32: (std::collections::HashSet<u64>, Option<u64>, Option<u64>) = Default::default();
        let mut set64: (std::collections::HashSet<u64>, Option<u64>, Option<u64>) = Default::default();
        let spread = |s: &(std::collections::HashSet<u64>, Option<u64>, Option<u64>)| match (s.1, s.2) {
            (Some(a), Some(b)) => b - a,
            _ => 0,
        };
        while rva != 0 {
            if rva >= start + max_length {
                break;
            }
            if self.total_import_symbols.get() > MAX_IMPORT_SYMBOLS {
                break;
            }
            self.total_import_symbols.set(self.total_import_symbols.get() + 1);
            if repeated >= 15 {
                return Some(Vec::new());
            }
            if spread(&set32) > 128 << 20 || spread(&set64) > 128 << 20 {
                return Some(Vec::new());
            }
            let data = match self.get_data(rva, Some(size)) {
                Ok(d) if d.len() as i64 == size => d,
                _ => return None,
            };
            let aod = if size == 8 { u64_at(data, 0) } else { u32_at(data, 0) as u64 };
            if aod as i64 >= start && aod as i64 <= rva {
                break;
            }
            if aod != 0 {
                if aod & flag != 0 {
                    if aod & 0x7FFF_FFFF > 0xFFFF {
                        return Some(Vec::new());
                    }
                } else {
                    let s = if aod >= 1 << 32 { &mut set64 } else { &mut set32 };
                    if s.0.contains(&aod) {
                        repeated += 1;
                    }
                    s.0.insert(aod);
                    s.1 = Some(s.1.map_or(aod, |m| m.min(aod)));
                    s.2 = Some(s.2.map_or(aod, |m| m.max(aod)));
                }
            }
            if aod == 0 {
                break;
            }
            rva += size;
            table.push(aod);
        }
        Some(table)
    }

    fn parse_imports(&self, oft: i64, ft: i64, max_length: i64) -> Result<Vec<ImportSymbol>, PeError> {
        let ilt = self.get_import_table(oft, max_length);
        let iat = self.get_import_table(ft, max_length);
        let ilt_ok = ilt.as_ref().is_some_and(|t| !t.is_empty());
        let iat_ok = iat.as_ref().is_some_and(|t| !t.is_empty());
        if !ilt_ok && !iat_ok {
            return Ok(Vec::new());
        }
        let table = if ilt_ok { ilt.unwrap() } else { iat.unwrap() };
        let flag = self.ordinal_flag();
        let mask: u64 = if self.pe_type == PeType::Pe32Plus { 0x7FFF_FFFF_FFFF_FFFF } else { 0x7FFF_FFFF };
        let mut out = Vec::new();
        let mut num_invalid = 0usize;
        for (idx, &aod) in table.iter().enumerate() {
            let mut ord: Option<u16> = None;
            let mut name: Option<Vec<u8>> = None;
            if aod & flag != 0 {
                ord = Some((aod & 0xFFFF) as u16);
            } else {
                let hint_rva = (aod & mask) as i64;
                if self.get_data(hint_rva, Some(2)).is_ok() {
                    let n = self.get_string_at_rva(aod as i64 + 2, MAX_IMPORT_NAME_LENGTH).to_vec();
                    name = Some(if is_valid_function_name(&n, false) { n } else { b"*invalid*".to_vec() });
                }
            }
            if ord.is_none() && name.is_none() {
                return Err(PeError);
            }
            if name.as_deref() == Some(b"*invalid*") {
                if num_invalid > 1000 && num_invalid == idx {
                    return Err(PeError);
                }
                num_invalid += 1;
                continue;
            }
            match (ord, name) {
                (Some(o), _) if o != 0 => out.push(ImportSymbol::Ordinal(o)),
                (_, Some(n)) if !n.is_empty() => out.push(ImportSymbol::Name(n)),
                _ => {}
            }
        }
        Ok(out)
    }

    // ----- Exports -----

    pub fn exports(&self) -> Vec<ExportSymbol> {
        // Le répertoire d'import est traité avant : s'il manque dans la
        // table, `pefile` ne lit pas non plus les exports.
        if self.data_directories.len() < 2 {
            return Vec::new();
        }
        let dd = self.data_directories[0];
        if dd.virtual_address == 0 {
            return Vec::new();
        }
        self.parse_export_directory(dd.virtual_address as i64, dd.size as i64).unwrap_or_default()
    }

    fn parse_export_directory(&self, rva: i64, size: i64) -> Option<Vec<ExportSymbol>> {
        let ed = self.get_data(rva, Some(40)).ok()?;
        self.get_offset_from_rva(rva).ok()?;
        if ed.len() < 40 {
            return None;
        }
        let all_zero = ed[..40].iter().all(|&b| b == 0);
        let base = u32_at(ed, 16) as i64;
        let n_funcs = u32_at(ed, 20) as i64;
        let n_names = u32_at(ed, 24) as i64;
        let a_funcs = u32_at(ed, 28) as i64;
        let a_names = u32_at(ed, 32) as i64;
        let a_ords = u32_at(ed, 36) as i64;
        let until_eof = |r: i64| -> Option<i64> { Some(self.data.len() as i64 - self.get_offset_from_rva(r).ok()?) };
        let names = self.get_data(a_names, Some(until_eof(a_names)?.min(n_names * 4).max(0))).ok()?;
        let ords = self.get_data(a_ords, Some(until_eof(a_ords)?.min(n_names * 4).max(0))).ok()?;
        let funcs = self.get_data(a_funcs, Some(until_eof(a_funcs)?.min(n_funcs * 4).max(0))).ok()?;
        let word = |d: &[u8], i: i64| -> Option<u32> {
            let o = (i * 2) as usize;
            if o + 2 > d.len() {
                None
            } else {
                Some(u16_at(d, o) as u32)
            }
        };
        let dword = |d: &[u8], i: i64| -> Option<u32> {
            let o = (i * 4) as usize;
            if o + 4 > d.len() {
                None
            } else {
                Some(u32_at(d, o))
            }
        };
        let safety = |r: i64| -> i64 {
            match self.section_by_rva(r) {
                Some(s) => s.virtual_address as i64 + self.section_data(s, None, None).len() as i64 - r,
                None => self.data.len() as i64,
            }
        };
        let mut exports: Vec<(i64, ExportSymbol)> = Vec::new();
        let mut fail = 10;
        let mut normal = true;
        let mut counts: std::collections::HashMap<(Vec<u8>, u32), u32> = Default::default();
        let lim = n_names.min(trunc_div4(safety(a_names)));
        let mut i = 0;
        while i < lim {
            let so = word(ords, i);
            let addr = match so {
                Some(o) if (o as usize) * 4 < funcs.len() => dword(funcs, o as i64),
                _ => return None,
            };
            let so = so.unwrap() as i64;
            let addr = match addr {
                None | Some(0) => {
                    i += 1;
                    continue;
                }
                Some(a) => a,
            };
            if (addr as i64) >= rva && (addr as i64) < rva + size && self.get_offset_from_rva(addr as i64).is_err() {
                i += 1;
                continue;
            }
            let Some(name_addr) = dword(names, i) else {
                normal = false;
                break;
            };
            let name = self.get_string_at_rva(name_addr as i64, MAX_SYMBOL_NAME_LENGTH).to_vec();
            if !is_valid_function_name(&name, true) {
                normal = false;
                break;
            }
            if self.get_offset_from_rva(name_addr as i64).is_err() {
                fail -= 2;
                if fail <= 0 {
                    normal = false;
                    break;
                }
                i += 1;
                continue;
            }
            let c = counts.entry((name.clone(), addr)).or_insert(0);
            *c += 1;
            if *c > 10 || counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                break;
            }
            // Ces deux conversions peuvent lever une erreur dans `pefile`,
            // qui abandonne alors tout le répertoire.
            self.get_offset_from_rva(a_ords + 2 * i).ok()?;
            self.get_offset_from_rva(a_funcs + 4 * so).ok()?;
            exports.push((base + so, ExportSymbol::Name(name)));
            i += 1;
        }
        let _ = normal;
        let ordinals: std::collections::HashSet<i64> = exports.iter().map(|e| e.0).collect();
        let mut fail = 10;
        let mut normal = true;
        let mut counts: std::collections::HashMap<Option<u32>, u32> = Default::default();
        let lim = n_funcs.min(trunc_div4(safety(a_funcs)));
        for idx in 0..lim.max(0) {
            if ordinals.contains(&(idx + base)) {
                continue;
            }
            let addr = dword(funcs, idx);
            if addr.is_none() {
                fail -= 1;
                if fail <= 0 {
                    normal = false;
                    break;
                }
            }
            if addr == Some(0) {
                continue;
            }
            let c = counts.entry(addr).or_insert(0);
            *c += 1;
            if *c > MAX_REPEATED_SYMBOL || counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                break;
            }
            exports.push((base + idx, ExportSymbol::Ordinal((base + idx) as u32)));
        }
        if !normal {
            return None;
        }
        if exports.is_empty() && all_zero {
            return None;
        }
        Some(exports.into_iter().map(|e| e.1).collect())
    }
}

fn trunc_div4(v: i64) -> i64 {
    // `int(x / 4)` tronque vers zéro.
    if v < 0 {
        -((-v) / 4)
    } else {
        v / 4
    }
}

pub fn adjust_section_alignment(val: u32, section_alignment: u32, file_alignment: u32) -> u32 {
    let sa = if section_alignment < 0x1000 { file_alignment } else { section_alignment };
    if sa != 0 && !val.is_multiple_of(sa) {
        sa * (val / sa)
    } else {
        val
    }
}

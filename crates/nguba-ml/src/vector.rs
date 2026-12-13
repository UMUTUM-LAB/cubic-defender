//! Conversion des caractéristiques brutes en vecteur de nombres.
//!
//! Disposition inspirée d'EMBER (groupes et astuce du hachage), mais propre
//! à NGUBA : c'est ce code, et lui seul, qui produit les vecteurs pour
//! l'entraînement comme pour l'analyse. Changer quoi que ce soit ici impose
//! de réentraîner le modèle (la version est vérifiée au chargement).

use crate::raw::{DataDir, RawFeatures, DLL_CHARACTERISTICS, DOS_MEMBERS, IMAGE_CHARACTERISTICS, MACHINES, STRING_PATTERNS, SUBSYSTEMS};

/// Version de la disposition du vecteur.
pub const LAYOUT_VERSION: u32 = 1;

const GENERAL: usize = 6;
const HIST: usize = 256;
const BYTEENT: usize = 256;
const STRINGS: usize = 3 + 96 + 1 + STRING_PATTERNS.len();
const HEADER: usize = 31 + 16 + 11 + 17;
const SECTION: usize = 11 + 50 * 4 + 10 + 3;
const IMPORTS: usize = 2 + 256 + 1024;
const EXPORTS: usize = 1 + 128;
const DATADIR: usize = 32;
const RICH: usize = 1 + 32;

/// Nombre de valeurs du vecteur.
pub const DIM: usize = GENERAL + HIST + BYTEENT + STRINGS + HEADER + SECTION + IMPORTS + EXPORTS + DATADIR + RICH;

/// Groupes, avec leur position de départ (pour expliquer un verdict).
pub const GROUPS: &[(&str, usize)] = &[
    ("informations générales", 0),
    ("répartition des octets", GENERAL),
    ("octets et entropie locale", GENERAL + HIST),
    ("chaînes de caractères", GENERAL + HIST + BYTEENT),
    ("en-têtes PE", GENERAL + HIST + BYTEENT + STRINGS),
    ("sections", GENERAL + HIST + BYTEENT + STRINGS + HEADER),
    ("fonctions importées", GENERAL + HIST + BYTEENT + STRINGS + HEADER + SECTION),
    ("fonctions exportées", GENERAL + HIST + BYTEENT + STRINGS + HEADER + SECTION + IMPORTS),
    ("répertoires de données", GENERAL + HIST + BYTEENT + STRINGS + HEADER + SECTION + IMPORTS + EXPORTS),
    ("en-tête Rich (outils de compilation)", GENERAL + HIST + BYTEENT + STRINGS + HEADER + SECTION + IMPORTS + EXPORTS + DATADIR),
];

pub fn group_of(index: usize) -> &'static str {
    GROUPS.iter().rev().find(|g| index >= g.1).map(|g| g.0).unwrap_or("?")
}

/// FNV-1a 32 bits.
fn fnv(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in s.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Astuce du hachage : ajoute `value` (signe pseudo-aléatoire si `signed`)
/// dans l'une des `out.len()` cases.
fn hash_add(out: &mut [f32], key: &str, value: f64, signed: bool) {
    let h = fnv(key);
    let idx = (h % out.len() as u32) as usize;
    let sign = if signed && (h.wrapping_mul(0x9E37_79B1) >> 31) == 1 { -1.0 } else { 1.0 };
    out[idx] += (sign * value) as f32;
}

struct W<'a> {
    v: &'a mut Vec<f32>,
}
impl W<'_> {
    fn push(&mut self, x: f64) {
        self.v.push(x as f32);
    }
    fn zeros(&mut self, n: usize) {
        self.v.extend(std::iter::repeat_n(0f32, n));
    }
    fn block(&mut self, n: usize) -> &mut [f32] {
        let start = self.v.len();
        self.zeros(n);
        &mut self.v[start..]
    }
}

fn normalized(v: &[f64], n: usize, w: &mut W) {
    let sum: f64 = v.iter().sum();
    for i in 0..n {
        let x = v.get(i).copied().unwrap_or(0.0);
        w.push(if sum > 0.0 { x / sum } else { 0.0 });
    }
}

fn minmax(v: &[f64]) -> (f64, f64) {
    let mut lo = f64::INFINITY;
    let mut hi = f64::NEG_INFINITY;
    for &x in v {
        lo = lo.min(x);
        hi = hi.max(x);
    }
    (hi, lo)
}

pub fn vectorize(r: &RawFeatures) -> Vec<f32> {
    let mut out = Vec::with_capacity(DIM);
    let mut w = W { v: &mut out };

    // Général.
    w.push(r.general.size);
    w.push(r.general.entropy);
    for i in 0..4 {
        w.push(r.general.start_bytes.get(i).copied().unwrap_or(0) as f64);
    }
    normalized(&r.histogram, 256, &mut w);
    normalized(&r.byteentropy, 256, &mut w);

    // Chaînes.
    let s = &r.strings;
    w.push(s.numstrings);
    w.push(s.avlength);
    w.push(s.printables);
    let div = if s.printables > 0.0 { s.printables } else { 1.0 };
    for i in 0..96 {
        w.push(s.printabledist.get(i).copied().unwrap_or(0.0) / div);
    }
    w.push(s.entropy);
    for (name, _) in STRING_PATTERNS {
        w.push(s.string_counts.get(*name).copied().unwrap_or(0.0));
    }

    // En-têtes.
    match &r.header.0 {
        None => w.zeros(HEADER),
        Some(h) => {
            let c = &h.coff;
            let o = &h.optional;
            w.push(c.timestamp);
            w.push(c.number_of_sections);
            w.push(c.number_of_symbols);
            w.push(c.sizeof_optional_header);
            w.push(c.pointer_to_symbol_table);
            w.push(MACHINES.iter().position(|m| m.1 == c.machine).unwrap_or(0) as f64);
            w.push(SUBSYSTEMS.iter().position(|m| m.1 == o.subsystem).unwrap_or(0) as f64);
            w.push(o.magic);
            for x in [
                o.major_image_version,
                o.minor_image_version,
                o.major_linker_version,
                o.minor_linker_version,
                o.major_operating_system_version,
                o.minor_operating_system_version,
                o.major_subsystem_version,
                o.minor_subsystem_version,
                o.sizeof_code,
                o.sizeof_headers,
                o.sizeof_image,
                o.sizeof_initialized_data,
                o.sizeof_uninitialized_data,
                o.sizeof_stack_reserve,
                o.sizeof_stack_commit,
                o.sizeof_heap_reserve,
                o.sizeof_heap_commit,
                o.address_of_entrypoint,
                o.base_of_code,
                o.image_base,
                o.section_alignment,
                o.checksum,
                o.number_of_rvas_and_sizes,
            ] {
                w.push(x);
            }
            for ch in IMAGE_CHARACTERISTICS {
                w.push(c.characteristics.iter().any(|x| x == ch) as u8 as f64);
            }
            for (_, ch) in DLL_CHARACTERISTICS {
                w.push(o.dll_characteristics.iter().any(|x| x == ch) as u8 as f64);
            }
            for m in DOS_MEMBERS {
                w.push(h.dos.get(m).copied().unwrap_or(0.0));
            }
        }
    }

    // Sections.
    match &r.section.0 {
        None => w.zeros(SECTION),
        Some(si) => {
            let secs = &si.sections;
            let has = |s: &crate::raw::SectionRaw, p: &str| s.props.iter().any(|x| x == p);
            w.push(secs.len() as f64);
            w.push(secs.iter().filter(|s| s.size == 0.0).count() as f64);
            w.push(secs.iter().filter(|s| s.name.is_empty()).count() as f64);
            w.push(secs.iter().filter(|s| has(s, "MEM_READ") && has(s, "MEM_EXECUTE")).count() as f64);
            w.push(secs.iter().filter(|s| has(s, "MEM_WRITE")).count() as f64);
            let mut ent: Vec<f64> = secs.iter().map(|s| s.entropy).collect();
            ent.push(si.overlay.entropy);
            ent.push(0.0);
            let mut sr: Vec<f64> = secs.iter().map(|s| s.size_ratio).collect();
            sr.push(si.overlay.size_ratio);
            sr.push(0.0);
            let mut vr: Vec<f64> = secs.iter().map(|s| s.vsize_ratio).collect();
            vr.push(0.0);
            for v in [&ent, &sr, &vr] {
                let (hi, lo) = minmax(v);
                w.push(hi);
                w.push(lo);
            }
            let b = w.block(50);
            for s in secs {
                hash_add(b, &s.name, s.size, true);
            }
            let b = w.block(50);
            for s in secs {
                hash_add(b, &s.name, s.vsize, true);
            }
            let b = w.block(50);
            for s in secs {
                hash_add(b, &s.name, s.entropy, true);
            }
            let b = w.block(50);
            for s in secs {
                for p in &s.props {
                    hash_add(b, &format!("{}:{}", s.name, p), 1.0, true);
                }
            }
            let b = w.block(10);
            hash_add(b, &si.entry, 1.0, true);
            w.push(si.overlay.size);
            w.push(si.overlay.size_ratio);
            w.push(si.overlay.entropy);
        }
    }

    // Imports.
    if r.imports.is_empty() {
        w.zeros(IMPORTS);
    } else {
        let mut libs: Vec<String> = r.imports.keys().map(|k| k.to_lowercase()).collect();
        libs.sort();
        libs.dedup();
        let n_funcs: usize = r.imports.values().map(|v| v.len()).sum();
        w.push(n_funcs as f64);
        w.push(libs.len() as f64);
        let b = w.block(256);
        for l in &libs {
            hash_add(b, l, 1.0, false);
        }
        let b = w.block(1024);
        for (lib, funcs) in &r.imports {
            let l = lib.to_lowercase();
            for f in funcs {
                hash_add(b, &format!("{l}:{f}"), 1.0, false);
            }
        }
    }

    // Exports.
    if r.exports.is_empty() {
        w.zeros(EXPORTS);
    } else {
        w.push(r.exports.len() as f64);
        let b = w.block(128);
        for e in &r.exports {
            hash_add(b, e, 1.0, true);
        }
    }

    // Répertoires de données.
    {
        const NAMES: [&str; 16] = [
            "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
        ];
        let b = w.block(DATADIR);
        for dd in &r.datadirectories {
            if let DataDir::Dir { name, size, virtual_address } = dd {
                if let Some(i) = NAMES.iter().position(|n| n == name) {
                    b[2 * i] = *size as f32;
                    b[2 * i + 1] = *virtual_address as f32;
                }
            }
        }
    }

    // En-tête Rich.
    if r.richheader.is_empty() {
        w.zeros(RICH);
    } else {
        w.push((r.richheader.len() / 2) as f64);
        let b = w.block(32);
        for pair in r.richheader.chunks(2) {
            if pair.len() == 2 {
                hash_add(b, &format!("{}", pair[0] as u64), pair[1], true);
            }
        }
    }

    debug_assert_eq!(out.len(), DIM);
    out
}

//! Caractéristiques « brutes » d'un fichier, au format JSON d'EMBER2024.
//!
//! La même structure sert aux deux bouts :
//! - à l'entraînement, elle est lue depuis les fichiers JSONL d'EMBER2024
//!   (aucun exécutable : seulement ces descriptions) ;
//! - sur la machine de l'utilisateur, elle est calculée à partir du fichier
//!   analysé par [`RawFeatures::from_bytes`].
//!
//! Les deux passent ensuite par le même code de vectorisation
//! ([`crate::vector`]), ce qui garantit que le modèle voit des valeurs
//! calculées de la même façon. Les groupes qu'on ne sait pas reproduire à
//! l'identique (signature Authenticode, avertissements de `pefile`,
//! relocations) ne sont pas lus.

use crate::pe::{decode_ignore, ExportSymbol, ImportSymbol, Pe};
use regex::bytes::Regex as BRegex;
use regex::bytes::RegexSet;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct General {
    pub size: f64,
    pub entropy: f64,
    #[serde(default)]
    pub start_bytes: Vec<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Strings {
    pub numstrings: f64,
    pub avlength: f64,
    pub printabledist: Vec<f64>,
    pub printables: f64,
    pub entropy: f64,
    #[serde(default)]
    pub string_counts: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Coff {
    pub timestamp: f64,
    pub machine: String,
    pub number_of_sections: f64,
    pub number_of_symbols: f64,
    pub sizeof_optional_header: f64,
    pub pointer_to_symbol_table: f64,
    pub characteristics: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Optional {
    pub magic: f64,
    pub subsystem: String,
    pub major_image_version: f64,
    pub minor_image_version: f64,
    pub major_linker_version: f64,
    pub minor_linker_version: f64,
    pub major_operating_system_version: f64,
    pub minor_operating_system_version: f64,
    pub major_subsystem_version: f64,
    pub minor_subsystem_version: f64,
    pub sizeof_code: f64,
    pub sizeof_headers: f64,
    pub sizeof_image: f64,
    pub sizeof_initialized_data: f64,
    pub sizeof_uninitialized_data: f64,
    pub sizeof_stack_reserve: f64,
    pub sizeof_stack_commit: f64,
    pub sizeof_heap_reserve: f64,
    pub sizeof_heap_commit: f64,
    pub address_of_entrypoint: f64,
    pub base_of_code: f64,
    pub image_base: f64,
    pub section_alignment: f64,
    pub checksum: f64,
    pub number_of_rvas_and_sizes: f64,
    pub dll_characteristics: Vec<String>,
}

pub const DOS_MEMBERS: [&str; 17] = [
    "e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew",
];

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Header {
    pub coff: Coff,
    pub optional: Optional,
    #[serde(default)]
    pub dos: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SectionRaw {
    pub name: String,
    pub size: f64,
    pub entropy: f64,
    pub vsize: f64,
    pub size_ratio: f64,
    pub vsize_ratio: f64,
    pub props: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Overlay {
    pub size: f64,
    pub size_ratio: f64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SectionInfo {
    pub entry: String,
    pub sections: Vec<SectionRaw>,
    #[serde(default)]
    pub overlay: Overlay,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DataDir {
    Dir { name: String, size: f64, virtual_address: f64 },
    Other(serde::de::IgnoredAny),
}

/// Le JSON d'EMBER met `{}` (ou `[]`) pour un groupe absent : ce type
/// accepte l'objet vide comme « absent ».
#[derive(Debug, Clone, Default)]
pub struct Maybe<T>(pub Option<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Maybe<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        let empty = match &v {
            serde_json::Value::Object(m) => m.is_empty(),
            serde_json::Value::Array(a) => a.is_empty(),
            serde_json::Value::Null => true,
            _ => false,
        };
        if empty {
            return Ok(Maybe(None));
        }
        T::deserialize(v).map(|t| Maybe(Some(t))).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawFeatures {
    pub general: General,
    pub histogram: Vec<f64>,
    pub byteentropy: Vec<f64>,
    pub strings: Strings,
    #[serde(default)]
    pub header: Maybe<Header>,
    #[serde(default)]
    pub section: Maybe<SectionInfo>,
    #[serde(default)]
    pub imports: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub datadirectories: Vec<DataDir>,
    #[serde(default)]
    pub richheader: Vec<f64>,
}

// ---------------------------------------------------------------------------
// Calcul à partir des octets du fichier
// ---------------------------------------------------------------------------

/// Entropie de Shannon comme `pefile.entropy_H` (log en base 2 par division).
pub fn entropy_h(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    let n = data.len() as f64;
    let ln2 = 2f64.ln();
    let mut e = 0.0;
    // Même ordre de sommation que Python (ordre d'apparition des octets) :
    // l'écart serait de l'ordre de 1e-15, sans effet sur le modèle.
    for &x in c.iter() {
        if x > 0 {
            let p = x as f64 / n;
            e -= p * (p.ln() / ln2);
        }
    }
    e
}

pub(crate) fn byte_entropy_hist(data: &[u8]) -> Vec<f64> {
    const WINDOW: usize = 2048;
    const STEP: usize = 1024;
    let mut out = vec![0f64; 256];
    let mut bin = |block: &[u8]| {
        let mut c = [0u32; 16];
        for &b in block {
            c[(b >> 4) as usize] += 1;
        }
        let mut h = 0f32;
        for &x in &c {
            if x > 0 {
                let p = x as f32 / WINDOW as f32;
                h += -p * p.log2();
            }
        }
        let h = h * 2.0;
        let mut hb = (h * 2.0) as usize;
        if hb >= 16 {
            hb = 15;
        }
        for (i, &x) in c.iter().enumerate() {
            out[hb * 16 + i] += x as f64;
        }
    };
    if data.len() < WINDOW {
        bin(data);
    } else {
        let mut start = 0;
        while start + WINDOW <= data.len() {
            bin(&data[start..start + WINDOW]);
            start += STEP;
        }
    }
    out
}

/// Expressions cherchées dans les chaînes, reprises d'EMBER2024 (`thrember`).
/// Traduites pour le moteur `regex` de Rust (crochets et tirets échappés) ;
/// les chaînes testées ne contiennent que de l'ASCII imprimable, où les
/// deux moteurs se comportent de la même façon.
pub const STRING_PATTERNS: &[(&str, &str)] = &[
    ("url", r"\b(?:http|https|ftp)://[a-zA-Z0-9\-._~:?#\[\]@!$&'()*+,;=]+"),
    ("ipv4_addr", r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"),
    ("ipv6_addr", r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b"),
    ("mac_addr", r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}(?:[0-9A-Fa-f]{2})\b"),
    ("email_addr", r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}(?:[0-9A-Fa-f]{2})\b"),
    ("btc_wallet", r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    ("file_path", r"\bC:/"),
    ("dos_msg", r"!This program "),
    ("registry_key", r"\b(?:KHEY_|KHLM|HKCU)"),
    ("/dev/", r"/dev/"),
    ("/proc/", r"/proc/"),
    ("/bin/", r"/bin/"),
    ("/usr/", r"/usr/"),
    ("/tmp/", r"/tmp/"),
    ("/URI", r"/URI"),
    ("/FlateDecode", r"/FlateDecode"),
    ("/EmbeddedFile", r"/EmbeddedFile"),
    ("html", r"(?i)html"),
    ("javascript", r"(?i)javascript"),
    ("<script", r"(?i)<script"),
    (".click(", r"(?i).click"),
    ("onlick", r"(?i)onclick"),
    ("powershell", r"(?i)powershell"),
    ("Invoke-Expression", r"Invoke-Expression"),
    ("Invoke-Command", r"Invoke-Command"),
    ("Start-process", r"Start-process"),
    ("get", r"(?i)GET /"),
    ("post", r"(?i)POST /"),
    ("http", r"(?i)HTTP/"),
    ("http://", r"(?i)http://"),
    ("https://", r"(?i)https://"),
    ("ftp", r"(?i)ftp:"),
    ("useragent", r"(?i)User-Agent"),
    ("cookie", r"(?i)cookie"),
    ("internet", r"(?i)internet"),
    ("download", r"(?i)download"),
    ("connect", r"(?i)connect"),
    ("base64", r"(?i)base64"),
    // Dans EMBER, le « + » agit comme quantificateur sur le « 9 » : reproduit tel quel.
    ("base64string", r"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    ("crypt", r"crypt"),
    ("encode", r"(?i)encode"),
    ("decode", r"(?i)decode"),
    ("cache", r"(?i)cache"),
    ("certificate", r"(?i)certificate"),
    ("clipboard", r"(?i)clipboard"),
    ("command", r"(?i)command"),
    ("create", r"(?i)create"),
    ("debug", r"(?i)debug"),
    ("delete", r"(?i)delete"),
    ("desktop", r"(?i)desktop"),
    ("directory", r"(?i)directory"),
    ("disk", r"(?i)disk"),
    ("environment", r"(?i)environment"),
    ("enum", r"(?i)enum"),
    ("exit", r"(?i)exit"),
    ("file", r"(?i)file"),
    ("hostname", r"(?i)hostname"),
    ("install", r"(?i)install"),
    ("hidden", r"(?i)hidden"),
    ("keyboard", r"(?i)keyboard"),
    ("memory", r"(?i)memory"),
    ("module", r"(?i)module"),
    ("mutex", r"(?i)mutex"),
    ("password", r"(?i)password"),
    ("privilege", r"(?i)privilege"),
    ("process", r"(?i)process"),
    ("remote", r"(?i)remote"),
    ("resource", r"(?i)resource"),
    ("security", r"(?i)security"),
    ("service", r"(?i)service"),
    ("shell", r"(?i)shell"),
    ("snapshot", r"(?i)snapshot"),
    ("system", r"(?i)system"),
    ("thread", r"(?i)thread"),
    ("token", r"(?i)token"),
    ("wallet", r"(?i)wallet"),
    ("window", r"(?i)window"),
];

fn string_regexes() -> &'static (BRegex, RegexSet) {
    static R: OnceLock<(BRegex, RegexSet)> = OnceLock::new();
    R.get_or_init(|| {
        let all = BRegex::new(r"(?-u)[\x20-\x7f]{5,}").expect("regex");
        // `\b` ASCII : les chaînes sont de l'ASCII pur.
        let pats: Vec<String> = STRING_PATTERNS.iter().map(|(_, p)| format!("(?-u:{p})")).collect();
        let set = RegexSet::new(&pats).expect("regex set");
        (all, set)
    })
}

fn strings_features(data: &[u8]) -> Strings {
    let (all, set) = string_regexes();
    let mut num = 0u64;
    let mut total_len = 0u64;
    let mut dist = vec![0f64; 96];
    let mut counts: BTreeMap<String, f64> = BTreeMap::new();
    let mut hits = vec![0u64; STRING_PATTERNS.len()];
    for m in all.find_iter(data) {
        let s = m.as_bytes();
        num += 1;
        total_len += s.len() as u64;
        for &b in s {
            dist[(b - 0x20) as usize] += 1.0;
        }
        for i in set.matches(s).iter() {
            hits[i] += 1;
        }
    }
    for (i, &h) in hits.iter().enumerate() {
        if h > 0 {
            counts.insert(STRING_PATTERNS[i].0.to_string(), h as f64);
        }
    }
    let printables: f64 = dist.iter().sum();
    let mut h = 0f32;
    if printables > 0.0 {
        for &c in &dist {
            if c > 0.0 {
                let p = c as f32 / printables as f32;
                h += -p * p.log2();
            }
        }
    }
    Strings {
        numstrings: num as f64,
        avlength: if num > 0 { total_len as f64 / num as f64 } else { 0.0 },
        printabledist: dist,
        printables,
        entropy: h as f64,
        string_counts: counts,
    }
}

pub const MACHINES: &[(u16, &str)] = &[
    (0, "IMAGE_FILE_MACHINE_UNKNOWN"),
    (332, "IMAGE_FILE_MACHINE_I386"),
    (354, "IMAGE_FILE_MACHINE_R3000"),
    (358, "IMAGE_FILE_MACHINE_R4000"),
    (360, "IMAGE_FILE_MACHINE_R10000"),
    (361, "IMAGE_FILE_MACHINE_WCEMIPSV2"),
    (388, "IMAGE_FILE_MACHINE_ALPHA"),
    (418, "IMAGE_FILE_MACHINE_SH3"),
    (419, "IMAGE_FILE_MACHINE_SH3DSP"),
    (420, "IMAGE_FILE_MACHINE_SH3E"),
    (422, "IMAGE_FILE_MACHINE_SH4"),
    (424, "IMAGE_FILE_MACHINE_SH5"),
    (448, "IMAGE_FILE_MACHINE_ARM"),
    (450, "IMAGE_FILE_MACHINE_THUMB"),
    (452, "IMAGE_FILE_MACHINE_ARMNT"),
    (467, "IMAGE_FILE_MACHINE_AM33"),
    (496, "IMAGE_FILE_MACHINE_POWERPC"),
    (497, "IMAGE_FILE_MACHINE_POWERPCFP"),
    (512, "IMAGE_FILE_MACHINE_IA64"),
    (614, "IMAGE_FILE_MACHINE_MIPS16"),
    (644, "IMAGE_FILE_MACHINE_AXP64"),
    (870, "IMAGE_FILE_MACHINE_MIPSFPU"),
    (1126, "IMAGE_FILE_MACHINE_MIPSFPU16"),
    (1312, "IMAGE_FILE_MACHINE_TRICORE"),
    (3311, "IMAGE_FILE_MACHINE_CEF"),
    (3772, "IMAGE_FILE_MACHINE_EBC"),
    (20530, "IMAGE_FILE_MACHINE_RISCV32"),
    (20580, "IMAGE_FILE_MACHINE_RISCV64"),
    (20776, "IMAGE_FILE_MACHINE_RISCV128"),
    (25138, "IMAGE_FILE_MACHINE_LOONGARCH32"),
    (25188, "IMAGE_FILE_MACHINE_LOONGARCH64"),
    (34404, "IMAGE_FILE_MACHINE_AMD64"),
    (36929, "IMAGE_FILE_MACHINE_M32R"),
    (43620, "IMAGE_FILE_MACHINE_ARM64"),
    (49390, "IMAGE_FILE_MACHINE_CEE"),
];

pub const SUBSYSTEMS: &[(u16, &str)] = &[
    (0, "IMAGE_SUBSYSTEM_UNKNOWN"),
    (1, "IMAGE_SUBSYSTEM_NATIVE"),
    (2, "IMAGE_SUBSYSTEM_WINDOWS_GUI"),
    (3, "IMAGE_SUBSYSTEM_WINDOWS_CUI"),
    (5, "IMAGE_SUBSYSTEM_OS2_CUI"),
    (7, "IMAGE_SUBSYSTEM_POSIX_CUI"),
    (8, "IMAGE_SUBSYSTEM_NATIVE_WINDOWS"),
    (9, "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI"),
    (10, "IMAGE_SUBSYSTEM_EFI_APPLICATION"),
    (11, "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER"),
    (12, "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER"),
    (13, "IMAGE_SUBSYSTEM_EFI_ROM"),
    (14, "IMAGE_SUBSYSTEM_XBOX"),
    (16, "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION"),
];

pub const IMAGE_CHARACTERISTICS: [&str; 16] = [
    "RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED", "AGGRESIVE_WS_TRIM", "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO", "32BIT_MACHINE", "DEBUG_STRIPPED", "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM", "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI",
];

pub const DLL_CHARACTERISTICS: &[(u16, &str)] = &[
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
];

/// Ordre de `pefile.section_characteristics` (test « au moins un bit »).
pub const SECTION_CHARACTERISTICS: &[(&str, u32)] = &[
    ("TYPE_REG", 0x00000000),
    ("TYPE_DSECT", 0x00000001),
    ("TYPE_NOLOAD", 0x00000002),
    ("TYPE_GROUP", 0x00000004),
    ("TYPE_NO_PAD", 0x00000008),
    ("TYPE_COPY", 0x00000010),
    ("CNT_CODE", 0x00000020),
    ("CNT_INITIALIZED_DATA", 0x00000040),
    ("CNT_UNINITIALIZED_DATA", 0x00000080),
    ("LNK_OTHER", 0x00000100),
    ("LNK_INFO", 0x00000200),
    ("LNK_OVER", 0x00000400),
    ("LNK_REMOVE", 0x00000800),
    ("LNK_COMDAT", 0x00001000),
    ("MEM_PROTECTED", 0x00004000),
    ("NO_DEFER_SPEC_EXC", 0x00004000),
    ("GPREL", 0x00008000),
    ("MEM_FARDATA", 0x00008000),
    ("MEM_SYSHEAP", 0x00010000),
    ("MEM_PURGEABLE", 0x00020000),
    ("MEM_16BIT", 0x00020000),
    ("MEM_LOCKED", 0x00040000),
    ("MEM_PRELOAD", 0x00080000),
    ("ALIGN_1BYTES", 0x00100000),
    ("ALIGN_2BYTES", 0x00200000),
    ("ALIGN_4BYTES", 0x00300000),
    ("ALIGN_8BYTES", 0x00400000),
    ("ALIGN_16BYTES", 0x00500000),
    ("ALIGN_32BYTES", 0x00600000),
    ("ALIGN_64BYTES", 0x00700000),
    ("ALIGN_128BYTES", 0x00800000),
    ("ALIGN_256BYTES", 0x00900000),
    ("ALIGN_512BYTES", 0x00A00000),
    ("ALIGN_1024BYTES", 0x00B00000),
    ("ALIGN_2048BYTES", 0x00C00000),
    ("ALIGN_4096BYTES", 0x00D00000),
    ("ALIGN_8192BYTES", 0x00E00000),
    ("ALIGN_MASK", 0x00F00000),
    ("LNK_NRELOC_OVFL", 0x01000000),
    ("MEM_DISCARDABLE", 0x02000000),
    ("MEM_NOT_CACHED", 0x04000000),
    ("MEM_NOT_PAGED", 0x08000000),
    ("MEM_SHARED", 0x10000000),
    ("MEM_EXECUTE", 0x20000000),
    ("MEM_READ", 0x40000000),
    ("MEM_WRITE", 0x80000000),
];

const DIR_NAMES: [&str; 16] = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
];

impl RawFeatures {
    /// Calcule les caractéristiques d'un fichier (vide : `None`).
    pub fn from_bytes(data: &[u8]) -> Option<RawFeatures> {
        if data.is_empty() {
            return None;
        }
        let mut hist = vec![0f64; 256];
        for &b in data {
            hist[b as usize] += 1.0;
        }
        let general = General {
            size: data.len() as f64,
            entropy: entropy_h(data),
            start_bytes: (0..4).map(|i| data.get(i).copied().unwrap_or(0) as u32).collect(),
        };
        let mut raw = RawFeatures {
            general,
            histogram: hist,
            byteentropy: byte_entropy_hist(data),
            strings: strings_features(data),
            ..Default::default()
        };
        if let Ok(pe) = Pe::parse(data) {
            raw.fill_pe(&pe);
        }
        Some(raw)
    }

    pub fn is_pe(&self) -> bool {
        self.header.0.is_some()
    }

    fn fill_pe(&mut self, pe: &Pe) {
        let data = pe.data();
        let f = &pe.file;
        let o = &pe.opt;
        let coff = Coff {
            timestamp: f.time_date_stamp as f64,
            machine: MACHINES.iter().rev().find(|m| m.0 == f.machine).map(|m| m.1).unwrap_or("IMAGE_FILE_MACHINE_UNKNOWN").to_string(),
            number_of_sections: f.number_of_sections as f64,
            number_of_symbols: f.number_of_symbols as f64,
            sizeof_optional_header: f.size_of_optional_header as f64,
            pointer_to_symbol_table: f.pointer_to_symbol_table as f64,
            characteristics: IMAGE_CHARACTERISTICS.iter().enumerate().filter(|(i, _)| f.characteristics & (1 << i) != 0).map(|(_, n)| n.to_string()).collect(),
        };
        let optional = Optional {
            magic: o.magic as f64,
            subsystem: SUBSYSTEMS.iter().find(|s| s.0 == o.subsystem).map(|s| s.1).unwrap_or("IMAGE_SUBSYSTEM_UNKNOWN").to_string(),
            major_image_version: o.major_image_version as f64,
            minor_image_version: o.minor_image_version as f64,
            major_linker_version: o.major_linker_version as f64,
            minor_linker_version: o.minor_linker_version as f64,
            major_operating_system_version: o.major_operating_system_version as f64,
            minor_operating_system_version: o.minor_operating_system_version as f64,
            major_subsystem_version: o.major_subsystem_version as f64,
            minor_subsystem_version: o.minor_subsystem_version as f64,
            sizeof_code: o.size_of_code as f64,
            sizeof_headers: o.size_of_headers as f64,
            sizeof_image: o.size_of_image as f64,
            sizeof_initialized_data: o.size_of_initialized_data as f64,
            sizeof_uninitialized_data: o.size_of_uninitialized_data as f64,
            sizeof_stack_reserve: o.size_of_stack_reserve as f64,
            sizeof_stack_commit: o.size_of_stack_commit as f64,
            sizeof_heap_reserve: o.size_of_heap_reserve as f64,
            sizeof_heap_commit: o.size_of_heap_commit as f64,
            address_of_entrypoint: o.address_of_entry_point as f64,
            base_of_code: o.base_of_code as f64,
            image_base: o.image_base as f64,
            section_alignment: o.section_alignment as f64,
            checksum: o.checksum as f64,
            number_of_rvas_and_sizes: o.number_of_rva_and_sizes as f64,
            dll_characteristics: DLL_CHARACTERISTICS.iter().filter(|(b, _)| o.dll_characteristics & b != 0).map(|(_, n)| n.to_string()).collect(),
        };
        let d = &pe.dos;
        let dosv = [d.e_magic as u32, d.e_cblp as u32, d.e_cp as u32, d.e_crlc as u32, d.e_cparhdr as u32, d.e_minalloc as u32, d.e_maxalloc as u32, d.e_ss as u32, d.e_sp as u32, d.e_csum as u32, d.e_ip as u32, d.e_cs as u32, d.e_lfarlc as u32, d.e_ovno as u32, d.e_oemid as u32, d.e_oeminfo as u32, d.e_lfanew];
        let dos = DOS_MEMBERS.iter().zip(dosv).map(|(k, v)| (k.to_string(), v as f64)).collect();
        self.header = Maybe(Some(Header { coff, optional, dos }));

        // Sections.
        let aoep = o.address_of_entry_point as i64;
        let mut entry = String::new();
        for s in &pe.sections {
            if pe.contains_rva(s, aoep) {
                entry = s.display_name();
            }
        }
        let mut i = 0;
        while entry.is_empty() && i < pe.sections.len() {
            if pe.sections[i].characteristics & 0x2000_0000 != 0 {
                entry = pe.sections[i].display_name();
            }
            i += 1;
        }
        let n = data.len() as f64;
        let sections = pe
            .sections
            .iter()
            .map(|s| SectionRaw {
                name: s.display_name(),
                size: s.size_of_raw_data as f64,
                entropy: entropy_h(pe.section_data(s, None, None)),
                vsize: s.virtual_size as f64,
                size_ratio: s.size_of_raw_data as f64 / n,
                vsize_ratio: s.size_of_raw_data as f64 / (s.virtual_size.max(1)) as f64,
                props: SECTION_CHARACTERISTICS.iter().filter(|(_, v)| v & s.characteristics != 0).map(|(k, _)| k.to_string()).collect(),
            })
            .collect();
        let overlay = match pe.overlay_start() {
            Some(start) => {
                let ov = &data[start..];
                Overlay { size: ov.len() as f64, size_ratio: ov.len() as f64 / n, entropy: entropy_h(ov) }
            }
            None => Overlay::default(),
        };
        self.section = Maybe(Some(SectionInfo { entry, sections, overlay }));

        // Imports (une bibliothèque répétée remplace la précédente, comme
        // le dictionnaire Python d'EMBER).
        let mut imports: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for lib in pe.imports() {
            let dll = decode_ignore(&lib.dll);
            let funcs = lib
                .symbols
                .iter()
                .map(|s| match s {
                    ImportSymbol::Name(n) => decode_ignore(n).chars().take(10000).collect(),
                    ImportSymbol::Ordinal(o) => format!("{dll}:ordinal{o}"),
                })
                .collect();
            imports.insert(dll, funcs);
        }
        self.imports = imports;
        self.exports = pe
            .exports()
            .into_iter()
            .map(|e| match e {
                ExportSymbol::Name(n) => decode_ignore(&n).chars().take(10000).collect(),
                ExportSymbol::Ordinal(o) => format!("ordinal{o}"),
            })
            .collect();
        self.datadirectories = pe
            .data_directories
            .iter()
            .enumerate()
            .map(|(i, dd)| DataDir::Dir { name: DIR_NAMES[i].to_string(), size: dd.size as f64, virtual_address: dd.virtual_address as f64 })
            .collect();
        self.richheader = pe.rich_values().unwrap_or_default().into_iter().map(|v| v as f64).collect();
    }
}

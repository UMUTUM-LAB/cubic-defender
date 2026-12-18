//! Score de risque d'un exécutable Windows (PE), sans signature connue.
//!
//! Les règles YARA reconnaissent les menaces *connues*. Ce module donne en
//! plus une estimation pour un programme inconnu, à partir d'indices
//! statiques que l'on retrouve souvent dans les logiciels malveillants :
//! code compressé ou chiffré (« packer »), fonctions d'injection dans
//! d'autres processus, capture du clavier, absence de signature numérique,
//! nom trompeur (`facture.pdf.exe`)...
//!
//! C'est un modèle additif à poids fixes (chaque indice ajoute des points,
//! une signature valide en retire) : il est explicable (chaque point a une
//! raison lisible). Score sur 100 : < 30 faible, 30-59 moyen, ≥ 60 élevé.
//!
//! Un des indices vient de deux modèles entraînés (crate `nguba-ml`, arbres
//! de décision appris sur les caractéristiques publiques d'EMBER2024, et sur
//! celles de SOREL-20M avec l'autorisation écrite de Sophos Limited) : leur
//! avis ajoute au plus 30 points, sans décider seul : un programme
//! sain non signé jugé suspect par le modèle reste sous le seuil « élevé »
//! s'il ne présente pas d'autre indice de comportement.
//!
//! L'analyse du format PE utilise le module `pe` de YARA-X.

use serde::Serialize;
use std::path::Path;
use yara_x::mods::{invoke, PE};

pub const HIGH: u32 = 60;
pub const MEDIUM: u32 = 30;
/// Total maximal des indices liés à la compression (voir `assess_bytes`).
pub const PACKING_CAP: i32 = 30;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Reason {
    /// Points ajoutés (négatif : indice rassurant).
    pub points: i32,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RiskReport {
    /// 0 à 100.
    pub score: u32,
    /// `faible`, `moyen` ou `eleve`.
    pub level: &'static str,
    pub reasons: Vec<Reason>,
    pub signed: bool,
    /// Éditeur (sujet du certificat) si signé.
    pub signer: Option<String>,
    pub sections: usize,
    pub imports: usize,
    pub sha256: String,
    /// Avis du modèle d'apprentissage (absent si aucun modèle intégré).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml: Option<MlOpinion>,
}

/// Avis des modèles d'apprentissage sur un exécutable. `probability` et
/// `level` sont ceux du modèle le plus inquiet ; `models` donne le détail.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MlOpinion {
    /// Probabilité estimée d'être malveillant (0 à 1).
    pub probability: f64,
    /// `faible`, `moyen` ou `eleve` selon les seuils calibrés du modèle.
    pub level: &'static str,
    /// Nom du modèle qui donne cet avis.
    #[serde(default)]
    pub model: String,
    /// Avis de chaque modèle intégré.
    #[serde(default)]
    pub models: Vec<ModelOpinion>,
}

/// Avis d'un seul modèle.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ModelOpinion {
    /// « EMBER2024 » ou « SOREL-20M ».
    pub name: String,
    pub probability: f64,
    pub level: &'static str,
    /// Seuils calibrés (0,1 % et 0,01 % de faux positifs).
    pub threshold_medium: f64,
    pub threshold_high: f64,
}

/// Points ajoutés quand le modèle juge le programme très suspect / suspect.
pub const ML_POINTS_HIGH: i32 = 30;
pub const ML_POINTS_MEDIUM: i32 = 15;
/// Plafond commun aux indices de structure et au modèle d'apprentissage.
pub const ML_STRUCT_CAP: i32 = 35;

fn level_rank(l: &str) -> u8 {
    match l {
        "eleve" => 2,
        "moyen" => 1,
        _ => 0,
    }
}

/// Avis des modèles intégrés sur un contenu PE. Chaque modèle est calibré
/// à 0,1 % (moyen) et 0,01 % (élevé) de faux positifs ; l'avis retenu est
/// le plus inquiet des deux. Mesuré sur 2 435 programmes sains : aucun
/// n'est signalé ; sur 1 099 programmes sains compressés par UPX, SOREL
/// n'ajoute aucun signalement à ceux d'EMBER2024.
pub fn ml_opinion(data: &[u8]) -> Option<MlOpinion> {
    let models: Vec<ModelOpinion> = nguba_ml::Model::embedded_all()
        .into_iter()
        .filter_map(|m| {
            let p = m.score_bytes(data)?;
            let level = if p >= m.meta.threshold_high {
                "eleve"
            } else if p >= m.meta.threshold_medium {
                "moyen"
            } else {
                "faible"
            };
            let name = if m.meta.name.is_empty() { "EMBER2024".to_string() } else { m.meta.name.clone() };
            Some(ModelOpinion { name, probability: p, level, threshold_medium: m.meta.threshold_medium, threshold_high: m.meta.threshold_high })
        })
        .collect();
    // Le plus inquiet : niveau, puis position par rapport au seuil moyen.
    let top = models.iter().max_by(|a, b| {
        (level_rank(a.level), a.probability / a.threshold_medium)
            .partial_cmp(&(level_rank(b.level), b.probability / b.threshold_medium))
            .unwrap_or(std::cmp::Ordering::Equal)
    })?;
    let (probability, level, model) = (top.probability, top.level, top.name.clone());
    Some(MlOpinion { probability, level, model, models })
}

pub fn level_of(score: u32) -> &'static str {
    if score >= HIGH {
        "eleve"
    } else if score >= MEDIUM {
        "moyen"
    } else {
        "faible"
    }
}

/// Entropie de Shannon (0 à 8 bits par octet).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Le contenu commence-t-il comme un exécutable Windows ?
pub fn looks_like_pe(head: &[u8]) -> bool {
    head.len() >= 2 && &head[..2] == b"MZ"
}

/// Analyse un fichier. `None` si ce n'est pas un exécutable PE lisible.
pub fn assess_file(path: &Path) -> Option<RiskReport> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 200 * 1024 * 1024 {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let location = path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    assess_bytes(&name, &location, &data)
}

const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".nsp0", ".nsp1", "mpress1", ".mpress1", ".mpress2",
    ".themida", ".winlice", ".vmp0", ".vmp1", ".enigma1", ".enigma2", ".packed", ".perplex", ".yp", "pec2", ".mew",
    "fsg!", ".kkrunchy", ".boom",
];

const DOC_EXTS: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "avi", "zip", "rar", "rtf", "odt"];
const EXE_EXTS: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd", "dll", "cpl", "msi"];

fn has_any(funcs: &[String], names: &[&str]) -> bool {
    names.iter().any(|n| funcs.iter().any(|f| f.eq_ignore_ascii_case(n)))
}

/// Points liés au nom du fichier : double extension, caractère d'inversion
/// d'écriture (U+202E), extension rare d'exécutable.
pub fn name_reasons(name: &str) -> Vec<Reason> {
    let mut out = Vec::new();
    if name.contains('\u{202E}') {
        out.push(Reason { points: 40, text: "nom piégé : caractère qui inverse le sens d'affichage (l'extension réelle est cachée)".into() });
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        if EXE_EXTS.contains(&last) && DOC_EXTS.contains(&prev) {
            out.push(Reason { points: 30, text: format!("double extension trompeuse (.{prev}.{last}) : se fait passer pour un document") });
        }
    }
    if lower.ends_with(".scr") || lower.ends_with(".pif") {
        out.push(Reason { points: 10, text: "extension d'exécutable rarement légitime (.scr / .pif)".into() });
    }
    if lower.contains("   ") || lower.contains("\u{3000}") {
        out.push(Reason { points: 10, text: "nom avec de nombreux espaces (cache l'extension)".into() });
    }
    out
}

/// Analyse des octets d'un fichier nommé `name`, situé dans `location`.
pub fn assess_bytes(name: &str, location: &str, data: &[u8]) -> Option<RiskReport> {
    if !looks_like_pe(data) {
        return None;
    }
    let pe = invoke::<PE>(data)?;
    if !pe.is_pe() {
        return None;
    }
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |points: i32, text: String| reasons.push(Reason { points, text });

    // Signature numérique.
    let verified = pe.signatures.iter().find(|s| s.verified());
    let signer = verified.and_then(|s| s.subject.clone()).map(|s| short_subject(&s));
    let signed = verified.is_some();
    if signed {
        add(-30, format!("signé numériquement{}", signer.as_ref().map(|s| format!(" par {s}")).unwrap_or_default()));
    } else if !pe.signatures.is_empty() {
        add(20, "signature numérique présente mais invalide".into());
    } else {
        add(15, "aucune signature numérique (éditeur inconnu)".into());
    }

    // Sections.
    let entry = pe.entry_point_raw();
    let n_sections = pe.sections.len();
    let mut packed_entropy = false;
    let mut packer_name: Option<String> = None;
    let mut wx = false;
    let mut entry_section: Option<usize> = None;
    for (i, s) in pe.sections.iter().enumerate() {
        let sname = String::from_utf8_lossy(s.name()).trim_end_matches('\0').to_lowercase();
        if packer_name.is_none() && PACKER_SECTIONS.contains(&sname.as_str()) {
            packer_name = Some(sname.clone());
        }
        let ch = s.characteristics();
        let exec = ch & 0x2000_0000 != 0 || ch & 0x20 != 0;
        let write = ch & 0x8000_0000 != 0;
        if exec && write {
            wx = true;
        }
        let (off, size) = (s.raw_data_offset() as usize, s.raw_data_size() as usize);
        if size >= 4096 && off < data.len() {
            let end = (off + size).min(data.len());
            if exec && entropy(&data[off..end]) > 7.2 {
                packed_entropy = true;
            }
        }
        if size > 0 && entry >= s.raw_data_offset() && (entry as usize) < off + size {
            entry_section = Some(i);
        }
    }
    // Indices de compression : un programme compressé a presque toujours
    // aussi une section modifiable + exécutable, un point d'entrée dans la
    // dernière section et très peu d'imports. Ce sont les conséquences d'un
    // même fait : leur total est plafonné à PACKING_CAP pour ne pas compter
    // trois fois la compression (faux positifs mesurés sur des programmes
    // sains compressés par UPX, banc `nguba evaluer`).
    let packed = packer_name.is_some() || packed_entropy;
    let mut packing: Vec<(i32, String)> = Vec::new();
    if let Some(p) = &packer_name {
        packing.push((20, format!("compressé par un « packer » connu (section {p}) : code caché à l'analyse")));
    } else if packed_entropy {
        packing.push((20, "code très compressé ou chiffré (entropie élevée) : contenu caché à l'analyse".into()));
    }
    if wx {
        packing.push((10, "section à la fois modifiable et exécutable (code qui se réécrit)".into()));
    }
    match entry_section {
        Some(i) if n_sections > 1 && i == n_sections - 1 => packing.push((10, "point d'entrée dans la dernière section (typique des programmes modifiés)".into())),
        None if n_sections > 0 => packing.push((10, "point d'entrée hors des sections (structure anormale)".into())),
        _ => {}
    }
    // Fonctions importées.
    let funcs: Vec<String> = pe
        .import_details
        .iter()
        .chain(pe.delayed_import_details.iter())
        .flat_map(|imp| imp.functions.iter().filter_map(|f| f.name.clone()))
        .collect();
    let n_imports = funcs.len();
    let dynload = has_any(&funcs, &["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"]) && has_any(&funcs, &["GetProcAddress"]);
    let is_dotnet = pe.import_details.iter().any(|i| i.library_name().eq_ignore_ascii_case("mscoree.dll"));
    if !is_dotnet && n_imports < 8 && (dynload || n_imports == 0) {
        packing.push((15, "presque aucune fonction importée : les vraies fonctions sont chargées en cachette".into()));
    }
    let cap = if packed { PACKING_CAP } else { i32::MAX };
    let mut used = 0;
    for (pts, text) in packing {
        let p = pts.min(cap - used).max(0);
        used += p;
        add(p, if p < pts { format!("{text} (déjà compté avec la compression)") } else { text });
    }
    // Modèle d'apprentissage. Il voit lui aussi la structure du programme
    // (compression, section modifiable et exécutable, imports absents...) :
    // pour ne pas compter deux fois ces anomalies, ses points sont limités
    // à ce qui reste sous ML_STRUCT_CAP une fois les indices de structure
    // comptés. Mesuré : 10 % des programmes sains compressés par UPX sont
    // jugés suspects par le modèle, qui ne doit donc pas les faire basculer.
    let ml = ml_opinion(data);
    if let Some(o) = &ml {
        let pct = (o.probability * 100.0).floor().min(99.0);
        let alarmed: Vec<&str> = o.models.iter().filter(|m| m.level != "faible").map(|m| m.name.as_str()).collect();
        let who = match alarmed.len() {
            0 | 1 => format!("le modèle d'apprentissage {}", o.model),
            _ => format!("les modèles d'apprentissage {}", alarmed.join(" et ")),
        };
        let verb = if alarmed.len() > 1 { "jugent" } else { "juge" };
        let item = match o.level {
            "eleve" => Some((ML_POINTS_HIGH, format!("{who} le {verb} très semblable aux logiciels malveillants connus (probabilité {pct:.0} %)"))),
            "moyen" => Some((ML_POINTS_MEDIUM, format!("{who} le {verb} semblable à des logiciels malveillants connus (probabilité {pct:.0} %)"))),
            _ => None,
        };
        if let Some((pts, text)) = item {
            let p = pts.min((ML_STRUCT_CAP - used).max(0));
            add(p, if p < pts { format!("{text} (en partie déjà compté avec la structure du programme)") } else { text });
        }
    }
    let inject_alloc = has_any(&funcs, &["VirtualAllocEx", "NtAllocateVirtualMemory"]);
    let inject_write = has_any(&funcs, &["WriteProcessMemory", "NtWriteVirtualMemory"]);
    let inject_run = has_any(&funcs, &["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"]);
    if inject_alloc && inject_write && inject_run {
        add(25, "peut injecter du code dans d'autres programmes (VirtualAllocEx + WriteProcessMemory + thread distant)".into());
    } else if inject_write && inject_run {
        add(15, "peut écrire dans la mémoire d'autres programmes".into());
    }
    if has_any(&funcs, &["SetWindowsHookExA", "SetWindowsHookExW"]) && has_any(&funcs, &["GetAsyncKeyState", "GetKeyState", "GetKeyboardState"]) {
        add(15, "peut espionner le clavier (crochet clavier + lecture des touches)".into());
    } else if has_any(&funcs, &["GetAsyncKeyState"]) && has_any(&funcs, &["GetForegroundWindow"]) && !has_any(&funcs, &["CreateWindowExW", "CreateWindowExA"]) {
        add(10, "lit les touches du clavier sans fenêtre propre".into());
    }
    let crypto = has_any(&funcs, &["CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "CryptImportKey"]);
    let walk = has_any(&funcs, &["FindFirstFileW", "FindFirstFileA", "FindFirstFileExW"]) && has_any(&funcs, &["FindNextFileW", "FindNextFileA"]);
    if crypto && walk && has_any(&funcs, &["MoveFileW", "MoveFileExW", "MoveFileA", "SetFileInformationByHandle", "DeleteFileW"]) {
        add(15, "parcourt les dossiers, chiffre et renomme des fichiers (comportement de rançongiciel possible)".into());
    }
    if has_any(&funcs, &["URLDownloadToFileA", "URLDownloadToFileW"]) {
        add(10, "télécharge et enregistre des fichiers depuis Internet (URLDownloadToFile)".into());
    }
    if has_any(&funcs, &["IsDebuggerPresent", "CheckRemoteDebuggerPresent"]) && has_any(&funcs, &["NtQueryInformationProcess", "OutputDebugStringA"]) {
        add(5, "cherche à détecter les outils d'analyse (anti-débogage)".into());
    }
    if has_any(&funcs, &["AdjustTokenPrivileges"]) && has_any(&funcs, &["OpenProcessToken"]) && has_any(&funcs, &["LookupPrivilegeValueA", "LookupPrivilegeValueW"]) && !signed {
        add(5, "demande des privilèges élevés (débogage, arrêt du système...)".into());
    }

    // Métadonnées.
    if pe.number_of_version_infos() == 0 && pe.version_info.is_empty() {
        add(5, "aucune information de version (nom du produit, éditeur)".into());
    }
    let ts = pe.timestamp() as u64;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if ts > now + 86400 * 2 && ts < 0xF000_0000 && now > 0 {
        add(5, "date de compilation dans le futur (falsifiée)".into());
    }
    if let Some(ov) = pe.overlay.as_ref() {
        if !signed && ov.size() > 0 && (ov.size() as f64) > data.len() as f64 * 0.6 && data.len() > 512 * 1024 {
            add(5, "données cachées ajoutées en fin de fichier (plus de 60 % du fichier)".into());
        }
    }

    for r in name_reasons(name) {
        add(r.points, r.text);
    }
    let loc = location.to_lowercase();
    if !signed && (loc.contains("\\appdata\\local\\temp") || loc.ends_with("\\temp") || loc.contains("\\appdata\\roaming") && loc.matches('\\').count() <= 5) {
        add(5, "placé dans un dossier temporaire ou caché de l'utilisateur".into());
    }

    let total: i32 = reasons.iter().map(|r| r.points).sum();
    let score = total.clamp(0, 100) as u32;
    reasons.sort_by_key(|r| std::cmp::Reverse(r.points));
    Some(RiskReport {
        score,
        level: level_of(score),
        reasons,
        signed,
        signer,
        sections: n_sections,
        imports: n_imports,
        sha256: crate::sha256_hex(data),
        ml,
    })
}

/// Construit un petit exécutable PE 32 bits : une section de code (RWX)
/// contenant `body`, et éventuellement une section `.idata` avec les
/// fonctions importées `imports` (bibliothèque, fonctions). Sert aux
/// contrôles du banc d'évaluation et aux tests : le code n'est jamais exécuté.
pub fn synthetic_pe(section_name: &[u8; 8], body: &[u8], imports: &[(&str, &[&str])]) -> Vec<u8> {
    let align = |v: usize, a: usize| v.div_ceil(a) * a;
    let size_raw = align(body.len().max(1), 0x200);
    let idata_rva = 0x1000 + align(size_raw, 0x1000);
    // Table d'import.
    let mut idata: Vec<u8> = Vec::new();
    if !imports.is_empty() {
        let desc_len = (imports.len() + 1) * 20;
        idata.resize(desc_len, 0);
        for (i, (dll, funcs)) in imports.iter().enumerate() {
            let ilt = idata.len();
            idata.resize(ilt + (funcs.len() + 1) * 4, 0);
            let iat = idata.len();
            idata.resize(iat + (funcs.len() + 1) * 4, 0);
            let name = idata.len();
            idata.extend_from_slice(dll.as_bytes());
            idata.push(0);
            if idata.len() % 2 == 1 {
                idata.push(0);
            }
            for (k, f) in funcs.iter().enumerate() {
                let hn = idata.len();
                idata.extend_from_slice(&[0, 0]);
                idata.extend_from_slice(f.as_bytes());
                idata.push(0);
                if idata.len() % 2 == 1 {
                    idata.push(0);
                }
                let rva = ((idata_rva + hn) as u32).to_le_bytes();
                idata[ilt + k * 4..ilt + k * 4 + 4].copy_from_slice(&rva);
                idata[iat + k * 4..iat + k * 4 + 4].copy_from_slice(&rva);
            }
            let d = i * 20;
            idata[d..d + 4].copy_from_slice(&((idata_rva + ilt) as u32).to_le_bytes());
            idata[d + 12..d + 16].copy_from_slice(&((idata_rva + name) as u32).to_le_bytes());
            idata[d + 16..d + 20].copy_from_slice(&((idata_rva + iat) as u32).to_le_bytes());
        }
    }
    let n_sections: u16 = if idata.is_empty() { 1 } else { 2 };
    let idata_raw = align(idata.len().max(1), 0x200);
    let image_size = if idata.is_empty() { idata_rva } else { idata_rva + align(idata.len(), 0x1000) };

    let mut f = vec![0u8; 0x400];
    f[0] = b'M';
    f[1] = b'Z';
    f[0x3c] = 0x80;
    let pe = 0x80;
    f[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    f[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
    f[coff + 2..coff + 4].copy_from_slice(&n_sections.to_le_bytes());
    f[coff + 16..coff + 18].copy_from_slice(&0xe0u16.to_le_bytes()); // taille en-tête optionnel
    f[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes());
    let opt = coff + 20;
    f[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    f[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry
    f[opt + 28..opt + 32].copy_from_slice(&0x400000u32.to_le_bytes());
    f[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    f[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    f[opt + 40..opt + 42].copy_from_slice(&5u16.to_le_bytes());
    f[opt + 48..opt + 50].copy_from_slice(&5u16.to_le_bytes());
    f[opt + 56..opt + 60].copy_from_slice(&(image_size.max(0x2000) as u32).to_le_bytes());
    f[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    f[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
    f[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    if !idata.is_empty() {
        // Répertoire 1 : imports.
        f[opt + 104..opt + 108].copy_from_slice(&(idata_rva as u32).to_le_bytes());
        f[opt + 108..opt + 112].copy_from_slice(&(((imports.len() + 1) * 20) as u32).to_le_bytes());
    }
    let sec = opt + 0xe0;
    f[sec..sec + 8].copy_from_slice(section_name);
    f[sec + 8..sec + 12].copy_from_slice(&(size_raw as u32).to_le_bytes());
    f[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    f[sec + 16..sec + 20].copy_from_slice(&(size_raw as u32).to_le_bytes());
    f[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    f[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes()); // code + RWX
    if !idata.is_empty() {
        let s2 = sec + 40;
        f[s2..s2 + 8].copy_from_slice(b".idata\0\0");
        f[s2 + 8..s2 + 12].copy_from_slice(&(idata.len() as u32).to_le_bytes());
        f[s2 + 12..s2 + 16].copy_from_slice(&(idata_rva as u32).to_le_bytes());
        f[s2 + 16..s2 + 20].copy_from_slice(&(idata_raw as u32).to_le_bytes());
        f[s2 + 20..s2 + 24].copy_from_slice(&((0x400 + size_raw) as u32).to_le_bytes());
        f[s2 + 36..s2 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes()); // données RW
    }
    let mut b = body.to_vec();
    b.resize(size_raw, 0);
    f.extend(b);
    if !idata.is_empty() {
        idata.resize(idata_raw, 0);
        f.extend(idata);
    }
    f
}

/// « CN=Microsoft Corporation, O=... » -> « Microsoft Corporation ».
fn short_subject(s: &str) -> String {
    for part in s.split(['/', ',']) {
        let p = part.trim();
        if let Some(cn) = p.strip_prefix("CN=") {
            return cn.to_string();
        }
    }
    for part in s.split(['/', ',']) {
        if let Some(o) = part.trim().strip_prefix("O=") {
            return o.to_string();
        }
    }
    s.to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Petit PE 32 bits construit à la main : 1 section exécutable,
    /// pas d'import, pas de signature.
    pub fn tiny_pe(section_name: &[u8; 8], body: &[u8]) -> Vec<u8> {
        synthetic_pe(section_name, body, &[])
    }

    #[test]
    fn not_pe_is_none() {
        assert!(assess_bytes("a.txt", "C:\\x", b"hello").is_none());
    }

    #[test]
    fn packed_unsigned_tricky_name_scores_high() {
        // Contenu pseudo-aléatoire = code chiffré.
        let mut x: u32 = 12345;
        let body: Vec<u8> = (0..16384).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        let pe = tiny_pe(b"UPX1\0\0\0\0", &body);
        let r = assess_bytes("facture.pdf.exe", "C:\\Users\\a\\AppData\\Local\\Temp", &pe).expect("PE reconnu");
        assert!(r.score >= HIGH, "{r:?}");
        assert_eq!(r.level, "eleve");
        assert!(!r.signed);
        assert!(r.reasons.iter().any(|x| x.text.contains("double extension")));
        assert!(r.reasons.iter().any(|x| x.text.contains("packer")));
    }

    #[test]
    fn plain_small_program_is_lower() {
        let body = vec![0x90u8; 8192];
        let pe = tiny_pe(b".text\0\0\0", &body);
        let r = assess_bytes("outil.exe", "C:\\Program Files\\Outil", &pe).unwrap();
        assert!(r.score < HIGH, "{r:?}");
    }

    #[test]
    fn synthetic_imports_are_parsed() {
        let pe = synthetic_pe(b".text\0\0\0", &[0x90; 4096], &[("kernel32.dll", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])]);
        let r = assess_bytes("x.exe", "C:\\x", &pe).unwrap();
        assert_eq!(r.imports, 3, "{r:?}");
        assert!(r.reasons.iter().any(|x| x.text.contains("injecter")), "{r:?}");
    }

    #[test]
    fn names() {
        assert!(name_reasons("photo\u{202E}gpj.exe").iter().any(|r| r.points >= 40));
        assert!(name_reasons("CV.docx.scr").iter().map(|r| r.points).sum::<i32>() >= 40);
        assert!(name_reasons("setup.exe").is_empty());
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[0u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}

/// Tests d'intrusion : exécutables mal formés exprès (en-têtes PE piégés)
/// analysés par le score de risque, qui tourne dans le service SYSTEM.
#[cfg(test)]
mod fuzz {
    use super::*;

    #[test]
    fn malformed_pe_never_crash() {
        let base = tests::tiny_pe(b".text\0\0\0", b"\x90\x90\xc3");
        assert!(looks_like_pe(&base));
        let mut x: u64 = 0x0123_4567_89ab_cdef;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..3_000 {
            let mut d = base.clone();
            for _ in 0..1 + next() % 6 {
                let i = (next() as usize) % d.len();
                d[i] = match next() % 3 {
                    0 => 0xff,
                    1 => 0,
                    _ => next() as u8,
                };
            }
            if next() % 5 == 0 {
                let cut = (next() as usize) % d.len();
                d.truncate(cut.max(2));
            }
            let _ = assess_bytes("programme.exe", r"C:\Users\x\Downloads", &d);
        }
    }
}

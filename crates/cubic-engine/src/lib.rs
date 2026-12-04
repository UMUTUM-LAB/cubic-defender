//! Moteur d'analyse de CUBIC DEFENDER.
//!
//! - [`Engine`] compile les règles YARA-X (intégrées + éventuellement un dossier
//!   de règles supplémentaires) et analyse fichiers, dossiers ou octets en mémoire.
//! - [`quarantine`] isole les fichiers détectés dans un coffre où ils ne peuvent
//!   plus être exécutés, et permet de les restaurer.

pub mod quarantine;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use walkdir::WalkDir;

/// Règles livrées dans l'exécutable (compilées dans le binaire).
const BUILTIN_RULES: &str = include_str!("../rules/builtin.yar");

/// Taille maximale analysée par défaut (100 Mo). Les fichiers plus gros sont ignorés.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("erreur de compilation des règles ({origin}) : {message}")]
    Compile { origin: String, message: String },
    #[error("erreur d'entrée/sortie sur {path} : {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("erreur d'analyse : {0}")]
    Scan(String),
}

/// Une règle qui a reconnu le contenu analysé.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Detection {
    /// Nom de la règle (ex. `EICAR_Test_File`).
    pub rule: String,
    /// Espace de noms : `builtin` ou le nom du fichier de règles externe.
    pub namespace: String,
    /// Champ `description` de la règle s'il existe.
    pub description: Option<String>,
}

/// Résultat de l'analyse d'un fichier.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub detections: Vec<Detection>,
}

impl FileReport {
    pub fn is_infected(&self) -> bool {
        !self.detections.is_empty()
    }
}

/// Ce qui peut arriver à chaque élément rencontré pendant une analyse.
#[derive(Debug)]
pub enum ScanEvent {
    /// Fichier analysé (sain ou infecté).
    Scanned(FileReport),
    /// Fichier ignoré volontairement (trop gros, pas un fichier normal...).
    Skipped { path: PathBuf, reason: String },
    /// Fichier illisible (droits insuffisants, verrouillé...).
    Error { path: PathBuf, error: String },
}

/// Moteur d'analyse : contient les règles compilées.
pub struct Engine {
    rules: yara_x::Rules,
    rule_count: usize,
    max_file_size: u64,
}

impl Engine {
    /// Crée un moteur avec uniquement les règles intégrées.
    pub fn new() -> Result<Self, EngineError> {
        Self::with_extra_rules(None)
    }

    /// Crée un moteur avec les règles intégrées + tous les fichiers `.yar`/`.yara`
    /// trouvés dans `extra_dir` (chaque fichier a son propre espace de noms).
    pub fn with_extra_rules(extra_dir: Option<&Path>) -> Result<Self, EngineError> {
        let mut compiler = yara_x::Compiler::new();
        compiler.new_namespace("builtin");
        compiler
            .add_source(BUILTIN_RULES)
            .map_err(|e| EngineError::Compile {
                origin: "règles intégrées".into(),
                message: e.to_string(),
            })?;

        if let Some(dir) = extra_dir {
            let mut files: Vec<PathBuf> = WalkDir::new(dir)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).as_deref(),
                        Some("yar") | Some("yara")
                    )
                })
                .collect();
            files.sort();
            for file in files {
                let src = fs::read_to_string(&file).map_err(|source| EngineError::Io {
                    path: file.clone(),
                    source,
                })?;
                let ns = file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extra")
                    .to_string();
                compiler.new_namespace(&ns);
                compiler
                    .add_source(yara_x::SourceCode::from(src.as_str()).with_origin(file.display().to_string()))
                    .map_err(|e| EngineError::Compile {
                        origin: file.display().to_string(),
                        message: e.to_string(),
                    })?;
            }
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules,
            rule_count,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
        })
    }

    /// Change la taille maximale des fichiers analysés.
    pub fn set_max_file_size(&mut self, bytes: u64) {
        self.max_file_size = bytes;
    }

    /// Nombre de règles chargées.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Analyse un contenu en mémoire et renvoie les règles qui l'ont reconnu.
    pub fn scan_bytes(&self, data: &[u8]) -> Result<Vec<Detection>, EngineError> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let results = scanner
            .scan(data)
            .map_err(|e| EngineError::Scan(e.to_string()))?;
        Ok(results
            .matching_rules()
            .map(|r| Detection {
                rule: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                description: r.metadata().find_map(|(k, v)| match (k, v) {
                    ("description", yara_x::MetaValue::String(s)) => Some(s.to_string()),
                    _ => None,
                }),
            })
            .collect())
    }

    /// Analyse un seul fichier.
    pub fn scan_file(&self, path: &Path) -> ScanEvent {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => return ScanEvent::Error { path: path.into(), error: e.to_string() },
        };
        if !meta.is_file() {
            return ScanEvent::Skipped { path: path.into(), reason: "pas un fichier normal".into() };
        }
        if meta.len() > self.max_file_size {
            return ScanEvent::Skipped {
                path: path.into(),
                reason: format!("trop gros ({} octets)", meta.len()),
            };
        }
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(e) => return ScanEvent::Error { path: path.into(), error: e.to_string() },
        };
        match self.scan_bytes(&data) {
            Ok(detections) => ScanEvent::Scanned(FileReport {
                path: path.into(),
                size: data.len() as u64,
                sha256: sha256_hex(&data),
                detections,
            }),
            Err(e) => ScanEvent::Error { path: path.into(), error: e.to_string() },
        }
    }

    /// Analyse un fichier ou un dossier (récursivement, sans suivre les liens
    /// symboliques) et appelle `on_event` pour chaque élément.
    pub fn scan_path(&self, root: &Path, on_event: impl FnMut(ScanEvent)) {
        self.scan_path_cancellable(root, &AtomicBool::new(false), on_event)
    }

    /// Comme [`Engine::scan_path`], mais s'arrête dès que `cancel` passe à `true`.
    pub fn scan_path_cancellable(&self, root: &Path, cancel: &AtomicBool, mut on_event: impl FnMut(ScanEvent)) {
        for entry in WalkDir::new(root).follow_links(false) {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            match entry {
                Ok(e) if e.file_type().is_dir() => {}
                Ok(e) => on_event(self.scan_file(e.path())),
                Err(err) => on_event(ScanEvent::Error {
                    path: err.path().map(Path::to_path_buf).unwrap_or_else(|| root.into()),
                    error: err.to_string(),
                }),
            }
        }
    }
}

/// Empreinte SHA-256 en hexadécimal.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Construit le fichier de test EICAR en mémoire, à partir de deux moitiés,
    /// pour que le code source ne contienne jamais la chaîne complète.
    pub fn eicar() -> Vec<u8> {
        let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
        let b = "ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{a}{b}").into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::eicar;
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let engine = Engine::new().unwrap();
        assert!(engine.rule_count() >= 1);
    }

    #[test]
    fn detects_eicar_in_memory() {
        let engine = Engine::new().unwrap();
        let d = engine.scan_bytes(&eicar()).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].rule, "EICAR_Test_File");
        assert_eq!(d[0].namespace, "builtin");
    }

    #[test]
    fn clean_data_is_clean() {
        let engine = Engine::new().unwrap();
        assert!(engine.scan_bytes(b"bonjour le monde").unwrap().is_empty());
        assert!(engine.scan_bytes(b"").unwrap().is_empty());
    }

    #[test]
    fn eicar_inside_big_file_is_not_flagged() {
        // Le standard EICAR exige que la chaîne soit au début d'un petit fichier.
        let engine = Engine::new().unwrap();
        let mut data = vec![b'A'; 10];
        data.extend(eicar());
        assert!(engine.scan_bytes(&data).unwrap().is_empty());
    }

    #[test]
    fn extra_rules_are_loaded() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("perso.yar"),
            r#"rule Marqueur { meta: description = "test" strings: $a = "CUBIC-MARQUEUR-TEST" condition: $a }"#,
        )
        .unwrap();
        let engine = Engine::with_extra_rules(Some(dir.path())).unwrap();
        let d = engine.scan_bytes(b"xx CUBIC-MARQUEUR-TEST xx").unwrap();
        assert_eq!(d[0].rule, "Marqueur");
        assert_eq!(d[0].namespace, "perso");
        assert_eq!(d[0].description.as_deref(), Some("test"));
    }

    #[test]
    fn bad_extra_rule_reports_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("casse.yar"), "rule {").unwrap();
        assert!(matches!(
            Engine::with_extra_rules(Some(dir.path())),
            Err(EngineError::Compile { .. })
        ));
    }

    #[test]
    fn scans_directory_and_skips_big_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sous")).unwrap();
        fs::write(dir.path().join("a.txt"), b"sain").unwrap();
        fs::write(dir.path().join("sous").join("b.bin"), vec![0u8; 2048]).unwrap();
        let mut engine = Engine::new().unwrap();
        engine.set_max_file_size(1024);
        let (mut scanned, mut skipped) = (0, 0);
        engine.scan_path(dir.path(), |ev| match ev {
            ScanEvent::Scanned(r) => {
                assert!(!r.is_infected());
                scanned += 1
            }
            ScanEvent::Skipped { .. } => skipped += 1,
            ScanEvent::Error { path, error } => panic!("{path:?}: {error}"),
        });
        assert_eq!((scanned, skipped), (1, 1));
    }
}

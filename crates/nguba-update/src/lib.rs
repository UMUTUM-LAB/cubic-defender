//! Mise à jour des règles : télécharge le paquet signé, vérifie la signature,
//! vérifie qu'il compile, puis l'installe dans `%ProgramData%\Nguba\rules`.

pub mod app;
pub mod sources;

use nguba_engine::bundle::{self, RuleBundle, RuleFile, BUNDLE_FILE, SIG_FILE};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// Adresse par défaut des mises à jour (dossier contenant `rules-bundle.json`
/// et `rules-bundle.json.sig`). Modifiable dans `config.json` (`update_url`).
pub const DEFAULT_UPDATE_URL: &str =
    "https://raw.githubusercontent.com/UMUTUM-LAB/cubic-defender-updates/main/";

const MAX_SIZE: u64 = 96 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Les règles installées sont déjà les plus récentes.
    UpToDate { version: u64 },
    /// Nouvelles règles installées.
    Installed { from: u64, to: u64 },
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::UpToDate { version } => write!(f, "Règles à jour (version {version})."),
            Outcome::Installed { from, to } => write!(f, "Nouvelles règles installées : version {from} -> {to}."),
        }
    }
}

pub(crate) fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .timeout(Duration::from_secs(600))
        .build();
    let resp = agent.get(url).call().map_err(|e| format!("téléchargement de {url} impossible : {e}"))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_SIZE)
        .read_to_end(&mut buf)
        .map_err(|e| format!("lecture de {url} : {e}"))?;
    Ok(buf)
}

/// Vérifie la présence d'un paquet plus récent et l'installe.
pub fn check_and_install(base_url: &str, data_dir: &Path) -> Result<Outcome, String> {
    let base = if base_url.ends_with('/') { base_url.to_string() } else { format!("{base_url}/") };
    let sig = String::from_utf8(fetch(&format!("{base}{SIG_FILE}"))?).map_err(|_| "signature illisible".to_string())?;
    let bytes = fetch(&format!("{base}{BUNDLE_FILE}"))?;
    install_if_newer(&bytes, &sig, data_dir)
}

/// Partie hors réseau de la mise à jour (testable).
pub fn install_if_newer(bytes: &[u8], sig: &str, data_dir: &Path) -> Result<Outcome, String> {
    let remote = bundle::verify(bytes, sig).map_err(|e| e.to_string())?;
    let current = bundle::best(data_dir).version;
    if remote.version <= current {
        return Ok(Outcome::UpToDate { version: current });
    }
    bundle::install(data_dir, bytes, sig).map_err(|e| e.to_string())?;
    Ok(Outcome::Installed { from: current, to: remote.version })
}

/// Construit un paquet à partir d'un dossier `rules/` (même logique que les
/// règles intégrées à la compilation).
pub fn build_bundle(rules_root: &Path) -> Result<RuleBundle, String> {
    let version: u64 = std::fs::read_to_string(rules_root.join("VERSION"))
        .map_err(|e| format!("VERSION : {e}"))?
        .trim()
        .parse()
        .map_err(|_| "VERSION doit être un nombre".to_string())?;
    let mut paths: Vec<_> = walkdir::WalkDir::new(rules_root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| matches!(e.path().extension().and_then(|x| x.to_str()), Some("yar" | "yara")))
        .map(|e| e.into_path())
        .collect();
    paths.sort();
    let files = paths
        .iter()
        .map(|p| {
            Ok(RuleFile {
                path: p.strip_prefix(rules_root).unwrap().to_string_lossy().replace('\\', "/"),
                source: std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let b = RuleBundle { format: 1, version, files };
    nguba_engine::Engine::from_bundle(&b, None).map_err(|e| e.to_string())?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_rules_build_into_a_valid_bundle() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let b = build_bundle(&root).unwrap();
        assert_eq!(b.version, RuleBundle::embedded().version);
        assert_eq!(b.files.len(), RuleBundle::embedded().files.len());
    }

    #[test]
    fn unsigned_update_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = br#"{"format":1,"version":9999999999,"files":[]}"#;
        let fake_sig = "00".repeat(64);
        assert!(install_if_newer(bytes, &fake_sig, dir.path()).is_err());
    }
}

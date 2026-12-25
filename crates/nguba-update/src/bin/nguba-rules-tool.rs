//! Outil de publication des règles (utilisé par la CI, pas par les utilisateurs).
//!
//!   nguba-rules-tool build <dossier rules> <dossier sortie>
//!       -> écrit rules-bundle.json, et rules-bundle.json.sig si la variable
//!          d'environnement RULES_SIGNING_KEY (clé privée, 64 caractères hex)
//!          est définie.
//!   nguba-rules-tool sign <fichier>    -> écrit <fichier>.sig (RULES_SIGNING_KEY
//!          obligatoire) : listes de l'application Android
//!   nguba-rules-tool verify <dossier>   -> vérifie un paquet signé
//!   nguba-rules-tool app-manifest <version> <dossier des exe> <sortie> [nouveauté...]
//!       -> copie les programmes dans <sortie>/app/<version>/ et écrit
//!          <sortie>/nguba-latest.json + .sig (RULES_SIGNING_KEY obligatoire)
//!   nguba-rules-tool check-exe <dossier des exe>
//!       -> refuse un programme qui a besoin d'un fichier absent de Windows

use ed25519_dalek::{Signer, SigningKey};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("build") if args.len() == 4 => build(PathBuf::from(&args[2]), PathBuf::from(&args[3])),
        Some("sign") if args.len() == 3 => sign_file(&args[2]),
        Some("verify") if args.len() == 3 => verify(PathBuf::from(&args[2])),
        Some("app-manifest") if args.len() >= 5 => app_manifest(&args[2], PathBuf::from(&args[3]), PathBuf::from(&args[4]), args[5..].to_vec()),
        Some("check-exe") if args.len() == 3 => check_exe(PathBuf::from(&args[2])),
        _ => Err("usage : nguba-rules-tool build <rules> <sortie> | sign <fichier> | verify <dossier> | app-manifest <version> <exe> <sortie> [notes] | check-exe <exe>".into()),
    };
    if let Err(e) = result {
        eprintln!("Erreur : {e}");
        std::process::exit(1);
    }
}

fn build(rules: PathBuf, out: PathBuf) -> Result<(), String> {
    let bundle = nguba_update::build_bundle(&rules)?;
    let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    std::fs::write(out.join(nguba_engine::bundle::BUNDLE_FILE), &bytes).map_err(|e| e.to_string())?;
    println!("Paquet version {} : {} fichiers, {} octets", bundle.version, bundle.files.len(), bytes.len());
    match std::env::var("RULES_SIGNING_KEY") {
        Ok(k) if !k.trim().is_empty() => {
            let raw: [u8; 32] = hex::decode(k.trim())
                .map_err(|_| "RULES_SIGNING_KEY : hexadécimal invalide")?
                .try_into()
                .map_err(|_| "RULES_SIGNING_KEY : 32 octets attendus")?;
            let key = SigningKey::from_bytes(&raw);
            let expected = nguba_engine::bundle::PUBLIC_KEY_HEX;
            if hex::encode(key.verifying_key().to_bytes()) != expected {
                return Err("RULES_SIGNING_KEY ne correspond pas à la clé publique du logiciel".into());
            }
            let sig = hex::encode(key.sign(&bytes).to_bytes());
            std::fs::write(out.join(nguba_engine::bundle::SIG_FILE), &sig).map_err(|e| e.to_string())?;
            nguba_engine::bundle::verify(&bytes, &sig).map_err(|e| e.to_string())?;
            println!("Paquet signé et vérifié.");
        }
        _ => println!("RULES_SIGNING_KEY absente : paquet NON signé."),
    }
    Ok(())
}

fn verify(dir: PathBuf) -> Result<(), String> {
    let bytes = std::fs::read(dir.join(nguba_engine::bundle::BUNDLE_FILE)).map_err(|e| e.to_string())?;
    let sig = std::fs::read_to_string(dir.join(nguba_engine::bundle::SIG_FILE)).map_err(|e| e.to_string())?;
    let b = nguba_engine::bundle::verify(&bytes, &sig).map_err(|e| e.to_string())?;
    println!("Signature valide, version {}, {} fichiers.", b.version, b.files.len());
    Ok(())
}

fn signing_key() -> Result<SigningKey, String> {
    let k = std::env::var("RULES_SIGNING_KEY").map_err(|_| "RULES_SIGNING_KEY absente")?;
    let raw: [u8; 32] = hex::decode(k.trim())
        .map_err(|_| "RULES_SIGNING_KEY : hexadécimal invalide")?
        .try_into()
        .map_err(|_| "RULES_SIGNING_KEY : 32 octets attendus")?;
    let key = SigningKey::from_bytes(&raw);
    if hex::encode(key.verifying_key().to_bytes()) != nguba_engine::bundle::PUBLIC_KEY_HEX {
        return Err("RULES_SIGNING_KEY ne correspond pas à la clé publique du logiciel".into());
    }
    Ok(key)
}

fn check_exe(dir: PathBuf) -> Result<(), String> {
    use nguba_update::app;
    for name in app::ALLOWED {
        let bytes = std::fs::read(dir.join(name)).map_err(|e| format!("{name} : {e}"))?;
        app::check_standalone(name, &bytes)?;
        println!("{name} : autonome.");
    }
    Ok(())
}

fn app_manifest(version: &str, exe_dir: PathBuf, out: PathBuf, notes: Vec<String>) -> Result<(), String> {
    use nguba_update::app::{self, AppFile, AppRelease};
    let key = signing_key()?;
    let rel_dir = format!("app/{version}");
    std::fs::create_dir_all(out.join(&rel_dir)).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    for name in app::ALLOWED {
        let bytes = std::fs::read(exe_dir.join(name)).map_err(|e| format!("{name} : {e}"))?;
        app::check_standalone(name, &bytes)?;
        std::fs::write(out.join(&rel_dir).join(name), &bytes).map_err(|e| e.to_string())?;
        files.push(AppFile { name: name.to_string(), url: format!("{rel_dir}/{name}"), sha256: app::sha256_hex(&bytes), size: bytes.len() as u64 });
    }
    let today = {
        let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) / 86400;
        // Date civile (algorithme de H. Hinnant).
        let z = d as i64 + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        format!("{:04}-{:02}-{:02}", yoe + era * 400 + i64::from(m <= 2), m, day)
    };
    let r = AppRelease { version: version.to_string(), date: today, notes, files };
    let bytes = serde_json::to_vec_pretty(&r).map_err(|e| e.to_string())?;
    let sig = hex::encode(key.sign(&bytes).to_bytes());
    app::parse_manifest(&bytes, &sig, nguba_engine::bundle::PUBLIC_KEY_HEX)?;
    std::fs::write(out.join(app::MANIFEST), &bytes).map_err(|e| e.to_string())?;
    std::fs::write(out.join(app::MANIFEST_SIG), &sig).map_err(|e| e.to_string())?;
    println!("Version {version} prête et signée : {} programme(s).", r.files.len());
    Ok(())
}

fn sign_file(path: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let sig = hex::encode(signing_key()?.sign(&bytes).to_bytes());
    nguba_engine::bundle::verify_detached_with(&bytes, &sig, nguba_engine::bundle::PUBLIC_KEY_HEX).map_err(|e| e.to_string())?;
    std::fs::write(format!("{path}.sig"), sig).map_err(|e| e.to_string())?;
    println!("{path} signé et vérifié.");
    Ok(())
}

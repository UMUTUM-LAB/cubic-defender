//! Outil de publication des règles (utilisé par la CI, pas par les utilisateurs).
//!
//!   cubic-rules-tool build <dossier rules> <dossier sortie>
//!       -> écrit rules-bundle.json, et rules-bundle.json.sig si la variable
//!          d'environnement RULES_SIGNING_KEY (clé privée, 64 caractères hex)
//!          est définie.
//!   cubic-rules-tool verify <dossier>   -> vérifie un paquet signé

use ed25519_dalek::{Signer, SigningKey};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("build") if args.len() == 4 => build(PathBuf::from(&args[2]), PathBuf::from(&args[3])),
        Some("verify") if args.len() == 3 => verify(PathBuf::from(&args[2])),
        _ => Err("usage : cubic-rules-tool build <rules> <sortie> | verify <dossier>".into()),
    };
    if let Err(e) = result {
        eprintln!("Erreur : {e}");
        std::process::exit(1);
    }
}

fn build(rules: PathBuf, out: PathBuf) -> Result<(), String> {
    let bundle = cubic_update::build_bundle(&rules)?;
    let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    std::fs::write(out.join(cubic_engine::bundle::BUNDLE_FILE), &bytes).map_err(|e| e.to_string())?;
    println!("Paquet version {} : {} fichiers, {} octets", bundle.version, bundle.files.len(), bytes.len());
    match std::env::var("RULES_SIGNING_KEY") {
        Ok(k) if !k.trim().is_empty() => {
            let raw: [u8; 32] = hex::decode(k.trim())
                .map_err(|_| "RULES_SIGNING_KEY : hexadécimal invalide")?
                .try_into()
                .map_err(|_| "RULES_SIGNING_KEY : 32 octets attendus")?;
            let key = SigningKey::from_bytes(&raw);
            let expected = cubic_engine::bundle::PUBLIC_KEY_HEX;
            if hex::encode(key.verifying_key().to_bytes()) != expected {
                return Err("RULES_SIGNING_KEY ne correspond pas à la clé publique du logiciel".into());
            }
            let sig = hex::encode(key.sign(&bytes).to_bytes());
            std::fs::write(out.join(cubic_engine::bundle::SIG_FILE), &sig).map_err(|e| e.to_string())?;
            cubic_engine::bundle::verify(&bytes, &sig).map_err(|e| e.to_string())?;
            println!("Paquet signé et vérifié.");
        }
        _ => println!("RULES_SIGNING_KEY absente : paquet NON signé."),
    }
    Ok(())
}

fn verify(dir: PathBuf) -> Result<(), String> {
    let bytes = std::fs::read(dir.join(cubic_engine::bundle::BUNDLE_FILE)).map_err(|e| e.to_string())?;
    let sig = std::fs::read_to_string(dir.join(cubic_engine::bundle::SIG_FILE)).map_err(|e| e.to_string())?;
    let b = cubic_engine::bundle::verify(&bytes, &sig).map_err(|e| e.to_string())?;
    println!("Signature valide, version {}, {} fichiers.", b.version, b.files.len());
    Ok(())
}

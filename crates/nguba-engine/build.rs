//! Rassemble tous les fichiers de `rules/` (à la racine du dépôt) dans un
//! paquet JSON intégré à l'exécutable : ce sont les règles « de base ».

use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    println!("cargo:rerun-if-changed={}", root.display());
    let version: u64 = std::fs::read_to_string(root.join("VERSION"))
        .expect("rules/VERSION manquant")
        .trim()
        .parse()
        .expect("rules/VERSION doit être un nombre");

    let mut files: Vec<_> = walkdir::WalkDir::new(&root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| matches!(e.path().extension().and_then(|x| x.to_str()), Some("yar" | "yara")))
        .map(|e| e.into_path())
        .collect();
    files.sort();

    let entries: Vec<serde_json::Value> = files
        .iter()
        .map(|p| {
            println!("cargo:rerun-if-changed={}", p.display());
            let rel = p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            serde_json::json!({ "path": rel, "source": std::fs::read_to_string(p).unwrap() })
        })
        .collect();
    let bundle = serde_json::json!({ "format": 1, "version": version, "files": entries });
    let out = Path::new(&std::env::var("OUT_DIR").unwrap()).join("embedded_rules.json.gz");
    // Compressé : en clair, ces textes feraient passer nos propres programmes pour les
    // logiciels malveillants qu'ils décrivent.
    let mut gz = flate2::write::GzEncoder::new(std::fs::File::create(out).unwrap(), flate2::Compression::best());
    serde_json::to_writer(&mut gz, &bundle).unwrap();
    gz.finish().unwrap();
}

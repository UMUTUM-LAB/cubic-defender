//! Outil d'entraînement (hors programme livré).
//!
//! `nguba-ml-tool vectorize <sortie> <fichier.jsonl>...` : lit les
//! caractéristiques EMBER2024 (lignes JSON, éventuellement depuis l'entrée
//! standard avec `-`) et écrit `<sortie>.x` (f32, DIM par ligne),
//! `<sortie>.y` (i8 : 1 malveillant, 0 sain) et `<sortie>.meta.jsonl`.
//! Seules les lignes de fichiers PE étiquetées 0 ou 1 sont gardées.
//!
//! `nguba-ml-tool extract <fichier>...` : caractéristiques brutes calculées
//! en Rust, en JSON (pour comparer avec `thrember`).
//!
//! `nguba-ml-tool vector <fichier>` : vecteur calculé directement.
//!
//! `nguba-ml-tool score <modele.txt> <meta.json> <dossier ou fichier>...` :
//! probabilité pour chaque fichier PE (TSV).

use nguba_ml::{raw::RawFeatures, vector};
use std::io::{BufRead, BufReader, BufWriter, Write};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("vectorize") => {
            // Option `--every N` : ne garder qu'une ligne utile sur N.
            let (every, rest) = if args.get(3).map(|s| s.as_str()) == Some("--every") { (args[4].parse().expect("N"), &args[5..]) } else { (1u64, &args[3..]) };
            vectorize(&args[2], every, rest)
        }
        Some("extract") => {
            for p in &args[2..] {
                let data = std::fs::read(p).expect("lecture");
                let r = RawFeatures::from_bytes(&data);
                println!("{}", serde_json::to_string(&r.map(|r| debug_json(&r))).unwrap());
            }
        }
        Some("vector") => {
            let data = std::fs::read(&args[2]).expect("lecture");
            let r = RawFeatures::from_bytes(&data).expect("vide");
            println!("{}", serde_json::to_string(&vector::vectorize(&r)).unwrap());
        }
        Some("vector-json") => {
            // Vecteur à partir d'une ligne JSON d'EMBER (entrée standard).
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let r: RawFeatures = serde_json::from_str(&line.unwrap()).expect("json");
                println!("{}", serde_json::to_string(&vector::vectorize(&r)).unwrap());
            }
        }
        Some("score") => score(&args[2], &args[3], &args[4..]),
        Some("score-x") => {
            // Probabilités pour les N premières lignes d'un fichier .x (contrôle).
            let g = nguba_ml::gbdt::Gbdt::parse(&std::fs::read_to_string(&args[2]).unwrap()).expect("modèle");
            let bytes = std::fs::read(&args[3]).unwrap();
            let n: usize = args[4].parse().unwrap();
            for row in bytes.chunks(vector::DIM * 4).take(n) {
                let v: Vec<f32> = row.chunks(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
                println!("{:.9}", g.predict(&v));
            }
        }
        Some("ember18") => {
            // Vecteurs EMBER v2 / SOREL-20M (2381 float32 par fichier, à la suite).
            use std::io::Write;
            let mut out = std::fs::OpenOptions::new().create(true).append(true).open(&args[2]).unwrap();
            for p in &args[3..] {
                let d = std::fs::read(p).unwrap();
                for x in nguba_ml::ember18::vector(&d) {
                    out.write_all(&x.to_le_bytes()).unwrap();
                }
            }
        }
        _ => {
            eprintln!("usage : nguba-ml-tool vectorize|extract|vector|vector-json|score|ember18 ...");
            std::process::exit(2);
        }
    }
}

fn debug_json(r: &RawFeatures) -> serde_json::Value {
    // Vecteur + quelques champs lisibles, pour les comparaisons.
    serde_json::json!({
        "is_pe": r.is_pe(),
        "imports": r.imports,
        "exports": r.exports,
        "rich": r.richheader,
        "entry": r.section.0.as_ref().map(|s| s.entry.clone()),
        "sections": r.section.0.as_ref().map(|s| s.sections.iter().map(|x| serde_json::json!([x.name, x.size, x.entropy, x.vsize, x.props])).collect::<Vec<_>>()),
        "overlay": r.section.0.as_ref().map(|s| serde_json::json!([s.overlay.size, s.overlay.entropy])),
        "strings": [r.strings.numstrings, r.strings.avlength, r.strings.entropy],
        "string_counts": r.strings.string_counts,
        "vector": vector::vectorize(r),
    })
}

fn vectorize(out: &str, every: u64, inputs: &[String]) {
    let mut seen = 0u64;
    let mut xw = BufWriter::new(std::fs::File::create(format!("{out}.x")).unwrap());
    let mut yw = BufWriter::new(std::fs::File::create(format!("{out}.y")).unwrap());
    let mut mw = BufWriter::new(std::fs::File::create(format!("{out}.meta.jsonl")).unwrap());
    let (mut kept, mut skipped, mut bad) = (0u64, 0u64, 0u64);
    #[derive(serde::Deserialize)]
    struct Label {
        label: Option<i64>,
        #[serde(default)]
        file_type: String,
        #[serde(default)]
        sha256: String,
        #[serde(default)]
        family: Option<String>,
        #[serde(default)]
        week_id: Option<i64>,
    }
    for input in inputs {
        let reader: Box<dyn BufRead> = if input == "-" { Box::new(BufReader::new(std::io::stdin())) } else { Box::new(BufReader::with_capacity(1 << 20, std::fs::File::open(input).unwrap())) };
        for line in reader.lines() {
            let line = line.unwrap();
            let lab: Label = match serde_json::from_str(&line) {
                Ok(l) => l,
                Err(_) => {
                    bad += 1;
                    continue;
                }
            };
            let y = match lab.label {
                Some(0) => 0i8,
                Some(1) => 1i8,
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            let raw: RawFeatures = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(e) => {
                    if bad < 5 {
                        eprintln!("ligne illisible : {e}");
                    }
                    bad += 1;
                    continue;
                }
            };
            if !raw.is_pe() {
                skipped += 1;
                continue;
            }
            seen += 1;
            if !(seen - 1).is_multiple_of(every) {
                continue;
            }
            let v = vector::vectorize(&raw);
            for x in &v {
                xw.write_all(&x.to_le_bytes()).unwrap();
            }
            yw.write_all(&[y as u8]).unwrap();
            writeln!(mw, "{}", serde_json::json!({"sha256": lab.sha256, "file_type": lab.file_type, "family": lab.family, "week": lab.week_id})).unwrap();
            kept += 1;
        }
    }
    eprintln!("gardés {kept}, ignorés {skipped}, illisibles {bad}, dimension {}", vector::DIM);
}

fn score(model: &str, meta: &str, paths: &[String]) {
    let m = nguba_ml::Model::load(&std::fs::read_to_string(model).unwrap(), &std::fs::read_to_string(meta).unwrap()).expect("modèle");
    for p in paths {
        let walk: Vec<std::path::PathBuf> = if std::path::Path::new(p).is_dir() {
            fn rec(d: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
                for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        rec(&p, out)
                    } else {
                        out.push(p)
                    }
                }
            }
            let mut v = Vec::new();
            rec(std::path::Path::new(p), &mut v);
            v
        } else {
            vec![p.into()]
        };
        for f in walk {
            let Ok(data) = std::fs::read(&f) else { continue };
            if let Some(s) = m.score_bytes(&data) {
                println!("{s:.6}\t{}", f.display());
            }
        }
    }
}

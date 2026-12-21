//! Compare l'empreinte vocale calculée en Rust à une référence (onnxruntime + kaldi-native-fbank).
//! `NGUBA_VOIX_EMPREINTE=modèle.onnx NGUBA_VOIX_REF=ref.json cargo test -p nguba-voice --features speaker --release --test empreinte -- --ignored`
//! ref.json : [{"wav": "chemin.wav", "emb": [256 nombres]}, …]
#![cfg(feature = "speaker")]

use nguba_voice::speaker::{cosine, Embedder};

fn read_wav(p: &str) -> Vec<f32> {
    let b = std::fs::read(p).unwrap();
    let mut i = 12;
    while i + 8 <= b.len() {
        let len = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        if &b[i..i + 4] == b"data" {
            return b[i + 8..(i + 8 + len).min(b.len())].as_chunks::<2>().0.iter().map(|c| i16::from_le_bytes(*c) as f32 / 32768.0).collect();
        }
        i += 8 + len + (len & 1);
    }
    panic!("WAV sans données");
}

#[test]
#[ignore]
fn identique_a_la_reference() {
    let e = Embedder::load(std::path::Path::new(&std::env::var("NGUBA_VOIX_EMPREINTE").unwrap())).unwrap();
    let refs: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(std::env::var("NGUBA_VOIX_REF").unwrap()).unwrap()).unwrap();
    for r in &refs {
        let want: Vec<f32> = r["emb"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap() as f32).collect();
        let t0 = std::time::Instant::now();
        let got = e.embed(&read_wav(r["wav"].as_str().unwrap())).unwrap();
        let c = cosine(&got, &want);
        println!("{} : ressemblance avec la référence {c:.4} ({} ms)", r["wav"], t0.elapsed().as_millis());
        assert!(c > 0.99, "écart avec la référence : {c}");
    }
}

//! Test de bout en bout : son → découpage → transcription locale → commande.
//!
//! Nécessite un modèle whisper et des enregistrements :
//! `NGUBA_VOIX_MODELE=chemin/ggml-base-q5_1.bin NGUBA_VOIX_SONS=dossier cargo test -p nguba-voice --features whisper --release -- --ignored`
//! Le dossier contient des fichiers WAV 16 kHz mono 16 bits nommés
//! `<intention attendue>--<texte>.wav` (ex. `quick_scan--lance-une-analyse.wav`,
//! `ignore--conversation.wav` pour une phrase sans mot d'éveil).
#![cfg(feature = "whisper")]

use nguba_voice::session::{Facts, Session, Source};
use nguba_voice::stt::Transcriber;
use nguba_voice::vad::{Params, Vad};
use std::path::PathBuf;

fn read_wav(p: &std::path::Path) -> Vec<f32> {
    let b = std::fs::read(p).unwrap();
    // recherche du bloc « data »
    let mut i = 12;
    while i + 8 <= b.len() {
        let id = &b[i..i + 4];
        let len = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        if id == b"data" {
            return b[i + 8..(i + 8 + len).min(b.len())].chunks_exact(2).map(|c| i16::from_le_bytes([c[0], c[1]]) as f32 / 32768.0).collect();
        }
        i += 8 + len + (len & 1);
    }
    panic!("WAV sans données : {}", p.display());
}

#[test]
#[ignore]
fn commandes_parlees() {
    let model = PathBuf::from(std::env::var("NGUBA_VOIX_MODELE").expect("NGUBA_VOIX_MODELE"));
    let dir = PathBuf::from(std::env::var("NGUBA_VOIX_SONS").expect("NGUBA_VOIX_SONS"));
    let mut stt = Transcriber::load(&model).unwrap();
    stt.fast = std::env::var("NGUBA_VOIX_LENT").is_err();
    let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "wav")).collect();
    files.sort();
    assert!(!files.is_empty());
    let mut fails = Vec::new();
    for f in &files {
        let name = f.file_stem().unwrap().to_string_lossy().to_string();
        let want = name.split("--").next().unwrap().to_string();
        let mut audio = vec![0.0f32; 8000];
        audio.extend(read_wav(f));
        audio.extend(vec![0.0f32; 16000]);
        let mut vad = Vad::new(Params::default());
        let utts: Vec<Vec<f32>> = audio.chunks(480).flat_map(|c| vad.push(c)).collect();
        assert!(!utts.is_empty(), "{name} : aucune phrase détectée");
        let longest = utts.iter().max_by_key(|u| u.len()).unwrap();
        let t0 = std::time::Instant::now();
        let heard = stt.transcribe(longest).unwrap();
        let ms = t0.elapsed().as_millis();
        let mut s = Session::new();
        if want == "confirm" {
            s.handle("Nguba isole ce programme", Source::Typed, 0, &Facts { recent: vec![serde_json::json!({"event":"exploit_behavior","title":"t","image":"C:\\x\\mal.exe"})], ..Default::default() });
        }
        let r = s.handle(&heard.text, Source::Microphone, 1000, &Facts::default());
        let got = if r.ignored { "ignore".to_string() } else { serde_json::to_value(r.intent.as_ref().unwrap()).unwrap()["intent"].as_str().unwrap().to_string() };
        let got = if want == "confirm" && r.action.is_some() { "confirm".to_string() } else { got };
        println!("{name}: « {} » ({ms} ms, pas de parole {:.2}) -> {got} : {}", heard.text, heard.no_speech, r.say);
        if got != want {
            fails.push(format!("{name} -> {got} (« {} »)", heard.text));
        }
    }
    let ok = files.len() - fails.len();
    println!("Résultat : {ok}/{} phrases comprises ({:.0} %)", files.len(), ok as f64 * 100.0 / files.len() as f64);
    // Une conversation ordinaire ne doit jamais déclencher de commande.
    let false_wakes: Vec<_> = fails.iter().filter(|f| f.starts_with("ignore--")).collect();
    assert!(false_wakes.is_empty(), "déclenchements à tort : {false_wakes:#?}");
    let min: f64 = std::env::var("NGUBA_VOIX_MIN").ok().and_then(|v| v.parse().ok()).unwrap_or(0.8);
    assert!(ok as f64 >= min * files.len() as f64, "échecs : {fails:#?}");
}

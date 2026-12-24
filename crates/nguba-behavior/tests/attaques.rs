//! Réduire les fausses alertes ne doit rendre aucune attaque invisible :
//! chaque façon connue de détruire des fichiers doit rester arrêtée.

use nguba_behavior::{probe_file, Analyzer, FileActivity, FileOp, Level, Probe};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type Step = (u32, FileOp, String, Option<Probe>);
const N: usize = 60;

/// Indices lus sur un vrai fichier de ce nom et de ce contenu.
fn probe(name: &str, data: &[u8]) -> Option<Probe> {
    static ID: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("nguba-attaques-{}-{}", std::process::id(), ID.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join(Path::new(name).file_name().unwrap());
    std::fs::write(&f, data).unwrap();
    let p = probe_file(&f);
    let _ = std::fs::remove_dir_all(&d);
    p
}

fn noise(seed: usize) -> Vec<u8> {
    let mut x = (seed as u32 + 1).wrapping_mul(2_654_435_761) | 1;
    (0..8192)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn worst(steps: Vec<Step>) -> Option<Level> {
    let (mut a, t) = (Analyzer::new(), Instant::now());
    let v = steps.into_iter().enumerate().filter_map(|(i, (pid, op, p, pr))| {
        let at = t + Duration::from_millis(i as u64 * 20);
        a.observe(FileActivity { pid: Some(pid), image: Some(format!("C:/x/{pid}.exe").into()), op, path: p.into(), at }, pr)
    });
    v.map(|v| v.level).max()
}

fn doc(i: usize) -> String {
    format!("C:/Users/x/Documents/{i}.{}", ["docx", "pdf", "jpg", "xlsx"][i % 4])
}

fn each(f: impl Fn(usize, String) -> Vec<Step>) -> Option<Level> {
    worst((0..N).flat_map(|i| f(i, doc(i))).collect())
}

#[test]
fn encrypted_file_moved_over_the_original() {
    // Copie chiffrée sous un nom neutre, puis déplacée par-dessus l'original.
    let v = each(|i, d| {
        let tmp = format!("C:/Users/x/Documents/{i}.tmp");
        let e = noise(i);
        vec![
            (7, FileOp::Create, tmp.clone(), probe(&tmp, &e)),
            (7, FileOp::Rename { from: tmp.into() }, d.clone(), probe(&d, &e)),
        ]
    });
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn files_wiped_with_zeros() {
    let v = each(|_, d| vec![(7, FileOp::Write, d.clone(), probe(&d, &[0; 8192]))]);
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn files_replaced_by_encoded_text() {
    // Contenu chiffré puis écrit en hexadécimal : lisible, mais plus un document.
    let v = each(|i, d| {
        let hex: String = noise(i).iter().map(|b| format!("{b:02x}")).collect();
        vec![(7, FileOp::Write, d.clone(), probe(&d, hex.as_bytes()))]
    });
    assert_eq!(v, Some(Level::Block));
}

/// Un processus écrit les copies chiffrées, un autre efface les originaux.
fn shared(ext: &str) -> Option<Level> {
    each(|i, d| {
        let c = format!("{d}.{ext}");
        vec![(7, FileOp::Create, c.clone(), probe(&c, &noise(i))), (8, FileOp::Delete, d, None)]
    })
}

#[test]
fn work_shared_between_two_processes_known_extension() {
    assert_eq!(shared("locked"), Some(Level::Block));
}

#[test]
fn work_shared_between_two_processes_unknown_extension() {
    assert_eq!(shared("qzx9"), Some(Level::Block));
}

#[test]
fn encrypted_in_place() {
    let v = each(|i, d| vec![(7, FileOp::Write, d.clone(), probe(&d, &noise(i)))]);
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn encrypted_then_renamed() {
    let v = each(|i, d| {
        let to = format!("{d}.qzx9");
        vec![(7, FileOp::Write, d.clone(), probe(&d, &noise(i))), (7, FileOp::Rename { from: d.into() }, to.clone(), probe(&to, &noise(i)))]
    });
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn copy_then_delete_the_original() {
    let v = each(|i, d| {
        let c = format!("{d}.qzx9");
        vec![(7, FileOp::Create, c.clone(), probe(&c, &noise(i))), (7, FileOp::Delete, d, None)]
    });
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn delete_then_recreate_under_the_same_name() {
    let v = each(|i, d| vec![(7, FileOp::Delete, d.clone(), None), (7, FileOp::Create, d.clone(), probe(&d, &noise(i)))]);
    assert_eq!(v, Some(Level::Block));
}

#[test]
fn few_files_with_a_note_in_each_folder() {
    let steps = (0..9).flat_map(|i| {
        let d = format!("C:/Users/x/Documents/d{}/{i}.docx", i % 3);
        let n = format!("C:/Users/x/Documents/d{}/HOW_TO_DECRYPT.txt", i % 3);
        vec![(7, FileOp::Write, d.clone(), probe(&d, &noise(i))), (7, FileOp::Create, n, None)]
    });
    assert_eq!(worst(steps.collect()), Some(Level::Block));
}

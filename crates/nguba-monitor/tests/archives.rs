//! Un logiciel d'archives n'est pas un rançongiciel : essais avec le vrai
//! 7-Zip s'il est installé, et avec une décompression simulée.

use nguba_engine::Engine;
use nguba_monitor::{killed_action, Monitor, MonitorEvent, MonitorOptions};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn seven_zip() -> Option<PathBuf> {
    [r"C:\Program Files\7-Zip\7z.exe", "/usr/bin/7z", "/usr/bin/7zz"].iter().map(PathBuf::from).find(|p| p.is_file())
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Dossier varié : photos, documents, archives, texte, fichiers `.lock`.
fn make_tree(dir: &Path) {
    let heads: &[(&str, &[u8])] = &[
        ("jpg", b"\xFF\xD8\xFF\xE0"),
        ("pdf", b"%PDF-1.7\n"),
        ("docx", b"PK\x03\x04"),
        ("png", b"\x89PNG\r\n\x1a\n"),
        ("mp3", b"ID3\x04"),
        ("zip", b"PK\x03\x04"),
    ];
    for i in 0..240usize {
        let d = dir.join(format!("dossier{}", i % 12));
        fs::create_dir_all(&d).unwrap();
        let (ext, head) = heads[i % heads.len()];
        let mut data = head.to_vec();
        data.extend(noise(i as u32 + 1, 20_000 + i * 400));
        fs::write(d.join(format!("fichier{i}.{ext}")), data).unwrap();
        fs::write(d.join(format!("note{i}.txt")), format!("Texte ordinaire numéro {i}. ").repeat(60)).unwrap();
    }
    for n in ["Cargo.lock", "yarn.lock", "how-to.html", "restore.txt", "donnees.enc"] {
        fs::write(dir.join("dossier0").join(n), "contenu ordinaire ".repeat(50)).unwrap();
    }
}

/// Surveille `watched` pendant `work` et renvoie les comportements signalés.
fn behaviors(watched: &Path, work: impl FnOnce()) -> Vec<String> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let ev2 = events.clone();
    let mut opts = MonitorOptions::new(vec![watched.to_path_buf()], Duration::from_millis(300), None);
    opts.canaries = true;
    opts.attributor = Some(Arc::new(|_: &Path| Some((4242, Some(PathBuf::from(r"C:\Program Files\7-Zip\7zG.exe"))))));
    opts.responder = Some(Arc::new(|_| vec![killed_action(4242)]));
    let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    work();
    // Attribution (1,5 s) puis analyse.
    std::thread::sleep(Duration::from_secs(4));
    mon.stop();
    let ev = events.lock().unwrap();
    ev.iter()
        .filter_map(|e| match e {
            MonitorEvent::Behavior { verdict, .. } => Some(format!("{:?} {} : {}", verdict.level, verdict.score, verdict.reasons.join(" ; "))),
            _ => None,
        })
        .collect()
}

#[test]
fn real_7zip_is_never_accused() {
    let Some(z) = seven_zip() else {
        eprintln!("7-Zip absent : essai sauté");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("source");
    fs::create_dir(&src).unwrap();
    make_tree(&src);
    let watched = tmp.path().join("Documents");
    fs::create_dir(&watched).unwrap();
    let run = |args: &[&str], paths: &[&Path]| {
        let o = Command::new(&z).args(args).args(paths).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    };
    let archive = watched.join("archive.7z");
    let out = format!("-o{}", watched.join("extrait").display());
    let found = behaviors(&watched, || {
        run(&["a", "-bd", "-mx1"], &[&archive, &src]);
        run(&["x", "-y", "-bd", &out], &[&archive]);
        // Une seconde fois, par-dessus les fichiers déjà extraits.
        run(&["x", "-y", "-bd", &out], &[&archive]);
    });
    assert!(found.is_empty(), "{found:#?}");
}

/// Comme 7-Zip sous Windows : taille finale réservée (zéros), puis contenu.
#[test]
fn preallocated_extraction_is_quiet() {
    let tmp = tempfile::tempdir().unwrap();
    let watched = tmp.path().join("Documents");
    fs::create_dir(&watched).unwrap();
    let found = behaviors(&watched, || {
        for i in 0..80u32 {
            let mut f = fs::File::create(watched.join(format!("photo{i}.jpg"))).unwrap();
            f.set_len(100_000).unwrap();
            f.flush().unwrap();
            std::thread::sleep(Duration::from_millis(15));
            f.write_all(b"\xFF\xD8\xFF\xE0").unwrap();
            f.write_all(&noise(i + 1, 99_996)).unwrap();
        }
    });
    assert!(found.is_empty(), "{found:#?}");
}

/// Mêmes réglages, vraies destructions de fichiers : elles restent arrêtées.
fn attack(work: impl Fn(&Path, u32)) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let watched = tmp.path().join("Documents");
    fs::create_dir(&watched).unwrap();
    let docs: Vec<PathBuf> = (0..80).map(|i| watched.join(format!("rapport{i}.docx"))).collect();
    for (i, d) in docs.iter().enumerate() {
        let mut data = b"PK\x03\x04".to_vec();
        data.extend(noise(i as u32 + 1, 20_000));
        fs::write(d, data).unwrap();
    }
    behaviors(&watched, || {
        for (i, d) in docs.iter().enumerate() {
            work(d, i as u32 + 500);
            std::thread::sleep(Duration::from_millis(15));
        }
    })
}

fn assert_blocked(found: Vec<String>) {
    assert!(found.iter().any(|f| f.starts_with("Block")), "{found:#?}");
}

#[test]
fn encrypted_copies_moved_over_originals_are_blocked() {
    assert_blocked(attack(|d, seed| {
        let tmp = d.with_extension("tmp");
        fs::write(&tmp, noise(seed, 20_000)).unwrap();
        fs::rename(&tmp, d).unwrap();
    }));
}

#[test]
fn documents_wiped_with_zeros_are_blocked() {
    assert_blocked(attack(|d, _| fs::write(d, vec![0u8; 20_000]).unwrap()));
}

#[test]
fn documents_encrypted_in_place_are_blocked() {
    assert_blocked(attack(|d, seed| fs::write(d, noise(seed, 20_000)).unwrap()));
}

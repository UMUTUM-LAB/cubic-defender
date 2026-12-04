//! FAUX rançongiciel pour tester l'analyse comportementale (comme RanSim).
//!
//! Inoffensif par construction :
//! - ne touche qu'aux fichiers du dossier passé en argument (pas de sous-dossiers) ;
//! - refuse de s'exécuter si ce dossier ne contient pas le fichier
//!   `CUBIC_FAKE_RANSOM_TEST_DIR` ;
//! - le « chiffrement » est un simple XOR réversible, sans clé secrète.
//!
//! Usage : cubic-fake-ransom <dossier de test>

use std::path::PathBuf;
use std::time::Duration;

const MARKER: &str = "CUBIC_FAKE_RANSOM_TEST_DIR";

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("usage : cubic-fake-ransom <dossier de test>"));
    if !dir.join(MARKER).is_file() {
        eprintln!("Refus : {} ne contient pas {MARKER}", dir.display());
        std::process::exit(3);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.file_name().and_then(|n| n.to_str()) != Some(MARKER))
        .collect();
    files.sort();
    let _ = std::fs::write(dir.join("HOW_TO_DECRYPT_FILES.txt"), "TEST CUBIC DEFENDER - faux message de rançon");
    let mut x: u32 = 0x1234_5678;
    let mut done = 0;
    for p in files {
        let Ok(mut data) = std::fs::read(&p) else { continue };
        for b in data.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b ^= x as u8;
        }
        if std::fs::write(&p, &data).is_err() {
            continue;
        }
        let mut to = p.clone().into_os_string();
        to.push(".locked");
        let _ = std::fs::rename(&p, &to);
        done += 1;
        println!("chiffré : {}", p.display());
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("TERMINÉ : {done} fichiers");
}

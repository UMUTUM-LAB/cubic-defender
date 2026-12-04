//! Tests de bout en bout : on lance vraiment l'exécutable.

use std::fs;
use std::process::Command;

fn eicar() -> Vec<u8> {
    let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
    let b = "ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}

fn exe() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cubic-defender"))
}

#[test]
fn clean_folder_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"rien a signaler").unwrap();
    let out = exe().arg("scan").arg(dir.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn eicar_detected_and_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    let q = dir.path().join("q");
    let file = dir.path().join("eicar.com");
    fs::write(&file, eicar()).unwrap();
    if !file.exists() {
        // Un antivirus de la machine a supprimé le fichier avant nous : rien à tester.
        eprintln!("fichier EICAR supprimé par l'antivirus du système, test ignoré");
        return;
    }

    let out = exe().arg("--quarantine-dir").arg(&q).args(["scan", "--json", "--quarantine"]).arg(dir.path().join("eicar.com")).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("EICAR_Test_File"), "{stdout}");
    assert!(!file.exists());

    let list = exe().arg("--quarantine-dir").arg(&q).args(["quarantine", "list"]).output().unwrap();
    assert!(String::from_utf8_lossy(&list.stdout).contains("EICAR_Test_File"));
}

#[test]
fn missing_path_exits_2() {
    let out = exe().args(["scan", "C:/n/existe/pas/du/tout"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

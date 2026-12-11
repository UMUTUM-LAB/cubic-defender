//! Tests d'intrusion : paquets de règles piégés.
//!
//! Le paquet est signé ici avec une clé de test : on suppose le pire cas où
//! l'attaquant a pu faire signer un paquet (clé volée, constat CD-03) ou
//! fournir un dossier de règles supplémentaires. Le moteur ne doit alors ni
//! lire de fichier arbitraire, ni planter, ni geler l'analyse.

use ed25519_dalek::{Signer, SigningKey};
use nguba_engine::bundle::{verify_with, RuleBundle, RuleFile};
use nguba_engine::Engine;

fn bundle(src: &str, path: &str) -> RuleBundle {
    RuleBundle { format: 1, version: 1, files: vec![RuleFile { path: path.into(), source: src.into() }] }
}

#[test]
fn include_of_a_system_file_is_refused() {
    // Avant la correction, YARA-X acceptait `include` : un paquet pouvait
    // faire lire un fichier quelconque par le service SYSTEM et en recopier
    // le début dans un message d'erreur (journal lisible par tous).
    let d = tempfile::tempdir().unwrap();
    let secret = d.path().join("secret.txt");
    std::fs::write(&secret, "rule Fuite { strings: $a = \"MOT-DE-PASSE-123\" condition: $a }").unwrap();
    let src = format!("include \"{}\"\nrule T {{ condition: false }}", secret.display().to_string().replace('\\', "\\\\"));
    let r = Engine::from_bundle(&bundle(&src, "piege.yar"), None);
    let err = r.err().expect("include doit être refusé").to_string();
    assert!(!err.contains("MOT-DE-PASSE-123"), "{err}");
}

#[test]
fn hostile_namespaces_and_paths_are_harmless() {
    // Le chemin d'un fichier du paquet ne sert que de nom : jamais écrit sur disque.
    for path in ["../../../../Windows/System32/x.yar", "C:\\Windows\\x.yar", "", ".", "a\u{0}b.yar"] {
        let _ = Engine::from_bundle(&bundle("rule T { condition: false }", path), None);
    }
}

#[test]
fn broken_rules_are_refused_without_crash() {
    for src in ["rule {", "rule A { condition: }", "\u{feff}\u{0}\u{0}", &"(".repeat(10_000), "import \"inconnu\" rule A { condition: true }"] {
        assert!(Engine::from_bundle(&bundle(src, "x.yar"), None).is_err(), "{src:.40}");
    }
}

#[test]
fn signature_is_checked_before_parsing() {
    // Un JSON énorme ou malformé non signé n'est même pas lu.
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pk = hex::encode(key.verifying_key().to_bytes());
    let junk = vec![b'['; 5_000_000];
    assert!(verify_with(&junk, &"00".repeat(64), &pk).is_err());
    // Signé mais JSON profondément imbriqué : erreur propre, pas de débordement de pile.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let sig = hex::encode(key.sign(deep.as_bytes()).to_bytes());
    assert!(verify_with(deep.as_bytes(), &sig, &pk).is_err());
    // Format inconnu.
    let other = br#"{"format":2,"version":1,"files":[]}"#;
    let sig = hex::encode(key.sign(other).to_bytes());
    assert!(verify_with(other, &sig, &pk).is_err());
    // Signature mal formée.
    for s in ["", "zz", &"0".repeat(127), &"f".repeat(200)] {
        assert!(verify_with(other, s, &pk).is_err());
    }
}

#[test]
fn slow_rule_does_not_hang_the_scan() {
    // Règle volontairement coûteuse : l'analyse doit se terminer (délai YARA-X).
    let src = r#"rule Lente { strings: $a = /a.*b.*c.*d.*e/ condition: for all i in (0..#a) : (for all j in (0..#a) : (@a[i] >= 0)) }"#;
    if let Ok(e) = Engine::from_bundle(&bundle(src, "lente.yar"), None) {
        let data = vec![b'a'; 200_000];
        let t = std::time::Instant::now();
        let _ = e.scan_bytes(&data);
        assert!(t.elapsed().as_secs() < 120, "analyse bloquée {:?}", t.elapsed());
    }
}

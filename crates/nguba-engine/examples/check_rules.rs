//! Vérifie quels fichiers de règles compilent avec YARA-X.
//! cargo run --release -p nguba-engine --example check_rules -- <dossier>
use std::time::Instant;
fn main() {
    let dir = std::env::args().nth(1).expect("dossier");
    let (mut ok, mut bad, mut rules) = (0, 0, 0);
    let mut all = yara_x::Compiler::new();
    for e in walkdir::WalkDir::new(&dir).into_iter().flatten() {
        let p = e.path();
        if !matches!(p.extension().and_then(|x| x.to_str()), Some("yar" | "yara")) { continue; }
        let src = std::fs::read_to_string(p).unwrap();
        let mut c = yara_x::Compiler::new();
        match c.add_source(src.as_str()) {
            Ok(_) => {
                let n = c.build().iter().count();
                let w = 0;
                ok += 1; rules += n; let _ = w;
                all.new_namespace(&format!("ns{ok}"));
                all.add_source(src.as_str()).unwrap();
            }
            Err(err) => { bad += 1; println!("ECHEC {}: {}", p.display(), err.to_string().lines().next().unwrap_or("")); }
        }
    }
    let t = Instant::now();
    let r = all.build();
    println!("fichiers OK {ok}, en échec {bad}, règles {rules}, compilation totale {:?}", t.elapsed());
    let data = vec![0x41u8; 20 * 1024 * 1024];
    let t = Instant::now();
    let mut s = yara_x::Scanner::new(&r);
    let n = s.scan(&data).unwrap().matching_rules().count();
    println!("scan 20 Mo : {:?} ({n} détections)", t.elapsed());
}

//! Analyse des APK depuis un ordinateur :
//! `cargo run --release -p nguba-mobile --example analyser -- fichier.apk...`

use nguba_mobile::{app::Context, Core};

fn main() -> std::io::Result<()> {
    let dir = std::env::temp_dir().join("nguba-analyser");
    let core = Core::open(&dir)?;
    for f in std::env::args().skip(1) {
        let debut = std::time::Instant::now();
        let r = core.analyze_app(&[f.into()], &Context::default())?;
        println!("{}\n({} ms)", serde_json::to_string_pretty(&r).unwrap(), debut.elapsed().as_millis());
    }
    Ok(())
}

//! Durée de chaque étape du démarrage de la protection, gardée dans
//! `%ProgramData%\\Nguba\\service-start.json` : sur un PC lent, ce fichier dit
//! quelle étape prend du temps.

use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

struct Steps {
    last: Instant,
    done: Vec<(&'static str, u64)>,
}

static STEPS: Mutex<Option<Steps>> = Mutex::new(None);

/// Le démarrage commence.
pub fn begin() {
    *STEPS.lock().unwrap() = Some(Steps { last: Instant::now(), done: Vec::new() });
}

/// Une étape vient de finir (sans effet une fois le démarrage terminé).
pub fn step(name: &'static str) {
    if let Some(s) = STEPS.lock().unwrap().as_mut() {
        s.done.push((name, s.last.elapsed().as_millis() as u64));
        s.last = Instant::now();
    }
}

/// Démarrage terminé (ou échoué) : écrit les durées.
pub fn save(data: &Path) {
    let Some(s) = STEPS.lock().unwrap().take() else { return };
    let steps: Vec<_> = s.done.iter().map(|(n, ms)| serde_json::json!({ "etape": n, "ms": ms })).collect();
    let v = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "date": nguba_monitor::now_secs(),
        "total_ms": s.done.iter().map(|(_, ms)| ms).sum::<u64>(),
        "etapes": steps,
    });
    let _ = std::fs::write(data.join("service-start.json"), v.to_string());
}

#[cfg(test)]
mod tests {
    #[test]
    fn steps_are_saved_once() {
        let d = std::env::temp_dir().join(format!("nguba-startup-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        super::begin();
        super::step("règles");
        super::step("coffre");
        super::save(&d);
        let f = d.join("service-start.json");
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(v["etapes"].as_array().unwrap().len(), 2);
        std::fs::remove_file(&f).unwrap();
        super::step("après le démarrage");
        super::save(&d);
        assert!(!f.exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}

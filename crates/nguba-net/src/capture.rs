//! Capture de paquets avec **pktmon**, l'outil intégré à Windows 10 (2004+)
//! et Windows Server 2022+ : rien à installer. Droits administrateur requis.
//!
//! Déroulé : filtres pktmon = adresses du périmètre (rien d'autre n'est
//! capturé), capture sur les cartes réseau, conversion en .pcapng (lisible par
//! Wireshark), puis analyse par [`crate::packets`].

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// pktmon n'accepte que 32 filtres à la fois.
pub const MAX_FILTERS: usize = 32;

#[derive(Debug, Clone)]
pub struct CaptureOptions {
    /// Réseaux ou adresses (notation CIDR) : un filtre pktmon chacun.
    pub filters: Vec<String>,
    pub seconds: u64,
    /// Taille maximale du fichier brut, en Mo.
    pub max_mb: u64,
    /// Fichier .pcapng à produire.
    pub output: PathBuf,
    /// Si ce fichier apparaît, la capture s'arrête (utilisé par l'interface).
    pub stop_file: Option<PathBuf>,
    /// Instantané en direct réécrit chaque seconde (paquets récents, débit, analyse).
    pub live_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CaptureResult {
    pub file: PathBuf,
    pub seconds: f64,
    pub stopped_early: bool,
}

pub fn pktmon_path() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot")?;
    let p = PathBuf::from(root).join("System32").join("PktMon.exe");
    p.is_file().then_some(p)
}

#[cfg(windows)]
fn pktmon(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let exe = pktmon_path().ok_or("pktmon est introuvable : il faut Windows 10 version 2004 ou plus récent.")?;
    let out = std::process::Command::new(exe)
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| format!("lancement de pktmon impossible : {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text)
    } else {
        let low = text.to_ascii_lowercase();
        if low.contains("access is denied") || low.contains("accès refusé") || low.contains("0x80070005") || low.contains("administrator") {
            Err("La capture demande les droits administrateur.".into())
        } else {
            Err(format!("pktmon {} : {}", args.first().unwrap_or(&""), text.trim()))
        }
    }
}

#[cfg(not(windows))]
fn pktmon(_args: &[&str]) -> Result<String, String> {
    Err("La capture par pktmon n'existe que sous Windows.".into())
}

/// Lance la capture. `progress(secondes écoulées, durée prévue)` chaque seconde.
pub fn capture(opts: &CaptureOptions, cancel: &AtomicBool, progress: impl Fn(u64, u64)) -> Result<CaptureResult, String> {
    if opts.filters.is_empty() {
        return Err("Aucune adresse à capturer.".into());
    }
    if opts.filters.len() > MAX_FILTERS {
        return Err(format!("pktmon accepte au plus {MAX_FILTERS} réseaux ou adresses : réduisez le périmètre de capture."));
    }
    if let Some(d) = opts.output.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("création de {} impossible : {e}", d.display()))?;
    }
    let etl = opts.output.with_extension("etl");
    let _ = std::fs::remove_file(&etl);
    if let Some(s) = &opts.stop_file {
        let _ = std::fs::remove_file(s);
    }
    // Une seule capture pktmon peut tourner à la fois sur la machine.
    let _ = pktmon(&["stop"]);
    pktmon(&["filter", "remove"])?;
    let cleanup = || {
        let _ = pktmon(&["stop"]);
        let _ = pktmon(&["filter", "remove"]);
    };
    for (k, f) in opts.filters.iter().enumerate() {
        let name = format!("Nguba{k}");
        if let Err(e) = pktmon(&["filter", "add", &name, "-i", f]) {
            cleanup();
            return Err(e);
        }
    }
    // Requêtes ARP (diffusées) : elles révèlent quels appareils se parlent
    // entre eux (carte des relations). Sans effet si pktmon refuse le filtre.
    if opts.filters.len() < MAX_FILTERS && pktmon(&["filter", "add", "NgubaArp", "-d", "ARP"]).is_err() {
        let _ = pktmon(&["filter", "add", "NgubaArp", "-d", "2054"]);
    }
    let size = opts.max_mb.clamp(8, 4096).to_string();
    let etl_s = etl.to_string_lossy().to_string();
    if let Err(e) = pktmon(&["start", "--capture", "--comp", "nics", "--pkt-size", "0", "--file-name", &etl_s, "--file-size", &size]) {
        cleanup();
        return Err(e);
    }
    let start = Instant::now();
    let mut stopped_early = false;
    let live_state = std::sync::Arc::new(std::sync::Mutex::new(crate::live::LiveState::default()));
    let live_trace = opts.live_file.as_ref().and_then(|_| crate::live::start(live_state.clone()).ok());
    let live_ok = live_trace.is_some();
    let mut last_tick = 0;
    loop {
        let el = start.elapsed().as_secs();
        progress(el, opts.seconds);
        if let Some(lf) = &opts.live_file {
            if el != last_tick || el == 0 {
                last_tick = el;
                let mut st = live_state.lock().unwrap();
                st.tick();
                crate::live::write_snapshot(lf, &st, el, opts.seconds, live_ok, false);
            }
        }
        if el >= opts.seconds {
            break;
        }
        if cancel.load(Ordering::Relaxed) || opts.stop_file.as_ref().is_some_and(|s| s.exists()) {
            stopped_early = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let seconds = start.elapsed().as_secs_f64();
    #[allow(clippy::drop_non_drop)] // sous Windows, LiveTrace arrête la session ETW en étant libéré
    drop(live_trace);
    crate::live::stop();
    if let Some(lf) = &opts.live_file {
        let st = live_state.lock().unwrap();
        crate::live::write_snapshot(lf, &st, seconds as u64, opts.seconds, live_ok, true);
    }
    let stop = pktmon(&["stop"]);
    let _ = pktmon(&["filter", "remove"]);
    stop?;
    let out_s = opts.output.to_string_lossy().to_string();
    pktmon(&["etl2pcap", &etl_s, "--out", &out_s])?;
    let _ = std::fs::remove_file(&etl);
    if let Some(s) = &opts.stop_file {
        let _ = std::fs::remove_file(s);
    }
    if !opts.output.is_file() {
        return Err("pktmon n'a produit aucun fichier .pcapng.".into());
    }
    Ok(CaptureResult { file: opts.output.clone(), seconds, stopped_early })
}

/// Dossier des captures de l'utilisateur.
pub fn default_dir() -> PathBuf {
    crate::user_dir().join("captures")
}

/// Nom de fichier horodaté, ex. `capture-20261205-183400.pcapng`.
pub fn new_file_name(dir: &Path) -> PathBuf {
    let t = crate::now_secs();
    let (d, s) = (t / 86400, t % 86400);
    // Conversion jours → date (algorithme de Howard Hinnant).
    let z = d as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    dir.join(format!("capture-{year:04}{month:02}{day:02}-{:02}{:02}{:02}.pcapng", s / 3600, s % 3600 / 60, s % 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_name_format() {
        let n = new_file_name(Path::new("x")).file_name().unwrap().to_string_lossy().to_string();
        assert!(n.starts_with("capture-20") && n.ends_with(".pcapng") && n.len() == "capture-20261205-183400.pcapng".len(), "{n}");
    }

    #[test]
    fn refuses_without_filters() {
        let o = CaptureOptions { filters: vec![], seconds: 1, max_mb: 8, output: "x.pcapng".into(), stop_file: None, live_file: None };
        assert!(capture(&o, &AtomicBool::new(false), |_, _| {}).is_err());
    }
}

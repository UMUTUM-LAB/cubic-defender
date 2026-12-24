#![cfg_attr(not(windows), allow(dead_code))]
//! Bouclier contre les attaques automatisées (ARTEX, agents d'IA) :
//! posture adaptative, apprentissage, fichiers pièges et surveillance des
//! essais de mots de passe.
//!
//! - Chaque événement écrit dans le journal passe par [`wrap`] : il alimente
//!   la posture (niveau de menace), qui durcit les réactions pendant une
//!   attaque, et l'apprentissage (programme ou adresse coupable retenu un an).
//! - Les fichiers pièges sont créés dans chaque profil au démarrage ; leur
//!   ouverture est repérée par la session ETW Kernel-File (voir `winetw`).
//! - Le journal de sécurité de Windows est relu chaque minute pour repérer
//!   les essais de mots de passe en rafale.

use crate::Sink;
use nguba_behavior::decoy::DecoySet;
use nguba_behavior::posture::{self, Posture};
use nguba_monitor::config::data_dir;
use nguba_monitor::{now_secs, MonitorEvent};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

pub struct Shield {
    pub posture: Mutex<Posture>,
    pub decoys: RwLock<DecoySet>,
    posture_file: PathBuf,
    decoy_file: PathBuf,
    last_save: Mutex<u64>,
    /// Empreintes déjà calculées : (chemin, taille, date) -> SHA-256.
    hashes: Mutex<HashMap<(String, u64, u64), String>>,
}

pub fn forget_file() -> PathBuf {
    data_dir().join("posture-forget.txt")
}

pub fn posture_file() -> PathBuf {
    data_dir().join("posture.json")
}

pub fn decoy_file() -> PathBuf {
    data_dir().join("decoys.json")
}

/// Charge la posture et efface, une seule fois, les programmes retenus à tort
/// avant la 0.24.2 : un logiciel d'archives comme 7-Zip était pris pour un
/// rançongiciel et aurait été arrêté à chaque lancement pendant un an. Un vrai
/// rançongiciel oublié ici est de nouveau reconnu à son comportement.
fn load_posture(file: &Path) -> Posture {
    let mut p = Posture::load(file);
    if p.revision < 1 {
        p.revision = 1;
        p.learned.retain(|l| l.reason != RANSOMWARE_STOPPED && !(l.kind == "exe_sha256" && nguba_engine::allow::is_own_program(&l.value)));
        let _ = p.save(file);
    }
    p
}

const RANSOMWARE_STOPPED: &str = "rançongiciel arrêté";

/// Bouclier partagé par toute la protection.
pub fn global() -> Arc<Shield> {
    static S: OnceLock<Arc<Shield>> = OnceLock::new();
    S.get_or_init(|| {
        let (pf, df) = (posture_file(), decoy_file());
        Arc::new(Shield {
            posture: Mutex::new(load_posture(&pf)),
            decoys: RwLock::new(DecoySet::load(&df)),
            posture_file: pf,
            decoy_file: df,
            last_save: Mutex::new(0),
            hashes: Mutex::new(HashMap::new()),
        })
    })
    .clone()
}

fn under_windows(p: &str) -> bool {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()).to_lowercase();
    p.to_lowercase().starts_with(&windir)
}

fn base(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_lowercase()
}

/// Programme qu'il est raisonnable de retenir comme coupable : hors de
/// Windows, pas un interpréteur, pas un agent d'IA (outil de l'utilisateur
/// qui a pu être manipulé), non signé et non autorisé par l'utilisateur.
pub fn learnable(image: &str) -> bool {
    if image.is_empty() || under_windows(image) || nguba_behavior::agentic::is_ai_agent(image, "") {
        return false;
    }
    let b = base(image);
    if b.starts_with("nguba") || matches!(b.as_str(), "python.exe" | "python3.exe" | "node.exe" | "java.exe" | "javaw.exe" | "pwsh.exe" | "bash.exe" | "explorer.exe") {
        return false;
    }
    !nguba_privacy::signature::check_cached(Path::new(image)).is_trusted() && !nguba_engine::allow::contains_file(&data_dir(), Path::new(image))
}

impl Shield {
    /// SHA-256 d'un exécutable (mis en cache par taille et date).
    pub fn sha256(&self, path: &str) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 300 * 1024 * 1024 {
            return None;
        }
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        let key = (path.to_lowercase(), meta.len(), mtime);
        if let Some(h) = self.hashes.lock().unwrap().get(&key) {
            return Some(h.clone());
        }
        let data = std::fs::read(path).ok()?;
        let h = nguba_engine::sha256_hex(&data);
        let mut m = self.hashes.lock().unwrap();
        if m.len() > 5000 {
            m.clear();
        }
        m.insert(key, h.clone());
        Some(h)
    }

    /// Le programme a-t-il été retenu comme coupable ? Renvoie la raison.
    pub fn learned_exe(&self, image: &str) -> Option<String> {
        if image.is_empty() || under_windows(image) {
            return None;
        }
        let reason = self.learned_reason(image)?;
        (!nguba_engine::allow::contains_file(&data_dir(), Path::new(image))).then_some(reason)
    }

    fn learned_reason(&self, image: &str) -> Option<String> {
        let by_path = self.posture.lock().unwrap().known("exe_path", image).map(|l| l.reason.clone());
        if by_path.is_some() {
            return by_path;
        }
        // Même programme sous un autre nom : comparaison des empreintes, pour
        // les dossiers où l'utilisateur peut écrire seulement (coût maîtrisé).
        let l = image.to_lowercase();
        let writable = l.contains("\\users\\") || l.contains("\\programdata\\") || l.contains("\\temp\\") || l.contains("\\$recycle.bin\\");
        if !writable {
            return None;
        }
        let p = self.posture.lock().unwrap();
        if !p.learned.iter().any(|x| x.kind == "exe_sha256") {
            return None;
        }
        drop(p);
        let h = self.sha256(image)?;
        self.posture.lock().unwrap().known("exe_sha256", &h).map(|l| l.reason.clone())
    }

    pub fn policy(&self) -> posture::Policy {
        let mut p = self.posture.lock().unwrap();
        p.tick(now_secs());
        p.policy()
    }

    /// Applique les « oublis » demandés par l'utilisateur (commande `forget`)
    /// pendant que le service tourne.
    pub fn apply_forgets(&self) {
        let f = forget_file();
        let Ok(text) = std::fs::read_to_string(&f) else { return };
        let _ = std::fs::remove_file(&f);
        let mut p = self.posture.lock().unwrap();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('\t') {
                p.forget(k, v);
            }
        }
        let _ = p.save(&self.posture_file);
    }

    fn save(&self, force: bool) {
        let now = now_secs();
        let mut last = self.last_save.lock().unwrap();
        if force || now.saturating_sub(*last) >= 30 {
            *last = now;
            let _ = self.posture.lock().unwrap().save(&self.posture_file);
        }
    }

    fn learn(&self, inner: &Sink, kind: &str, value: &str, reason: &str) {
        let now = now_secs();
        let fresh = self.posture.lock().unwrap().learn(kind, value, reason, now);
        if fresh {
            inner(MonitorEvent::Learned { time: now, kind: kind.into(), value: value.to_lowercase(), reason: reason.into() });
            self.save(true);
        }
    }

    fn learn_exe(&self, inner: &Sink, image: &str, reason: &str) {
        if !learnable(image) {
            return;
        }
        self.learn(inner, "exe_path", image, reason);
        if let Some(h) = self.sha256(image) {
            self.learn(inner, "exe_sha256", &h, reason);
        }
    }
}

/// Mesures en vigueur pour un niveau, en texte.
pub fn measures(p: posture::Policy) -> Vec<String> {
    let mut m = Vec::new();
    if p.block_high {
        m.push("arrêt automatique des lancements suspects de gravité haute".into());
    }
    if p.kill_decoy_readers {
        m.push("arrêt de tout programme non signé qui ouvre un fichier piège".into());
    }
    if p.quick_scan {
        m.push("analyse rapide de l'ordinateur".into());
    }
    if p.suggest_isolation {
        m.push("isolement d'Internet proposé (à confirmer dans Nguba)".into());
    }
    if m.is_empty() {
        m.push("retour aux réglages habituels".into());
    }
    m
}

fn killed(actions: &[String]) -> bool {
    actions.iter().any(|a| a.contains("arrêté") && !a.contains("non arrêté"))
}

/// Enveloppe le journal : posture + apprentissage.
pub fn wrap(inner: Sink, adaptive: bool) -> Sink {
    if !adaptive {
        return inner;
    }
    let sh = global();
    Arc::new(move |ev: MonitorEvent| {
        // Apprentissage (avant d'écrire l'événement, qui est déplacé).
        match &ev {
            MonitorEvent::DecoyTouched { image, severity, .. } if severity == "critique" => sh.learn_exe(&inner, image, "a ouvert un fichier piège"),
            MonitorEvent::ExploitBehavior { image, finding, actions, .. } if finding.severity == nguba_behavior::exploit::Severity::Critique && killed(actions) => {
                let who = finding.culprit.clone().unwrap_or_else(|| image.clone());
                sh.learn_exe(&inner, &who, &finding.title);
            }
            MonitorEvent::Threat { sha256, quarantine_id: Some(_), detections, .. } => {
                let r = detections.first().map(|d| d.rule.clone()).unwrap_or_else(|| "programme malveillant".into());
                sh.learn(&inner, "exe_sha256", sha256, &r);
            }
            MonitorEvent::Behavior { verdict, actions, .. } if killed(actions) => {
                if let Some(img) = &verdict.image {
                    sh.learn_exe(&inner, &img.to_string_lossy(), RANSOMWARE_STOPPED);
                }
            }
            MonitorEvent::LogonAttack { finding, .. } if finding.severity != "moyenne" && finding.source.parse::<std::net::IpAddr>().is_ok() => {
                sh.learn(&inner, "ip", &finding.source, &finding.title);
            }
            _ => {}
        }
        let value = serde_json::to_value(&ev).ok();
        inner(ev);
        let Some((source, pts)) = value.as_ref().and_then(posture::event_points) else { return };
        let now = now_secs();
        let change = sh.posture.lock().unwrap().observe(&source, pts, now);
        if let Some(ch) = change {
            let pol = sh.posture.lock().unwrap().policy();
            inner(MonitorEvent::PostureChanged { time: now, from: ch.from, to: ch.to, cause: ch.cause, measures: measures(pol) });
            sh.save(true);
        } else {
            sh.save(false);
        }
    })
}

/// Fait redescendre la posture avec le temps (appelé régulièrement).
pub fn tick(inner: &Sink) {
    let sh = global();
    sh.apply_forgets();
    let ch = sh.posture.lock().unwrap().tick(now_secs());
    if let Some(ch) = ch {
        let pol = sh.posture.lock().unwrap().policy();
        inner(MonitorEvent::PostureChanged { time: ch.time, from: ch.from, to: ch.to, cause: ch.cause, measures: measures(pol) });
        sh.save(true);
    }
}

/// Profils des utilisateurs (C:\Users\*), hors profils système.
pub fn user_profiles() -> Vec<PathBuf> {
    let root = std::env::var("SystemDrive").map(|d| PathBuf::from(format!("{d}\\Users"))).unwrap_or_else(|_| PathBuf::from("C:\\Users"));
    let Ok(rd) = std::fs::read_dir(&root) else { return vec![] };
    rd.flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_lowercase();
            !matches!(n.as_str(), "public" | "default" | "default user" | "all users" | "defaultapppool") && !n.starts_with('.') && e.path().join("NTUSER.DAT").exists()
        })
        .map(|e| e.path())
        .collect()
}

/// Met en place les fichiers pièges (ou les retire si désactivés).
pub fn setup_decoys(enabled: bool, sink: &Sink) {
    let sh = global();
    let mut set = sh.decoys.write().unwrap();
    if !enabled {
        if !set.decoys.is_empty() {
            set.remove_all();
            let _ = set.save(&sh.decoy_file);
        }
        return;
    }
    let seed = now_secs() ^ ((std::process::id() as u64) << 32) ^ (&*set as *const DecoySet as u64);
    let mut created = Vec::new();
    for (i, prof) in user_profiles().into_iter().enumerate() {
        created.extend(set.ensure(&prof, now_secs(), seed.wrapping_add(i as u64 * 104729)).into_iter().map(|d| d.path));
    }
    // Leurres dont le fichier a disparu (supprimé par l'utilisateur) : oubliés.
    set.decoys.retain(|d| d.path.exists());
    let _ = set.save(&sh.decoy_file);
    if !created.is_empty() {
        sink(MonitorEvent::DecoysReady { time: now_secs(), created, total: set.decoys.len() });
    }
}

/// Fichier piège ouvert par `pid` : alerte et, selon la posture, arrêt.
#[cfg(windows)]
pub fn on_decoy_open(pid: u32, path: &str, sink: &Sink) {
    use nguba_behavior::decoy;
    let sh = global();
    let Some(d) = sh.decoys.read().unwrap().find(&path.to_lowercase()).cloned() else { return };
    let image = crate::winetw::process_image(pid).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    if decoy::benign_opener(&image) {
        return;
    }
    // Une alerte par programme et par piège toutes les 10 minutes.
    static SEEN: OnceLock<Mutex<HashMap<(String, String), u64>>> = OnceLock::new();
    let now = now_secs();
    {
        let mut seen = SEEN.get_or_init(Default::default).lock().unwrap();
        let k = (image.to_lowercase(), path.to_lowercase());
        if seen.get(&k).is_some_and(|t| now.saturating_sub(*t) < 600) {
            return;
        }
        seen.insert(k, now);
    }
    let signed = if image.is_empty() { None } else { Some(nguba_privacy::signature::check_cached(Path::new(&image)).is_trusted()) };
    let prog = if image.is_empty() { format!("processus {pid}") } else { base(&image) };
    let (title, explanation) = decoy::explain(&d.kind, &prog);
    let severity = if signed == Some(true) { "haute" } else { "critique" };
    let mut actions = Vec::new();
    let policy = sh.policy();
    let interactive_editor = matches!(prog.as_str(), "notepad.exe" | "notepad++.exe" | "code.exe" | "wordpad.exe" | "winword.exe");
    let li = image.to_lowercase();
    let drop_dir = ["\\appdata\\", "\\temp\\", "\\downloads\\", "\\téléchargements\\", "\\programdata\\", "\\users\\public\\", "\\$recycle.bin\\"].iter().any(|d| li.contains(d));
    if signed != Some(true) && !image.is_empty() && !interactive_editor && (policy.kill_decoy_readers || drop_dir) {
        if under_windows(&image) || nguba_behavior::exploit::is_critical_process(&image) {
            actions.push("programme de Windows : non arrêté".into());
        } else {
            match crate::winetw::kill(pid) {
                Ok(()) => actions.push(format!("« {prog} » arrêté")),
                Err(e) => actions.push(format!("arrêt de « {prog} » impossible : {e}")),
            }
        }
    }
    sink(MonitorEvent::DecoyTouched { time: now, pid, image, path: d.path.clone(), kind: d.kind.clone(), title, explanation, severity: severity.into(), signed, actions });
}

/// Surveillance du journal de sécurité (essais de mots de passe).
#[cfg(windows)]
pub fn start_logon_watch(watch: bool, auto_block: bool, sink: Sink, stop: Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("logon-watch".into())
        .spawn(move || {
            let mut reported: HashMap<(String, String), u64> = HashMap::new();
            let mut blocked: HashMap<String, u64> = load_blocked();
            loop {
                for _ in 0..60 {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                tick(&sink);
                let now = now_secs();
                // Levée des blocages de plus de 24 h.
                let expired: Vec<String> = blocked.iter().filter(|(_, t)| now.saturating_sub(**t) > 86400).map(|(ip, _)| ip.clone()).collect();
                for ip in expired {
                    let _ = unblock_ip(&ip);
                    blocked.remove(&ip);
                    save_blocked(&blocked);
                }
                if !watch {
                    continue;
                }
                let xpath = "*[System[(EventID=4625 or EventID=4624) and TimeCreated[timediff(@SystemTime) <= 660000]]]";
                let Ok(raw) = nguba_monitor::winevents::query("Security", xpath, 5000) else { continue };
                let logons: Vec<_> = raw.iter().filter_map(|r| nguba_behavior::logons::from_fields(r.id, r.time, &r.data)).collect();
                for f in nguba_behavior::logons::analyze(&logons, now) {
                    let k = (f.kind.clone(), f.source.clone());
                    if reported.get(&k).is_some_and(|t| now.saturating_sub(*t) < 1800) {
                        continue;
                    }
                    reported.insert(k, now);
                    let mut actions = Vec::new();
                    let public = f.source.parse::<std::net::IpAddr>().map(nguba_net_public).unwrap_or(false);
                    if auto_block && public && f.severity != "moyenne" && !blocked.contains_key(&f.source) {
                        match block_ip(&f.source) {
                            Ok(()) => {
                                actions.push(format!("adresse {} bloquée au pare-feu pour 24 h", f.source));
                                blocked.insert(f.source.clone(), now);
                                save_blocked(&blocked);
                            }
                            Err(e) => actions.push(format!("blocage de {} impossible : {e}", f.source)),
                        }
                    } else if !public && f.severity != "moyenne" {
                        actions.push("adresse du réseau local : non bloquée automatiquement (vérifiez cet appareil)".into());
                    }
                    sink(MonitorEvent::LogonAttack { time: now, finding: f, actions });
                }
                reported.retain(|_, t| now.saturating_sub(*t) < 3600);
            }
        })
        .expect("thread logon-watch")
}

/// Adresse publique (Internet) ?
pub fn nguba_net_public(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.octets()[0] == 100 && (v.octets()[1] & 0xC0) == 64),
        std::net::IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80),
    }
}

pub const BLOCK_RULE_PREFIX: &str = "NGUBA - Attaquant ";

#[cfg(windows)]
fn netsh(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let out = std::process::Command::new(format!("{sys}\\System32\\netsh.exe")).args(args).creation_flags(0x0800_0000).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stdout).trim().to_string()) }
}

/// Bloque une adresse en entrée et en sortie.
#[cfg(windows)]
pub fn block_ip(ip: &str) -> Result<(), String> {
    let ip: std::net::IpAddr = ip.parse().map_err(|_| "adresse invalide".to_string())?;
    let name = format!("name={BLOCK_RULE_PREFIX}{ip}");
    let remote = format!("remoteip={ip}");
    netsh(&["advfirewall", "firewall", "add", "rule", &name, "dir=in", "action=block", &remote])?;
    netsh(&["advfirewall", "firewall", "add", "rule", &name, "dir=out", "action=block", &remote])
}

#[cfg(windows)]
pub fn unblock_ip(ip: &str) -> Result<(), String> {
    let ip: std::net::IpAddr = ip.parse().map_err(|_| "adresse invalide".to_string())?;
    netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={BLOCK_RULE_PREFIX}{ip}")])
}

fn blocked_file() -> PathBuf {
    data_dir().join("blocked-attackers.json")
}

pub fn load_blocked() -> HashMap<String, u64> {
    std::fs::read(blocked_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_blocked(m: &HashMap<String, u64>) {
    let _ = std::fs::write(blocked_file(), serde_json::to_vec(m).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        assert!(nguba_net_public("203.0.113.9".parse().unwrap()));
        assert!(!nguba_net_public("192.168.1.4".parse().unwrap()));
        assert!(!nguba_net_public("100.64.1.1".parse().unwrap()));
        assert!(!nguba_net_public("fe80::1".parse().unwrap()));
        assert!(nguba_net_public("2001:4860::8888".parse().unwrap()));
    }

    #[test]
    fn measures_text() {
        assert_eq!(measures(posture::Policy::default()), vec!["retour aux réglages habituels".to_string()]);
        let m = measures(posture::Policy { block_high: true, kill_decoy_readers: true, quick_scan: false, suggest_isolation: false });
        assert_eq!(m.len(), 2);
    }
}

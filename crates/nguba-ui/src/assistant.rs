//! Assistant vocal (façon « Jarvis ») dans l'interface.
//!
//! Désactivé par défaut. Une fois activé dans Réglages, il écoute le micro
//! (dans la session de l'utilisateur, jamais dans le service), découpe la
//! parole en phrases, les transcrit sur l'ordinateur avec whisper.cpp et
//! répond. Les actions passent par les mêmes commandes que les boutons de
//! l'interface ; les actions sensibles demandent une confirmation et rien de
//! ce qui affaiblit la protection n'est possible à la voix.

use crate::{background, elevate, quarantine_dir, read_config, read_events, read_threat_events};
use nguba_engine::quarantine::Quarantine;
use nguba_engine::Engine;
use nguba_monitor::config::data_dir;
use nguba_voice::model::{self, MODELS};
use nguba_voice::owner::{self, OwnerProfile};
use nguba_voice::session::{Caller, Facts, FindingFacts, QuarantineItem, Reply, Session, Source};
use nguba_voice::speaker;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter};

type EngineSlot = Arc<Mutex<Option<Arc<Engine>>>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VoiceSettings {
    /// Assistant activé (désactivé par défaut).
    pub enabled: bool,
    /// Écoute permanente du mot d'éveil « Nguba » ; sinon, seulement après un clic sur le micro.
    pub wake_word: bool,
    /// Modèle de transcription : `small` (précis) ou `base` (léger).
    pub model: String,
    /// Réponses à voix haute.
    pub speak: bool,
    /// Voix Windows choisie (vide = première voix française).
    pub voice: String,
    /// Vitesse de la voix (0,6 à 1,6).
    pub rate: f32,
    /// Micro choisi (vide = micro par défaut).
    pub mic: String,
    /// Écoute mise en pause (« arrête d'écouter »).
    pub paused: bool,
}

impl Default for VoiceSettings {
    fn default() -> Self {
        Self { enabled: false, wake_word: true, model: "small".into(), speak: true, voice: String::new(), rate: 1.0, mic: String::new(), paused: false }
    }
}

fn settings_path() -> PathBuf {
    nguba_net::user_dir().join("assistant.json")
}

pub fn models_dir() -> PathBuf {
    nguba_net::user_dir().join("voix")
}

impl VoiceSettings {
    pub fn load() -> Self {
        std::fs::read(settings_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    fn save(&self) -> Result<(), String> {
        let _ = std::fs::create_dir_all(nguba_net::user_dir());
        std::fs::write(settings_path(), serde_json::to_vec_pretty(self).unwrap_or_default()).map_err(|e| e.to_string())
    }
}

struct Shared {
    session: Mutex<Session>,
    engine: EngineSlot,
    #[cfg_attr(not(windows), allow(dead_code))]
    app: AppHandle,
    #[cfg(windows)]
    listener: Mutex<Option<(VoiceSettings, nguba_voice::listen::Listener)>>,
    /// Message d'erreur de la dernière tentative d'écoute.
    error: Mutex<Option<String>>,
    /// Voix du propriétaire enregistrée (super admin).
    owner: Mutex<Option<OwnerProfile>>,
    /// Enregistrement de la voix en cours : empreintes des phrases lues.
    enroll: Mutex<Option<Vec<Vec<f32>>>>,
    /// Le modèle d'empreinte vocale est chargé (on sait reconnaître le propriétaire).
    voice_id: std::sync::atomic::AtomicBool,
    starting: std::sync::atomic::AtomicBool,
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
/// Fuseau horaire local en minutes (fourni par l'interface).
static TZ_MIN: AtomicI32 = AtomicI32::new(0);
/// Jusqu'à quand NGUBA parle (ms) : le micro ignore alors sa propre voix.
static SPEAKING_UNTIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn shared() -> Option<Arc<Shared>> {
    SHARED.get().cloned()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// À appeler au démarrage de l'interface : relance l'écoute si l'assistant est activé.
pub fn init(app: AppHandle, engine: EngineSlot) {
    let sh = Arc::new(Shared {
        session: Mutex::new(Session::new()),
        engine,
        app,
        #[cfg(windows)]
        listener: Mutex::new(None),
        error: Mutex::new(None),
        starting: Default::default(),
        owner: Mutex::new(None),
        enroll: Mutex::new(None),
        voice_id: Default::default(),
    });
    reload_owner(&sh);
    let _ = SHARED.set(sh);
    apply(&VoiceSettings::load());
}

fn reload_owner(sh: &Shared) {
    let p = owner::load(&data_dir());
    sh.session.lock().unwrap().owner_name = p.as_ref().map(|p| p.name.clone());
    *sh.owner.lock().unwrap() = p;
}

/// Droits de la personne qui vient de parler, d'après sa voix.
#[cfg(windows)]
fn caller_for(sh: &Shared, voice: Option<&[f32]>, seconds: f32) -> Caller {
    let o = sh.owner.lock().unwrap();
    match o.as_ref() {
        None => Caller::Unverified,
        Some(p) => match owner::identify(Some(p), voice, seconds).0 {
            owner::Speaker::Owner => Caller::Owner,
            owner::Speaker::Other => Caller::Guest,
            // modèle d'empreinte absent ou phrase trop courte
            owner::Speaker::Unknown => Caller::Unsure,
        },
    }
}

fn speaker_dir() -> PathBuf {
    models_dir()
}

fn rules_date(v: u64) -> Option<String> {
    let s = v.to_string();
    (s.len() >= 8).then(|| format!("{}/{}/{}", &s[6..8], &s[4..6], &s[0..4]))
}

fn sev_fr(v: &serde_json::Value) -> String {
    match v.as_str().unwrap_or("") {
        "critical" => "critique",
        "high" => "élevée",
        "medium" => "moyenne",
        "low" => "faible",
        _ => "information",
    }
    .into()
}

/// Tout ce que l'assistant peut dire de l'état de l'ordinateur.
fn gather_facts(engine: Option<Arc<Engine>>) -> Facts {
    let tz = TZ_MIN.load(Ordering::Relaxed);
    let cfg = read_config();
    let in_quarantine = Quarantine::open(quarantine_dir()).and_then(|q| q.contents()).unwrap_or_default();
    let quarantine_count = in_quarantine.entries.len() + in_quarantine.locked.len();
    let quarantine: Vec<QuarantineItem> = in_quarantine
        .entries
        .into_iter()
        .rev()
        .map(|e| QuarantineItem {
            name: e.original_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
            threat: e.rules.join(", "),
            time: e.quarantined_at,
            original: e.original_path.parent().map(|p| p.display().to_string()).unwrap_or_default(),
        })
        .collect();
    let recent = read_events(&["threat", "behavior", "self_protection", "exploit_behavior", "risky_file", "files_restored", "script_threat", "decoy_touched", "logon_attack", "posture_changed", "exfiltration_suspected", "scan_finished"], 40);
    let ov = crate::intel::overview_now();
    let ovj = serde_json::to_value(&ov).unwrap_or_default();
    let mut findings: Vec<FindingFacts> = ovj
        .get("findings")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter(|f| f.get("status").and_then(|s| s.as_str()).unwrap_or("open") == "open")
                .map(|f| {
                    let st = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let ex = f.get("explanation").cloned().unwrap_or_default();
                    let es = |k: &str| ex.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    FindingFacts {
                        title: st("title"),
                        what: es("what"),
                        why: es("why"),
                        benign: es("benign"),
                        todo: ex.get("todo").and_then(|t| t.as_array()).map(|t| t.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
                        exe: f.get("exe").and_then(|v| v.as_str()).map(String::from),
                        program: f.get("program").and_then(|v| v.as_str()).map(String::from),
                        remote: f.get("domain").and_then(|v| v.as_str()).or_else(|| f.get("remote").and_then(|v| v.as_str())).map(String::from),
                        severity: sev_fr(f.get("severity").unwrap_or(&serde_json::Value::Null)),
                        confidence: f.get("confidence").and_then(|v| v.as_u64()).unwrap_or(0) as u8,
                        last_seen: f.get("last_seen").and_then(|v| v.as_u64()).unwrap_or(0),
                        count: f.get("count").and_then(|v| v.as_u64()).unwrap_or(0),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let rank = |s: &str| ["critique", "élevée", "moyenne", "faible", "information"].iter().position(|x| *x == s).unwrap_or(9);
    findings.sort_by_key(|f| (rank(&f.severity), std::cmp::Reverse(f.last_seen)));
    let posture: serde_json::Value = std::fs::read(data_dir().join("posture.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let now = nguba_net::now_secs() as i64 + tz as i64 * 60;
    let secs = now.rem_euclid(86_400);
    Facts {
        service: elevate::service_state(),
        rules: engine.as_ref().map(|e| e.rule_count()),
        rules_date: engine.as_ref().and_then(|e| rules_date(e.rules_version())),
        rules_version: engine.as_ref().map(|e| e.rules_version().to_string()),
        engine_error: None,
        quarantine_count,
        quarantine,
        threats_total: read_threat_events().len(),
        recent,
        network_level: Some(ov.level_label.to_string()),
        network_open: ov.open,
        network_programs: ov.programs.len(),
        network_connections: ov.stats.connections,
        findings,
        posture: posture.get("level").and_then(|l| l.as_str()).map(String::from),
        posture_cause: posture.get("history").and_then(|h| h.as_array()).and_then(|h| h.last()).and_then(|c| c.get("cause")).and_then(|c| c.as_str()).map(String::from),
        clock: Some(format!("{} h {:02}", secs / 3600, (secs % 3600) / 60)),
        tz_offset_min: tz,
        version: Some(env!("CARGO_PKG_VERSION").into()),
        watch_paths: cfg.watch_paths.iter().map(|p| p.display().to_string()).collect(),
        auto_quarantine: cfg.auto_quarantine,
    }
}

fn handle(text: &str, source: Source, caller: Caller) -> Result<Reply, String> {
    let sh = shared().ok_or("Assistant non initialisé.")?;
    let engine = sh.engine.lock().unwrap().clone();
    let facts = gather_facts(engine);
    let r = sh.session.lock().unwrap().handle_as(text, source, caller, now_ms(), &facts);
    if matches!(r.action, Some(nguba_voice::UiAction::StopListening)) {
        let mut s = VoiceSettings::load();
        s.paused = true;
        let _ = s.save();
        // jamais depuis le fil d'écoute lui-même (il attendrait sa propre fin)
        std::thread::spawn(move || apply(&s));
    }
    Ok(r)
}

/// Démarre, redémarre ou arrête l'écoute du micro selon les réglages.
#[cfg(windows)]
fn apply(s: &VoiceSettings) {
    let Some(sh) = shared() else { return };
    let want = s.enabled && !s.paused;
    let old = {
        let mut l = sh.listener.lock().unwrap();
        let same = l.as_ref().is_some_and(|(cur, _)| cur.model == s.model && cur.mic == s.mic && cur.wake_word == s.wake_word);
        if want && same {
            return;
        }
        l.take()
    };
    if let Some((_, old)) = old {
        old.stop();
    }
    let _ = sh.app.emit("assistant-state", serde_json::json!({"listening": false}));
    if !want || sh.starting.swap(true, Ordering::SeqCst) {
        return;
    }
    let s = s.clone();
    std::thread::spawn(move || {
        let sh2 = sh.clone();
        let res = (|| -> Result<(), String> {
            let info = model::find(&s.model).ok_or("Modèle vocal inconnu.")?;
            let path = model::verified(&models_dir(), info)?;
            let stt = nguba_voice::stt::Transcriber::load(&path)?;
            // empreinte vocale : facultative (sans elle, aucune voix n'est reconnue comme propriétaire)
            let embedder = model::verified(&speaker_dir(), &speaker::MODEL).ok().and_then(|p| speaker::Embedder::load(&p).ok()).map(Arc::new);
            sh.voice_id.store(embedder.is_some(), Ordering::SeqCst);
            let wake_word = s.wake_word;
            let gate_sh = sh.clone();
            let gate = move || {
                if now_ms() < SPEAKING_UNTIL.load(Ordering::Relaxed) {
                    return false;
                }
                if wake_word || gate_sh.enroll.lock().unwrap().is_some() {
                    return true;
                }
                let sess = gate_sh.session.lock().unwrap();
                sess.is_listening(now_ms()) || sess.has_pending(now_ms())
            };
            let ev_sh = sh.clone();
            let listener = nguba_voice::listen::start(stt, embedder, s.mic.clone(), gate, move |ev| {
                use nguba_voice::listen::Event;
                match ev {
                    Event::Level(l) => {
                        let _ = ev_sh.app.emit("assistant-level", l);
                    }
                    Event::Busy(b) => {
                        let _ = ev_sh.app.emit("assistant-busy", b);
                    }
                    Event::Error(e) => {
                        let _ = ev_sh.app.emit("assistant-error", e);
                    }
                    Event::Heard { heard: h, voice, seconds } => {
                        if h.text.is_empty() || h.no_speech > 0.8 {
                            return;
                        }
                        // enregistrement de la voix du propriétaire : la phrase n'est pas une commande
                        {
                            let mut en = ev_sh.enroll.lock().unwrap();
                            if let Some(list) = en.as_mut() {
                                let ok = seconds >= 1.5 && voice.is_some();
                                if let (true, Some(v)) = (ok, voice) {
                                    list.push(v);
                                }
                                let _ = ev_sh.app.emit("assistant-enroll", serde_json::json!({"count": list.len(), "needed": owner::ENROLL_PHRASES.len(), "ok": ok, "heard": h.text}));
                                return;
                            }
                        }
                        let caller = caller_for(&ev_sh, voice.as_deref(), seconds);
                        if let Ok(r) = handle(&h.text, Source::Microphone, caller) {
                            if !r.ignored {
                                let _ = ev_sh.app.emit("assistant-reply", &r);
                            }
                        }
                    }
                }
            })?;
            *sh.listener.lock().unwrap() = Some((s.clone(), listener));
            Ok(())
        })();
        *sh2.error.lock().unwrap() = res.as_ref().err().cloned();
        sh2.starting.store(false, Ordering::SeqCst);
        let _ = sh2.app.emit("assistant-state", serde_json::json!({"listening": res.is_ok(), "error": res.err()}));
    });
}

#[cfg(not(windows))]
fn apply(_s: &VoiceSettings) {}

fn listening() -> bool {
    #[cfg(windows)]
    {
        shared().is_some_and(|sh| sh.listener.lock().unwrap().is_some())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn microphones() -> Vec<String> {
    #[cfg(windows)]
    {
        nguba_voice::listen::microphones()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[derive(Serialize)]
pub struct Overview {
    settings: VoiceSettings,
    models: Vec<serde_json::Value>,
    microphones: Vec<String>,
    listening: bool,
    starting: bool,
    error: Option<String>,
    /// La capture du micro n'existe que sous Windows.
    mic_supported: bool,
    /// Voix du propriétaire enregistrée (sans l'empreinte elle-même).
    owner: Option<serde_json::Value>,
    /// Modèle d'empreinte vocale.
    voice_model: serde_json::Value,
    /// Reconnaissance du propriétaire active.
    voice_id: bool,
    /// Phrases déjà enregistrées si un enregistrement de la voix est en cours.
    enrolling: Option<usize>,
    phrases: &'static [&'static str],
}

fn overview() -> Overview {
    let dir = models_dir();
    let sh = shared();
    Overview {
        settings: VoiceSettings::load(),
        models: MODELS.iter().map(|m| serde_json::json!({"info": m, "present": model::present(&dir, m)})).collect(),
        microphones: microphones(),
        listening: listening(),
        starting: sh.as_ref().is_some_and(|s| s.starting.load(Ordering::SeqCst)),
        error: sh.as_ref().and_then(|s| s.error.lock().unwrap().clone()),
        mic_supported: cfg!(windows),
        owner: sh.as_ref().and_then(|s| s.owner.lock().unwrap().as_ref().map(|p| serde_json::json!({"name": p.name, "created": p.created, "phrases": p.phrases, "quality": p.quality}))),
        voice_model: serde_json::json!({"info": speaker::MODEL, "present": model::present(&speaker_dir(), &speaker::MODEL)}),
        voice_id: sh.as_ref().is_some_and(|s| s.voice_id.load(Ordering::SeqCst)),
        enrolling: sh.as_ref().and_then(|s| s.enroll.lock().unwrap().as_ref().map(Vec::len)),
        phrases: owner::ENROLL_PHRASES,
    }
}

#[tauri::command]
pub async fn assistant_overview(tz: Option<i32>) -> Result<Overview, String> {
    if let Some(t) = tz {
        TZ_MIN.store(t, Ordering::Relaxed);
    }
    background(overview).await
}

#[tauri::command]
pub async fn assistant_save(settings: VoiceSettings) -> Result<Overview, String> {
    background(move || {
        let mut s = settings;
        s.rate = s.rate.clamp(0.6, 1.6);
        if model::find(&s.model).is_none() {
            s.model = "small".into();
        }
        s.save()?;
        apply(&s);
        Ok(overview())
    })
    .await?
}

/// Télécharge un modèle de transcription (progression : événement `assistant-download`).
#[tauri::command]
pub async fn assistant_download(app: AppHandle, id: String) -> Result<Overview, String> {
    background(move || {
        let (m, url) = if id == speaker::MODEL.id {
            (&speaker::MODEL, speaker::MODEL_URL.to_string())
        } else {
            let m = model::find(&id).ok_or("Modèle inconnu.")?;
            (m, model::url(m))
        };
        let mut last = 0u64;
        model::download_from(&url, &models_dir(), m, &mut |got, total| {
            if got - last >= 1_000_000 || got == total {
                last = got;
                let _ = app.emit("assistant-download", serde_json::json!({"id": m.id, "got": got, "total": total}));
            }
        })?;
        // le modèle sera chargé au prochain démarrage de l'écoute
        if m.id == speaker::MODEL.id {
            restart();
        }
        apply(&VoiceSettings::load());
        Ok(overview())
    })
    .await?
}

/// Question tapée, ou phrase dite après un clic sur le micro.
#[tauri::command]
pub async fn assistant_ask(text: String, spoken: Option<bool>, tz: Option<i32>) -> Result<Reply, String> {
    if let Some(t) = tz {
        TZ_MIN.store(t, Ordering::Relaxed);
    }
    let source = if spoken.unwrap_or(false) { Source::PushToTalk } else { Source::Typed };
    background(move || handle(&text, source, Caller::Local)).await?
}

/// Arrête puis relance l'écoute (après l'installation d'un modèle).
fn restart() {
    #[cfg(windows)]
    if let Some(sh) = shared() {
        let old = sh.listener.lock().unwrap().take();
        if let Some((_, l)) = old {
            l.stop();
        }
    }
    apply(&VoiceSettings::load());
}

/// Commence l'enregistrement de la voix du propriétaire : les phrases
/// suivantes servent à calculer son empreinte (elles ne sont pas des commandes).
#[tauri::command]
pub async fn assistant_enroll_start() -> Result<Overview, String> {
    background(|| {
        let sh = shared().ok_or("Assistant non initialisé.")?;
        if !listening() {
            return Err("Activez d'abord l'assistant vocal et vérifiez que le micro écoute.".to_string());
        }
        if !sh.voice_id.load(Ordering::SeqCst) {
            return Err("Téléchargez d'abord le modèle d'empreinte vocale.".to_string());
        }
        *sh.enroll.lock().unwrap() = Some(Vec::new());
        Ok(overview())
    })
    .await?
}

#[tauri::command]
pub async fn assistant_enroll_cancel() -> Result<Overview, String> {
    background(|| {
        if let Some(sh) = shared() {
            *sh.enroll.lock().unwrap() = None;
        }
        overview()
    })
    .await
}

/// Termine l'enregistrement : calcule l'empreinte et l'écrit dans le dossier
/// protégé de NGUBA (fenêtre d'autorisation administrateur de Windows).
#[tauri::command]
pub async fn assistant_enroll_finish(name: String) -> Result<Overview, String> {
    background(move || {
        let sh = shared().ok_or("Assistant non initialisé.")?;
        let list = sh.enroll.lock().unwrap().take().unwrap_or_default();
        let p = owner::enroll(&name, &list, nguba_net::now_secs())?;
        let replace = sh.owner.lock().unwrap().is_some();
        let code = p.encode();
        let mut args = vec!["voix-proprietaire", "definir", code.as_str()];
        if replace {
            args.push("--remplacer");
        }
        elevate::run_tool("nguba.exe", &args)?;
        reload_owner(&sh);
        if sh.owner.lock().unwrap().is_none() {
            return Err("L'empreinte n'a pas pu être enregistrée.".to_string());
        }
        Ok(overview())
    })
    .await?
}

/// L'interface commence (`on`) ou finit de parler.
#[tauri::command]
pub fn assistant_speaking(on: bool) {
    // pendant la parole (au plus une minute), puis encore un instant pour l'écho de la pièce
    SPEAKING_UNTIL.store(now_ms() + if on { 60_000 } else { 700 }, Ordering::Relaxed);
}

/// Bouton « Confirmer » / « Annuler » d'une action sensible.
#[tauri::command]
pub async fn assistant_resolve(confirm: bool) -> Result<Reply, String> {
    background(move || {
        let sh = shared().ok_or("Assistant non initialisé.")?;
        let r = sh.session.lock().unwrap().resolve(confirm, now_ms());
        Ok(r)
    })
    .await?
}

/// Clic sur le micro : l'assistant écoute la phrase suivante sans mot d'éveil ;
/// reprend aussi l'écoute si elle était en pause.
#[tauri::command]
pub async fn assistant_wake() -> Result<Overview, String> {
    background(|| {
        let mut s = VoiceSettings::load();
        if s.paused {
            s.paused = false;
            let _ = s.save();
            apply(&s);
        }
        if let Some(sh) = shared() {
            sh.session.lock().unwrap().wake(now_ms());
        }
        overview()
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reglages_par_defaut_desactive() {
        let s = VoiceSettings::default();
        assert!(!s.enabled, "l'assistant doit être désactivé par défaut");
        assert!(s.wake_word && s.speak);
        // anciens fichiers incomplets : valeurs par défaut pour le reste
        let s: VoiceSettings = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert!(s.enabled && s.model == "small");
    }

    #[test]
    fn date_des_signatures() {
        assert_eq!(rules_date(2026122001).as_deref(), Some("20/12/2026"));
        assert_eq!(rules_date(12), None);
    }
}

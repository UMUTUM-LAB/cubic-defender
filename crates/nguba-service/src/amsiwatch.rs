//! Analyse des scripts exécutés, via le fournisseur ETW de l'AMSI
//! (Microsoft-Antimalware-Scan-Interface, événement 1101).
//!
//! Chaque fois que PowerShell, Windows Script Host (VBScript, JScript), les
//! macros Office ou .NET demandent à l'AMSI d'analyser un contenu, Windows
//! publie aussi un événement ETW avec ce contenu **déjà désobfusqué**. NGUBA
//! l'analyse ([`nguba_behavior::script`] + règles YARA) et, si le script est
//! très dangereux, arrête le processus qui l'exécute.
//!
//! Limite : sans fournisseur AMSI enregistré (une DLL chargée dans chaque
//! processus, qui doit être signée pour certaines applications), on ne peut
//! pas **empêcher** l'exécution : la réaction a lieu juste après, en
//! général avant que le script ait fini (téléchargement, chiffrement...).
//!
//! NON TESTÉ sur un vrai Windows : code compilé seulement.

use crate::Sink;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use nguba_behavior::script;
use nguba_monitor::config::AdvancedConfig;
use nguba_monitor::{now_secs, MonitorEvent};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Microsoft-Antimalware-Scan-Interface.
const AMSI_PROVIDER: &str = "2A576B87-09A7-520E-C21A-4942F0271D67";
const SESSION: &str = "Nguba-Amsi";
/// Taille maximale d'un contenu analysé.
const MAX_CONTENT: usize = 4 * 1024 * 1024;

pub struct AmsiWatch {
    _trace: UserTrace,
}

pub fn stop_session() {
    let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
}

struct Raw {
    pid: u32,
    app: String,
    content_name: String,
    content: Vec<u8>,
}

pub fn start(cfg: &AdvancedConfig, extra_rules: Option<PathBuf>, sink: Sink) -> Option<AmsiWatch> {
    if !cfg.script_watch {
        return None;
    }
    stop_session();
    let (tx, rx) = mpsc::sync_channel::<Raw>(256);
    let own = std::process::id();
    let cb = move |record: &EventRecord, locator: &SchemaLocator| {
        if record.event_id() != 1101 {
            return;
        }
        let pid = record.process_id();
        if pid == own || pid == 0 {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else { return };
        let p = Parser::create(record, &schema);
        let content = p.try_parse::<Vec<u8>>("content").unwrap_or_default();
        if content.is_empty() || content.len() > MAX_CONTENT {
            return;
        }
        let app = p.try_parse::<String>("appname").unwrap_or_default();
        let content_name = p.try_parse::<String>("contentname").unwrap_or_default();
        // File pleine : on perd l'événement plutôt que de bloquer ETW.
        let _ = tx.try_send(Raw { pid, app, content_name, content });
    };
    let provider = Provider::by_guid(AMSI_PROVIDER).any(u64::MAX).level(0xff).add_callback(cb).build();
    let trace = match UserTrace::new().named(String::from(SESSION)).enable(provider).start_and_process() {
        Ok(t) => t,
        Err(e) => {
            sink(MonitorEvent::ScanError { path: "ETW AMSI".into(), error: format!("analyse des scripts indisponible : {e:?}") });
            return None;
        }
    };
    let block = cfg.script_block;
    let _ = std::thread::Builder::new().name("amsi-watch".into()).spawn(move || {
        // Règles YARA chargées à la première analyse (compilation en cache).
        let mut engine: Option<nguba_engine::Engine> = None;
        let mut recent: HashMap<(u32, String), Instant> = HashMap::new();
        while let Ok(r) = rx.recv() {
            let text = script::decode(&r.content);
            let mut a = script::analyze(&r.app, &text);
            if engine.is_none() {
                let data = nguba_monitor::config::data_dir();
                engine = match &extra_rules {
                    Some(dir) => nguba_engine::Engine::load(&data, Some(dir)).ok(),
                    None => nguba_engine::Engine::load_cached(&data, &data.join("rules-amsi.cache")).ok(),
                };
            }
            let rules: Vec<String> = engine
                .as_ref()
                .map(|e| {
                    // Le texte décodé (UTF-8) et le contenu brut : les règles visent l'un ou l'autre.
                    let mut d = e.scan_bytes(text.as_bytes()).unwrap_or_default();
                    d.extend(e.scan_bytes(&r.content).unwrap_or_default());
                    d
                })
                .unwrap_or_default()
                .into_iter()
                .map(|d| format!("{}:{}", d.namespace, d.rule))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            if !rules.is_empty() {
                a.score = a.score.max(script::BLOCK);
            }
            if a.score < script::ALERT {
                continue;
            }
            let image = crate::winetw::process_image(r.pid).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let mut actions = Vec::new();
            if block && a.score >= script::BLOCK {
                if nguba_behavior::exploit::is_critical_process(&image) {
                    actions.push("processus essentiel de Windows : non arrêté".into());
                } else {
                    match crate::winetw::kill(r.pid) {
                        Ok(()) => actions.push(format!("processus {} arrêté", r.pid)),
                        Err(e) => actions.push(format!("arrêt impossible : {e}")),
                    }
                }
            }
            // Un même script répété (boucle) n'est journalisé qu'une fois par minute.
            recent.retain(|_, t| t.elapsed() < Duration::from_secs(60));
            let key = (r.pid, a.excerpt.chars().take(80).collect::<String>());
            if actions.is_empty() && recent.contains_key(&key) {
                continue;
            }
            recent.insert(key, Instant::now());
            sink(MonitorEvent::ScriptThreat {
                time: now_secs(),
                pid: r.pid,
                app: r.app,
                image,
                content_name: r.content_name,
                score: a.score,
                reasons: a.reasons.into_iter().map(|x| x.text).collect(),
                rules,
                excerpt: a.excerpt,
                actions,
            });
        }
    });
    Some(AmsiWatch { _trace: trace })
}

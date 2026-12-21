//! Écoute du micro (Windows, WASAPI via cpal) : son → phrases → texte.
//!
//! Le son reste en mémoire le temps d'être transcrit, puis est oublié ; il
//! n'est jamais écrit sur le disque ni envoyé sur le réseau.

use crate::speaker::Embedder;
use crate::stt::{Heard, Transcriber};
use crate::vad::{Params, Resampler, Vad};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

/// Ce que l'écoute signale à l'interface.
pub enum Event {
    /// Niveau du micro (0-1), quelques fois par seconde.
    Level(f32),
    /// Une phrase a commencé / est en cours de transcription.
    Busy(bool),
    /// Phrase transcrite, avec l'empreinte de la voix (si le modèle est installé) et sa durée.
    Heard { heard: Heard, voice: Option<Vec<f32>>, seconds: f32 },
    Error(String),
}

/// Écoute en cours ; s'arrête quand on la lâche ou avec [`Listener::stop`].
pub struct Listener {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Listener {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Noms des micros disponibles.
pub fn microphones() -> Vec<String> {
    let host = cpal::default_host();
    host.input_devices().map(|it| it.filter_map(|d| device_name(&d)).collect()).unwrap_or_default()
}

fn device_name(d: &cpal::Device) -> Option<String> {
    d.description().ok().map(|x| x.name().to_string())
}

/// Démarre l'écoute. `mic` : nom du micro (vide = micro par défaut).
/// `gate` dit si une phrase doit être transcrite (mode « bouton seulement » :
/// rien n'est transcrit tant que le bouton n'a pas été pressé).
pub fn start(mut stt: Transcriber, embedder: Option<Arc<Embedder>>, mic: String, gate: impl Fn() -> bool + Send + 'static, on_event: impl Fn(Event) + Send + 'static) -> Result<Listener, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let thread = std::thread::Builder::new()
        .name("nguba-voix".into())
        .spawn(move || {
            let host = cpal::default_host();
            let device = if mic.is_empty() {
                host.default_input_device()
            } else {
                host.input_devices().ok().and_then(|mut it| it.find(|d| device_name(d).is_some_and(|n| n == mic))).or_else(|| host.default_input_device())
            };
            let Some(device) = device else {
                let _ = ready_tx.send(Err("Aucun micro trouvé. Branchez un micro ou un casque, puis réessayez.".into()));
                return;
            };
            let cfg = match device.default_input_config() {
                Ok(c) => c,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("Micro inutilisable : {e}")));
                    return;
                }
            };
            let (tx, rx) = mpsc::sync_channel::<Vec<f32>>(256);
            let err_cb = |e: cpal::Error| eprintln!("micro : {e}");
            let stream_cfg: cpal::StreamConfig = cfg.into();
            let rate = stream_cfg.sample_rate;
            let channels = stream_cfg.channels;
            let built = match cfg.sample_format() {
                cpal::SampleFormat::F32 => device.build_input_stream(stream_cfg, move |d: &[f32], _: &_| { let _ = tx.try_send(d.to_vec()); }, err_cb, None),
                cpal::SampleFormat::I16 => device.build_input_stream(stream_cfg, move |d: &[i16], _: &_| { let _ = tx.try_send(d.iter().map(|x| *x as f32 / 32768.0).collect()); }, err_cb, None),
                cpal::SampleFormat::U16 => device.build_input_stream(stream_cfg, move |d: &[u16], _: &_| { let _ = tx.try_send(d.iter().map(|x| (*x as f32 - 32768.0) / 32768.0).collect()); }, err_cb, None),
                cpal::SampleFormat::I32 => device.build_input_stream(stream_cfg, move |d: &[i32], _: &_| { let _ = tx.try_send(d.iter().map(|x| *x as f32 / 2_147_483_648.0).collect()); }, err_cb, None),
                f => {
                    let _ = ready_tx.send(Err(format!("Format de micro non pris en charge : {f:?}")));
                    return;
                }
            };
            let stream = match built.and_then(|s| s.play().map(|_| s)) {
                Ok(s) => s,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("Accès au micro refusé ou impossible : {e}. Vérifiez Paramètres Windows > Confidentialité > Microphone.")));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            let mut rs = Resampler::new(rate, channels);
            let mut vad = Vad::new(Params::default());
            let mut last_level = std::time::Instant::now();
            let mut was_speaking = false;
            while !stop2.load(Ordering::Relaxed) {
                let Ok(chunk) = rx.recv_timeout(Duration::from_millis(200)) else { continue };
                let mono = rs.process(&chunk);
                for utt in vad.push(&mono) {
                    if !gate() {
                        continue;
                    }
                    on_event(Event::Busy(true));
                    let seconds = utt.len() as f32 / crate::vad::RATE as f32;
                    // empreinte de la voix calculée en même temps que la transcription
                    let (text, voice) = std::thread::scope(|sc| {
                        let emb = embedder.as_ref().map(|e| sc.spawn(|| e.embed(&utt).ok()));
                        let t = stt.transcribe(&utt);
                        (t, emb.and_then(|h| h.join().ok().flatten()))
                    });
                    match text {
                        Ok(heard) => on_event(Event::Heard { heard, voice, seconds }),
                        Err(e) => on_event(Event::Error(e)),
                    }
                    on_event(Event::Busy(false));
                    // le son entendu pendant la transcription est jeté (pas de retard qui s'accumule)
                    while rx.try_recv().is_ok() {}
                }
                if vad.speaking() != was_speaking {
                    was_speaking = vad.speaking();
                }
                if last_level.elapsed() >= Duration::from_millis(150) {
                    on_event(Event::Level(if was_speaking { vad.level.max(0.05) } else { vad.level }));
                    last_level = std::time::Instant::now();
                }
            }
            drop(stream);
        })
        .map_err(|e| e.to_string())?;
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => Ok(Listener { stop, thread: Some(thread) }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("Le micro ne répond pas.".into()),
    }
}

//! Transcription locale avec whisper.cpp (via whisper-rs).

use crate::intent::TRANSCRIPTION_HINT;
use std::path::Path;
use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters, WhisperState};

pub struct Transcriber {
    state: WhisperState,
    threads: i32,
    /// Contexte audio réduit à la durée de la phrase (bien plus rapide).
    pub fast: bool,
}

/// Texte reconnu et probabilité que ce ne soit pas de la parole (0-1).
#[derive(Debug, Clone)]
pub struct Heard {
    pub text: String,
    pub no_speech: f32,
}

impl Transcriber {
    /// Charge un modèle **déjà vérifié** (voir [`crate::model::verified`]).
    pub fn load(model: &Path) -> Result<Self, String> {
        let ctx = WhisperContext::new_with_params(model, WhisperContextParameters::default()).map_err(|e| format!("Modèle vocal illisible : {e}"))?;
        let state = ctx.create_state().map_err(|e| format!("Modèle vocal inutilisable : {e}"))?;
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        // Jamais plus de la moitié des cœurs : l'ordinateur reste fluide.
        let threads = (cores / 2).clamp(1, 4) as i32;
        Ok(Self { state, threads, fast: true })
    }

    /// Transcrit une phrase (16 kHz, mono, f32).
    pub fn transcribe(&mut self, audio: &[f32]) -> Result<Heard, String> {
        let mut p = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
        p.set_language(Some("fr"));
        p.set_initial_prompt(TRANSCRIPTION_HINT);
        p.set_n_threads(self.threads);
        p.set_no_context(true);
        p.set_single_segment(true);
        p.set_no_timestamps(true);
        p.set_suppress_blank(true);
        p.set_suppress_nst(true);
        p.set_temperature(0.0);
        p.set_print_special(false);
        p.set_print_progress(false);
        p.set_print_realtime(false);
        p.set_print_timestamps(false);
        // whisper attend au moins une seconde de son : on complète par du silence.
        let mut buf;
        let audio = if audio.len() < 16_000 + 1_600 {
            buf = audio.to_vec();
            buf.resize(16_000 + 1_600, 0.0);
            &buf[..]
        } else {
            audio
        };
        if self.fast {
            // whisper encode toujours 30 s (1500 trames) ; on se limite à la phrase + une marge.
            let ctx = (audio.len() * 50 / 16_000 + 64).clamp(256, 1500);
            p.set_audio_ctx(ctx as i32);
        }
        self.state.full(p, audio).map_err(|e| format!("Transcription impossible : {e}"))?;
        let mut text = String::new();
        let mut no_speech = 0f32;
        for seg in self.state.as_iter() {
            text.push_str(&seg.to_str_lossy().map_err(|e| e.to_string())?);
            no_speech = no_speech.max(seg.no_speech_probability());
        }
        Ok(Heard { text: clean(&text), no_speech })
    }
}

/// Retire les « hallucinations » classiques de whisper sur du bruit.
pub fn clean(t: &str) -> String {
    let t = t.trim();
    let low = t.to_lowercase();
    const JUNK: &[&str] = &["sous-titres réalisés par", "sous-titrage", "merci d'avoir regardé", "abonnez-vous", "amara.org", "[musique]", "(musique)", "[rires]", "...", "♪"];
    if low.is_empty() || JUNK.iter().any(|j| low.contains(j)) && low.len() < 80 {
        return String::new();
    }
    t.to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn hallucinations_filtrees() {
        assert_eq!(super::clean(" Sous-titres réalisés par la communauté d'Amara.org "), "");
        assert_eq!(super::clean(" Nguba, état de la protection. "), "Nguba, état de la protection.");
    }
}

//! Découpage du son du micro en phrases, par l'énergie du signal.
//!
//! Le bruit de fond est appris en continu (moyenne lente) ; une phrase commence
//! quand le niveau dépasse nettement ce bruit et finit après un court silence.
//! Seules les phrases (de 0,4 à 8 secondes) sont transcrites : le reste du
//! temps, la transcription ne coûte rien.

/// Fréquence attendue (celle de whisper).
pub const RATE: usize = 16_000;
const FRAME: usize = RATE / 50; // 20 ms

#[derive(Debug, Clone)]
pub struct Params {
    /// Facteur au-dessus du bruit de fond pour considérer qu'on parle.
    pub ratio: f32,
    /// Niveau minimal absolu (RMS) d'une voix.
    pub min_level: f32,
    /// Silence qui clôt une phrase.
    pub end_silence_ms: usize,
    pub min_speech_ms: usize,
    pub max_utterance_ms: usize,
    pub preroll_ms: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self { ratio: 3.0, min_level: 0.004, end_silence_ms: 700, min_speech_ms: 350, max_utterance_ms: 8_000, preroll_ms: 300 }
    }
}

pub struct Vad {
    p: Params,
    noise: f32,
    pending: Vec<f32>,
    preroll: std::collections::VecDeque<f32>,
    current: Vec<f32>,
    in_speech: bool,
    voiced_frames: usize,
    silent_frames: usize,
    loud_run: usize,
    /// Niveau de la dernière trame (pour l'indicateur dans l'interface), 0-1.
    pub level: f32,
}

impl Vad {
    pub fn new(p: Params) -> Self {
        Self { p, noise: 0.002, pending: Vec::new(), preroll: Default::default(), current: Vec::new(), in_speech: false, voiced_frames: 0, silent_frames: 0, loud_run: 0, level: 0.0 }
    }

    fn ms_to_frames(ms: usize) -> usize {
        ms.div_ceil(20)
    }

    /// Ajoute du son (16 kHz, mono) ; renvoie les phrases terminées.
    pub fn push(&mut self, samples: &[f32]) -> Vec<Vec<f32>> {
        self.pending.extend_from_slice(samples);
        let mut out = Vec::new();
        let mut start = 0;
        while self.pending.len() - start >= FRAME {
            let frame: Vec<f32> = self.pending[start..start + FRAME].to_vec();
            start += FRAME;
            if let Some(u) = self.frame(&frame) {
                out.push(u);
            }
        }
        self.pending.drain(..start);
        out
    }

    fn frame(&mut self, f: &[f32]) -> Option<Vec<f32>> {
        let rms = (f.iter().map(|x| x * x).sum::<f32>() / f.len() as f32).sqrt();
        self.level = (rms * 10.0).min(1.0);
        let threshold = (self.noise * self.p.ratio).max(self.p.min_level);
        let loud = rms > threshold;
        if !self.in_speech {
            // bruit de fond : moyenne lente, seulement hors parole
            if !loud {
                self.noise = self.noise * 0.98 + rms * 0.02;
            } else {
                self.noise = self.noise * 0.999 + rms * 0.001;
            }
            self.loud_run = if loud { self.loud_run + 1 } else { 0 };
            self.preroll.extend(f.iter().copied());
            let keep = Self::ms_to_frames(self.p.preroll_ms) * FRAME;
            while self.preroll.len() > keep {
                self.preroll.pop_front();
            }
            if self.loud_run >= 3 {
                self.in_speech = true;
                self.current = self.preroll.drain(..).collect();
                self.voiced_frames = self.loud_run;
                self.silent_frames = 0;
            }
            return None;
        }
        self.current.extend_from_slice(f);
        if loud {
            self.voiced_frames += 1;
            self.silent_frames = 0;
        } else {
            self.silent_frames += 1;
        }
        let too_long = self.current.len() >= self.p.max_utterance_ms * RATE / 1000;
        if self.silent_frames >= Self::ms_to_frames(self.p.end_silence_ms) || too_long {
            self.in_speech = false;
            self.loud_run = 0;
            let u = std::mem::take(&mut self.current);
            if self.voiced_frames >= Self::ms_to_frames(self.p.min_speech_ms) {
                return Some(u);
            }
        }
        None
    }

    /// Une phrase est-elle en cours ?
    pub fn speaking(&self) -> bool {
        self.in_speech
    }
}

/// Convertit un son quelconque (canaux entrelacés, fréquence `rate`) en mono 16 kHz.
pub struct Resampler {
    channels: usize,
    step: f64,
    pos: f64,
    last: f32,
}

impl Resampler {
    pub fn new(rate: u32, channels: u16) -> Self {
        Self { channels: channels.max(1) as usize, step: rate as f64 / RATE as f64, pos: 0.0, last: 0.0 }
    }

    pub fn process(&mut self, interleaved: &[f32]) -> Vec<f32> {
        let mono: Vec<f32> = interleaved.chunks(self.channels).map(|c| c.iter().sum::<f32>() / c.len() as f32).collect();
        let mut out = Vec::with_capacity((mono.len() as f64 / self.step) as usize + 1);
        // interpolation linéaire, en moyennant les échantillons sautés (filtre simple anti-repliement)
        while self.pos < mono.len() as f64 {
            let i = self.pos.floor() as usize;
            let frac = (self.pos - i as f64) as f32;
            let a = if i == 0 { self.last } else { mono[i - 1] };
            let b = mono[i];
            let span = self.step.ceil() as usize;
            let lo = i.saturating_sub(span / 2);
            let hi = (i + span / 2 + 1).min(mono.len());
            let avg = mono[lo..hi].iter().sum::<f32>() / (hi - lo) as f32;
            let lin = a + (b - a) * frac;
            out.push(if self.step > 1.5 { avg } else { lin });
            self.pos += self.step;
        }
        self.pos -= mono.len() as f64;
        if let Some(l) = mono.last() {
            self.last = *l;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(ms: usize, amp: f32) -> Vec<f32> {
        (0..ms * RATE / 1000).map(|i| amp * (i as f32 * 0.07).sin()).collect()
    }

    fn noise(ms: usize, amp: f32) -> Vec<f32> {
        let mut x: u32 = 12345;
        (0..ms * RATE / 1000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                amp * ((x >> 16) as f32 / 32768.0 - 1.0)
            })
            .collect()
    }

    #[test]
    fn une_phrase_entre_deux_silences() {
        let mut v = Vad::new(Params::default());
        let mut all = noise(1000, 0.001);
        all.extend(tone(1200, 0.2));
        all.extend(noise(1000, 0.001));
        let mut out = Vec::new();
        for c in all.chunks(480) {
            out.extend(v.push(c));
        }
        assert_eq!(out.len(), 1);
        let secs = out[0].len() as f32 / RATE as f32;
        assert!((1.4..2.3).contains(&secs), "{secs}");
    }

    #[test]
    fn bruit_et_clics_ignores() {
        let mut v = Vad::new(Params::default());
        let mut all = noise(2000, 0.002);
        all.extend(tone(100, 0.3)); // clic
        all.extend(noise(2000, 0.002));
        assert!(all.chunks(320).flat_map(|c| v.push(c)).next().is_none());
    }

    #[test]
    fn phrase_trop_longue_coupee() {
        let mut v = Vad::new(Params::default());
        let mut all = noise(500, 0.001);
        all.extend(tone(20_000, 0.2));
        let out: Vec<_> = all.chunks(1600).flat_map(|c| v.push(c)).collect();
        assert!(out.len() >= 2);
        assert!(out[0].len() <= 8 * RATE + 2 * FRAME);
    }

    #[test]
    fn reechantillonnage_48k_stereo() {
        let mut r = Resampler::new(48_000, 2);
        let input: Vec<f32> = (0..48_000 * 2).map(|i| if i % 2 == 0 { 0.5 } else { 0.1 }).collect();
        let mut out = Vec::new();
        for c in input.chunks(960) {
            out.extend(r.process(c));
        }
        assert!((out.len() as i64 - 16_000).abs() <= 2, "{}", out.len());
        assert!(out.iter().skip(5).all(|x| (x - 0.3).abs() < 1e-3));
    }
}

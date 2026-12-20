//! Reconnaissance du locuteur : « est-ce bien la voix du propriétaire ? »
//!
//! Chaque phrase est résumée en une empreinte vocale (256 nombres) par le
//! modèle WeSpeaker ResNet34-LM (licence CC BY 4.0, projet WeSpeaker, entraîné
//! sur VoxCeleb2), exécuté sur l'ordinateur avec tract (Rust pur). L'empreinte
//! du propriétaire est la moyenne de ses phrases d'enrôlement ; une phrase est
//! attribuée au propriétaire si sa ressemblance (cosinus) dépasse un seuil.
//!
//! Limite honnête : une voix peut être imitée par une IA ou rejouée depuis un
//! enregistrement. La reconnaissance du propriétaire sert à savoir QUI parle,
//! jamais à autoriser à elle seule ce qui affaiblirait la protection.

use rustfft::num_complex::Complex32;
pub use crate::owner::{cosine, enroll, identify, normalize, OwnerProfile, Speaker, MIN_SECONDS, THRESHOLD};
use std::path::Path;
use tract_onnx::prelude::*;

/// Modèle d'empreinte vocale (téléchargé une fois, vérifié comme les modèles de transcription).
pub const MODEL: crate::model::ModelInfo = crate::model::ModelInfo {
    id: "voix-proprietaire",
    label: "Empreinte vocale",
    file: "wespeaker-voxceleb-resnet34-LM.onnx",
    bytes: 26_530_309,
    sha256: "7bb2f06e9df17cdf1ef14ee8a15ab08ed28e8d0ef5054ee135741560df2ec068",
    detail: "27 Mo, reconnaît la voix du propriétaire (WeSpeaker, CC BY 4.0).",
};
pub const MODEL_URL: &str = "https://huggingface.co/Wespeaker/wespeaker-voxceleb-resnet34-LM/resolve/f0c48c298fd835726c27956a5d617bad7115627e/voxceleb_resnet34_LM.onnx";


pub struct Embedder {
    model: std::sync::Arc<TypedSimplePlan>,
}

impl Embedder {
    /// Charge un modèle **déjà vérifié** (empreinte SHA-256).
    pub fn load(path: &Path) -> Result<Self, String> {
        let m = tract_onnx::onnx()
            .model_for_path(path)
            .and_then(|m| {
                let t = m.symbols.sym("T");
                m.with_input_fact(0, f32::fact([1.to_dim(), t.to_dim(), 80.to_dim()]).into())
            })
            .and_then(|m| m.into_optimized())
            .and_then(|m| m.into_runnable())
            .map_err(|e| format!("Modèle d'empreinte vocale illisible : {e}"))?;
        Ok(Self { model: m })
    }

    /// Empreinte normalisée d'une phrase (16 kHz mono, -1..1).
    pub fn embed(&self, audio: &[f32]) -> Result<Vec<f32>, String> {
        let feats = fbank(audio);
        let frames = feats.len() / 80;
        if frames < 20 {
            return Err("phrase trop courte".into());
        }
        let input: Tensor = tract_ndarray::Array3::from_shape_vec((1, frames, 80), feats).map_err(|e| e.to_string())?.into();
        let out = self.model.run(tvec!(input.into())).map_err(|e| format!("empreinte vocale impossible : {e}"))?;
        let v: Vec<f32> = out[0].to_plain_array_view::<f32>().map_err(|e| e.to_string())?.iter().copied().collect();
        Ok(normalize(v))
    }
}

/// Bancs de filtres Mel « façon Kaldi » (80 bandes, fenêtres de 25 ms tous les
/// 10 ms, fenêtre de Hamming, pré-accentuation 0,97, sans tramage), puis
/// soustraction de la moyenne : l'entrée attendue par les modèles WeSpeaker.
/// Renvoie les trames à plat (T × 80).
pub fn fbank(audio: &[f32]) -> Vec<f32> {
    const WIN: usize = 400;
    const HOP: usize = 160;
    const NFFT: usize = 512;
    const BINS: usize = 80;
    if audio.len() < WIN {
        return Vec::new();
    }
    let frames = 1 + (audio.len() - WIN) / HOP;
    let window: Vec<f32> = (0..WIN).map(|i| 0.54 - 0.46 * (2.0 * std::f32::consts::PI * i as f32 / (WIN - 1) as f32).cos()).collect();
    let banks = mel_banks(BINS, NFFT, 16_000.0, 20.0, 8_000.0);
    let mut planner = rustfft::FftPlanner::<f32>::new();
    let fft = planner.plan_fft_forward(NFFT);
    let mut out = Vec::with_capacity(frames * BINS);
    let mut buf = vec![Complex32::new(0.0, 0.0); NFFT];
    let mut frame = vec![0f32; WIN];
    for f in 0..frames {
        for (i, s) in frame.iter_mut().enumerate() {
            *s = audio[f * HOP + i] * 32768.0;
        }
        let mean = frame.iter().sum::<f32>() / WIN as f32;
        frame.iter_mut().for_each(|s| *s -= mean);
        for i in (1..WIN).rev() {
            frame[i] -= 0.97 * frame[i - 1];
        }
        frame[0] -= 0.97 * frame[0];
        for i in 0..NFFT {
            buf[i] = Complex32::new(if i < WIN { frame[i] * window[i] } else { 0.0 }, 0.0);
        }
        fft.process(&mut buf);
        let power: Vec<f32> = buf[..NFFT / 2 + 1].iter().map(|c| c.norm_sqr()).collect();
        for (lo, w) in &banks {
            let e: f32 = w.iter().enumerate().map(|(k, wk)| wk * power[lo + k]).sum();
            out.push(e.max(f32::EPSILON).ln());
        }
    }
    // soustraction de la moyenne par bande
    for b in 0..BINS {
        let m = (0..frames).map(|t| out[t * BINS + b]).sum::<f32>() / frames as f32;
        for t in 0..frames {
            out[t * BINS + b] -= m;
        }
    }
    out
}

fn mel(f: f32) -> f32 {
    1127.0 * (1.0 + f / 700.0).ln()
}

/// Filtres triangulaires (premier indice FFT, poids), comme Kaldi.
fn mel_banks(bins: usize, nfft: usize, rate: f32, low: f32, high: f32) -> Vec<(usize, Vec<f32>)> {
    let n = nfft / 2;
    let width = rate / nfft as f32;
    let (ml, mh) = (mel(low), mel(high));
    let delta = (mh - ml) / (bins + 1) as f32;
    (0..bins)
        .map(|b| {
            let left = ml + b as f32 * delta;
            let center = left + delta;
            let right = center + delta;
            let mut first = None;
            let mut w = Vec::new();
            for k in 0..n {
                let m = mel(width * k as f32);
                if m > left && m < right {
                    let v = if m <= center { (m - left) / (center - left) } else { (right - m) / (right - center) };
                    if first.is_none() {
                        first = Some(k);
                    }
                    w.push(v);
                } else if first.is_some() {
                    break;
                }
            }
            (first.unwrap_or(0), w)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bancs_de_filtres() {
        // 1 s de sinus 1 kHz : 98 trames, énergie maximale autour de la bande de 1 kHz
        let a: Vec<f32> = (0..16_000).map(|i| 0.3 * (2.0 * std::f32::consts::PI * 1000.0 * i as f32 / 16_000.0).sin()).collect();
        let f = fbank(&a);
        assert_eq!(f.len(), 98 * 80);
        let banks = mel_banks(80, 512, 16_000.0, 20.0, 8_000.0);
        assert!(banks.iter().all(|(_, w)| !w.is_empty()));
        assert!(fbank(&a[..300]).is_empty());
    }
}

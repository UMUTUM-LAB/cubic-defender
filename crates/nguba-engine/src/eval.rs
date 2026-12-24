//! Banc d'évaluation reproductible : taux de détection, faux positifs et débit.
//!
//! - **Contrôles intégrés** : fichiers de test fabriqués en mémoire (EICAR et
//!   ses variantes autorisées, programmes PE construits pour imiter un
//!   logiciel malveillant empaqueté). Ils doivent tous être détectés.
//! - **Corpus sain** (dossiers fournis) : tout fichier détecté est un faux
//!   positif ; un exécutable au score de risque élevé est un faux positif du
//!   score.
//! - **Corpus malveillant** (facultatif, dossiers fournis) : taux de
//!   détection par les règles, par le score de risque, et combiné.
//! - **Débit** : première passe complète, puis seconde passe avec le cache
//!   des verdicts (mesure le gain sur une analyse répétée).
//!
//! Aucun échantillon malveillant n'est fourni avec NGUBA : le corpus
//! malveillant se constitue à part, dans une machine virtuelle isolée.

use crate::{risk, Engine, ScanEvent};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct Control {
    pub name: String,
    pub expected: &'static str,
    pub detected: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FalsePositive {
    pub path: PathBuf,
    /// Règles déclenchées, ou `score de risque N`.
    pub why: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Corpus {
    pub files: u64,
    pub bytes: u64,
    pub pe_files: u64,
    pub errors: u64,
    pub skipped: u64,
    /// Fichiers reconnus par les règles.
    pub rule_hits: u64,
    /// Exécutables au score de risque élevé.
    pub risk_high: u64,
    /// Exécutables au score moyen.
    pub risk_medium: u64,
    /// Exécutables jugés très suspects par le modèle d'apprentissage.
    pub ml_high: u64,
    /// Exécutables jugés suspects (ou plus) par le modèle d'apprentissage.
    pub ml_medium: u64,
    /// Reconnus par les règles OU score élevé.
    pub combined_hits: u64,
    /// Répartition des scores par tranche de 10 (0-9, 10-19...).
    pub risk_histogram: [u64; 11],
    /// Règles les plus déclenchées.
    pub top_rules: Vec<(String, u64)>,
    /// Exemples (au plus 200).
    pub samples: Vec<FalsePositive>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Throughput {
    pub files: u64,
    pub megabytes: f64,
    pub first_pass_secs: f64,
    pub second_pass_secs: f64,
    pub second_pass_cached: u64,
    pub files_per_sec: f64,
    pub mb_per_sec: f64,
    pub speedup: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalReport {
    pub version: &'static str,
    pub rules: usize,
    pub rules_version: u64,
    pub controls: Vec<Control>,
    pub benign: Option<Corpus>,
    pub malicious: Option<Corpus>,
    pub throughput: Option<Throughput>,
    /// Faux positifs (règles) sur le corpus sain, en %.
    pub fp_rate_rules: Option<f64>,
    /// Faux positifs du score de risque sur les exécutables sains, en %.
    pub fp_rate_risk: Option<f64>,
    /// Détection combinée sur le corpus malveillant, en %.
    pub detection_rate: Option<f64>,
}

fn pct(a: u64, b: u64) -> Option<f64> {
    (b > 0).then_some(a as f64 * 100.0 / b as f64)
}

fn eicar() -> Vec<u8> {
    let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
    let b = "ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}

fn xorshift_bytes(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Contrôles intégrés : ce que NGUBA doit toujours reconnaître (et ne pas reconnaître).
pub fn controls(engine: &Engine) -> Vec<Control> {
    let mut out = Vec::new();
    let mut yara = |name: &str, data: Vec<u8>, expect: bool| {
        let d = engine.scan_bytes(&data).unwrap_or_default();
        out.push(Control {
            name: name.into(),
            expected: if expect { "détecté" } else { "sain" },
            detected: !d.is_empty() == expect,
            detail: if d.is_empty() { "aucune règle".into() } else { d.iter().map(|x| x.rule.clone()).collect::<Vec<_>>().join(", ") },
        });
    };
    yara("EICAR standard", eicar(), true);
    let mut e = eicar();
    e.extend_from_slice(b"   \r\n\t ");
    yara("EICAR suivi d'espaces (autorisé par la norme)", e, true);
    let mut e = eicar();
    e.extend(std::iter::repeat_n(b' ', 58));
    e.extend_from_slice(b"\r\n");
    yara("EICAR de 128 octets (limite de la norme)", e, true);
    let mut late = b"AAAA".to_vec();
    late.extend(eicar());
    yara("EICAR au milieu d'un fichier (doit rester sain)", late, false);
    yara("Texte ordinaire (doit rester sain)", b"Bonjour, ceci est une lettre ordinaire.\r\n".to_vec(), false);
    yara("Fichier vide (doit rester sain)", Vec::new(), false);
    yara("Octets aléatoires 1 Mo (doit rester sain)", xorshift_bytes(1 << 20, 7), false);

    // Score de risque : programmes construits pour imiter des cas typiques.
    let mut risk_case = |name: &str, file: &str, loc: &str, data: Vec<u8>, min: u32, max: u32| {
        let r = risk::assess_bytes(file, loc, &data);
        let (ok, detail) = match &r {
            Some(r) => (r.score >= min && r.score <= max, format!("score {} ({})", r.score, r.level)),
            None => (false, "non reconnu comme exécutable".into()),
        };
        out.push(Control {
            name: name.into(),
            expected: if min >= risk::HIGH { "score élevé" } else if min >= risk::MEDIUM { "score moyen ou élevé" } else { "score faible ou moyen" },
            detected: ok,
            detail,
        });
    };
    risk_case(
        "PE empaqueté UPX, chiffré, nom « facture.pdf.exe » dans Temp",
        "facture.pdf.exe",
        r"C:\Users\a\AppData\Local\Temp",
        crate::risk::synthetic_pe(b"UPX1\0\0\0\0", &xorshift_bytes(16384, 99), &[]),
        risk::HIGH,
        100,
    );
    risk_case(
        "PE injecteur (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread) non signé",
        "outil.exe",
        r"C:\Users\a\Downloads",
        crate::risk::synthetic_pe(
            b".text\0\0\0",
            &[0x90; 4096],
            &[("kernel32.dll", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"])],
        ),
        risk::MEDIUM,
        100,
    );
    risk_case(
        "PE ordinaire (code non chiffré, imports courants)",
        "outil.exe",
        r"C:\Program Files\Outil",
        crate::risk::synthetic_pe(
            b".text\0\0\0",
            &[0x90; 8192],
            &[("kernel32.dll", &["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError", "ExitProcess", "HeapAlloc", "HeapFree", "GetProcessHeap"]), ("user32.dll", &["MessageBoxW", "CreateWindowExW"])],
        ),
        0,
        risk::HIGH - 1,
    );
    out
}

/// Analyse un corpus : règles + score de risque pour chaque exécutable.
fn run_corpus(engine: &Engine, roots: &[PathBuf], cancel: &AtomicBool, keep_hits: bool) -> Corpus {
    let mut c = Corpus::default();
    let mut rules: BTreeMap<String, u64> = BTreeMap::new();
    engine.scan_targets(roots, &[], crate::default_threads().max(2), cancel, |ev| match ev {
        ScanEvent::Scanned(r) => {
            c.files += 1;
            c.bytes += r.size;
            let mut why: Vec<String> = r.detections.iter().map(|d| format!("{}:{}", d.namespace, d.rule)).collect();
            if !r.detections.is_empty() {
                c.rule_hits += 1;
                for d in &r.detections {
                    *rules.entry(format!("{}:{}", d.namespace, d.rule)).or_default() += 1;
                }
            }
            let mut high = false;
            if let Some(rr) = risk::assess_file(&r.path) {
                c.pe_files += 1;
                c.risk_histogram[(rr.score / 10).min(10) as usize] += 1;
                if let Some(o) = &rr.ml {
                    if o.level != "faible" {
                        c.ml_medium += 1;
                    }
                    if o.level == "eleve" {
                        c.ml_high += 1;
                        why.push(format!("modèle d'apprentissage {} : probabilité {:.3}", o.model, o.probability));
                    }
                }
                if rr.score >= risk::HIGH {
                    high = true;
                    c.risk_high += 1;
                    why.push(format!(
                        "score de risque {} ({})",
                        rr.score,
                        rr.reasons.iter().filter(|x| x.points > 0).map(|x| x.text.as_str()).take(3).collect::<Vec<_>>().join(" ; ")
                    ));
                } else if rr.score >= risk::MEDIUM {
                    c.risk_medium += 1;
                }
            }
            let hit = !r.detections.is_empty() || high;
            if hit {
                c.combined_hits += 1;
            }
            // Corpus sain : on garde les faux positifs ; malveillant : les ratés.
            if (hit == keep_hits) && c.samples.len() < 200 {
                c.samples.push(FalsePositive { path: r.path, why });
            }
        }
        ScanEvent::Skipped { .. } => c.skipped += 1,
        ScanEvent::Error { .. } => c.errors += 1,
    });
    let mut top: Vec<(String, u64)> = rules.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(25);
    c.top_rules = top;
    c
}

/// Débit : deux passes sur `roots`, la seconde avec le cache des verdicts en mémoire.
pub fn throughput(engine: &mut Engine, roots: &[PathBuf], cancel: &AtomicBool) -> Throughput {
    let saved = engine.cache.take();
    let pass = |e: &Engine| {
        let t = Instant::now();
        let (mut n, mut bytes, mut cached) = (0u64, 0u64, 0u64);
        e.scan_targets(roots, &[], crate::default_threads().max(2), cancel, |ev| {
            if let ScanEvent::Scanned(r) = ev {
                n += 1;
                bytes += r.size;
                cached += r.cached as u64;
            }
        });
        (t.elapsed().as_secs_f64(), n, bytes, cached)
    };
    engine.cache = Some(std::sync::Arc::new(crate::cache::VerdictCache::in_memory(&engine.fingerprint)));
    let (t1, n, bytes, _) = pass(engine);
    let (t2, _, _, cached) = pass(engine);
    engine.cache = saved;
    let mb = bytes as f64 / 1_048_576.0;
    Throughput {
        files: n,
        megabytes: mb,
        first_pass_secs: t1,
        second_pass_secs: t2,
        second_pass_cached: cached,
        files_per_sec: n as f64 / t1.max(1e-3),
        mb_per_sec: mb / t1.max(1e-3),
        speedup: t1 / t2.max(1e-3),
    }
}

/// Évaluation complète.
pub fn evaluate(engine: &mut Engine, benign: &[PathBuf], malicious: &[PathBuf], measure_speed: bool, cancel: &AtomicBool) -> EvalReport {
    let controls = controls(engine);
    let benign_c = (!benign.is_empty()).then(|| run_corpus(engine, benign, cancel, true));
    let mal_c = (!malicious.is_empty()).then(|| run_corpus(engine, malicious, cancel, false));
    let tp = (measure_speed && !benign.is_empty()).then(|| throughput(engine, benign, cancel));
    EvalReport {
        version: env!("CARGO_PKG_VERSION"),
        rules: engine.rule_count(),
        rules_version: engine.rules_version(),
        fp_rate_rules: benign_c.as_ref().and_then(|c| pct(c.rule_hits, c.files)),
        fp_rate_risk: benign_c.as_ref().and_then(|c| pct(c.risk_high, c.pe_files)),
        detection_rate: mal_c.as_ref().and_then(|c| pct(c.combined_hits, c.files)),
        controls,
        benign: benign_c,
        malicious: mal_c,
        throughput: tp,
    }
}

/// Rapport lisible (Markdown).
pub fn to_markdown(r: &EvalReport) -> String {
    let mut s = String::new();
    let f = |x: Option<f64>| x.map(|v| format!("{v:.2} %")).unwrap_or_else(|| "–".into());
    s += &format!("# Évaluation NGUBA {}\n\n", r.version);
    s += &format!("Règles : {} (version {})\n\n", r.rules, r.rules_version);
    let ok = r.controls.iter().filter(|c| c.detected).count();
    s += &format!("## Contrôles intégrés : {ok}/{} réussis\n\n| Contrôle | Attendu | Résultat | Détail |\n|---|---|---|---|\n", r.controls.len());
    for c in &r.controls {
        s += &format!("| {} | {} | {} | {} |\n", c.name, c.expected, if c.detected { "réussi" } else { "**ÉCHEC**" }, c.detail);
    }
    if let Some(b) = &r.benign {
        s += &format!(
            "\n## Corpus sain\n\n{} fichiers ({:.1} Mo), dont {} exécutables PE. Illisibles : {}, ignorés : {}.\n\n",
            b.files,
            b.bytes as f64 / 1_048_576.0,
            b.pe_files,
            b.errors,
            b.skipped
        );
        s += &format!("- Faux positifs des règles : **{}** ({})\n", b.rule_hits, f(r.fp_rate_rules));
        s += &format!("- Exécutables sains au score élevé : **{}** ({}) ; au score moyen : {}\n", b.risk_high, f(r.fp_rate_risk), b.risk_medium);
        s += &format!("- Modèle d'apprentissage : {} jugés très suspects, {} suspects ou plus\n", b.ml_high, b.ml_medium);
        s += &histogram(&b.risk_histogram);
        if !b.top_rules.is_empty() {
            s += "\nRègles en cause :\n\n";
            for (rule, n) in &b.top_rules {
                s += &format!("- `{rule}` : {n}\n");
            }
        }
        if !b.samples.is_empty() {
            s += "\nExemples de faux positifs :\n\n";
            for x in b.samples.iter().take(60) {
                s += &format!("- `{}` : {}\n", x.path.display(), x.why.join(" ; "));
            }
        }
    }
    if let Some(m) = &r.malicious {
        s += &format!(
            "\n## Corpus malveillant\n\n{} fichiers. Reconnus par les règles : {} ; score élevé : {} ; combiné : **{}** ({}).\n",
            m.files,
            m.rule_hits,
            m.risk_high,
            m.combined_hits,
            f(r.detection_rate)
        );
        s += &format!("Modèle d'apprentissage : {} jugés très suspects, {} suspects ou plus.\n", m.ml_high, m.ml_medium);
        s += &histogram(&m.risk_histogram);
        if !m.samples.is_empty() {
            s += "\nExemples non détectés :\n\n";
            for x in m.samples.iter().take(60) {
                s += &format!("- `{}`\n", x.path.display());
            }
        }
    }
    if let Some(t) = &r.throughput {
        s += &format!(
            "\n## Débit\n\n- 1re passe : {} fichiers, {:.1} Mo en {:.2} s ({:.0} fichiers/s, {:.1} Mo/s)\n- 2e passe avec le cache des verdicts : {:.2} s, {} fichiers non relus (×{:.1} plus rapide)\n",
            t.files, t.megabytes, t.first_pass_secs, t.files_per_sec, t.mb_per_sec, t.second_pass_secs, t.second_pass_cached, t.speedup
        );
    }
    s
}

fn histogram(h: &[u64; 11]) -> String {
    let max = h.iter().copied().max().unwrap_or(0).max(1);
    let mut s = String::from("\nRépartition des scores de risque :\n\n```\n");
    for (i, n) in h.iter().enumerate() {
        let label = if i == 10 { "100   ".to_string() } else { format!("{:>2}-{:<3}", i * 10, i * 10 + 9) };
        s += &format!("{label} {:<40} {n}\n", "#".repeat((*n * 40 / max) as usize));
    }
    s + "```\n"
}

/// Dossiers d'exécutables Windows sains présents sur la machine (System32...).
pub fn default_benign_roots() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(w) = std::env::var_os("SystemRoot").map(PathBuf::from) {
        v.push(w.join("System32"));
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(p) = std::env::var_os(var) {
            v.push(PathBuf::from(p));
        }
    }
    v.into_iter().filter(|p: &PathBuf| Path::new(p).is_dir()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_all_pass() {
        let e = Engine::new().unwrap();
        let c = controls(&e);
        let failed: Vec<_> = c.iter().filter(|c| !c.detected).collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn corpus_counts_false_positives_and_speed() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..40 {
            std::fs::write(dir.path().join(format!("{i}.txt")), format!("texte {i}")).unwrap();
        }
        std::fs::write(dir.path().join("eicar.com"), eicar()).unwrap();
        let mut e = Engine::new().unwrap();
        let r = evaluate(&mut e, &[dir.path().to_path_buf()], &[dir.path().to_path_buf()], true, &AtomicBool::new(false));
        let b = r.benign.as_ref().unwrap();
        assert_eq!((b.files, b.rule_hits), (41, 1));
        assert_eq!(b.samples.len(), 1);
        let m = r.malicious.as_ref().unwrap();
        assert_eq!(m.combined_hits, 1);
        let t = r.throughput.as_ref().unwrap();
        assert_eq!(t.second_pass_cached, 40);
        assert!(to_markdown(&r).contains("Faux positifs des règles : **1**"));
    }
}

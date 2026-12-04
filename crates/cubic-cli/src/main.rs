//! `cubic-defender` : scanner en ligne de commande de CUBIC DEFENDER.
//!
//! Codes de sortie : 0 = rien trouvé, 1 = menace(s) détectée(s), 2 = erreur.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use cubic_engine::quarantine::Quarantine;
use cubic_engine::{Engine, ScanEvent};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "cubic-defender", version, about = "CUBIC DEFENDER - scanner antivirus (MVP)")]
struct Cli {
    /// Dossier de quarantaine (par défaut : %ProgramData%\CubicDefender\Quarantine)
    #[arg(long, global = true)]
    quarantine_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyse des fichiers ou dossiers
    Scan {
        /// Fichiers ou dossiers à analyser
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Dossier de règles YARA supplémentaires (.yar / .yara)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Met automatiquement en quarantaine les fichiers détectés
        #[arg(long)]
        quarantine: bool,
        /// Taille maximale d'un fichier analysé, en Mo
        #[arg(long, default_value_t = 100)]
        max_size_mb: u64,
        /// Sortie JSON (une ligne par fichier détecté + un résumé)
        #[arg(long)]
        json: bool,
        /// Affiche aussi les fichiers sains et ignorés
        #[arg(short, long)]
        verbose: bool,
    },
    /// Télécharge et installe les dernières règles signées (administrateur)
    Update {
        /// Adresse de mise à jour (par défaut : celle de config.json, sinon l'officielle)
        #[arg(long)]
        url: Option<String>,
    },
    /// Affiche la version du logiciel et des règles
    Info,
    /// Gère la quarantaine
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Liste les fichiers en quarantaine
    List,
    /// Restaure un fichier (à son emplacement d'origine, ou vers --to)
    Restore {
        id: String,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Supprime définitivement un fichier de la quarantaine
    Delete { id: String },
}

#[derive(Serialize, Default)]
struct Summary {
    scanned: u64,
    infected: u64,
    quarantined: u64,
    skipped: u64,
    errors: u64,
    seconds: f64,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Erreur : {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let qdir = cli.quarantine_dir.clone().unwrap_or_else(Quarantine::default_dir);

    match cli.command {
        Command::Scan { paths, rules, quarantine, max_size_mb, json, verbose } => {
            let mut engine = Engine::load(&cubic_engine::data_dir(), rules.as_deref())?;
            engine.set_max_file_size(max_size_mb.saturating_mul(1024 * 1024));
            let vault = if quarantine {
                Some(Quarantine::open(&qdir).with_context(|| format!("ouverture de la quarantaine {}", qdir.display()))?)
            } else {
                None
            };
            if !json {
                println!(
                    "CUBIC DEFENDER {} - {} règle(s) chargée(s), version des règles {}",
                    env!("CARGO_PKG_VERSION"),
                    engine.rule_count(),
                    engine.rules_version()
                );
            }

            let start = Instant::now();
            let mut s = Summary::default();
            for root in &paths {
                if !root.exists() {
                    eprintln!("Introuvable : {}", root.display());
                    s.errors += 1;
                    continue;
                }
                engine.scan_path(root, |ev| match ev {
                    ScanEvent::Scanned(report) => {
                        s.scanned += 1;
                        if !report.is_infected() {
                            if verbose && !json {
                                println!("OK       {}", report.path.display());
                            }
                            return;
                        }
                        s.infected += 1;
                        let mut quarantine_id = None;
                        if let Some(v) = &vault {
                            match v.add(&report.path, &report.detections) {
                                Ok(entry) => {
                                    s.quarantined += 1;
                                    quarantine_id = Some(entry.id);
                                }
                                Err(e) => {
                                    s.errors += 1;
                                    eprintln!("Quarantaine impossible pour {} : {e}", report.path.display());
                                }
                            }
                        }
                        if json {
                            #[derive(Serialize)]
                            struct Line<'a> {
                                #[serde(flatten)]
                                report: &'a cubic_engine::FileReport,
                                quarantine_id: Option<String>,
                            }
                            println!("{}", serde_json::to_string(&Line { report: &report, quarantine_id }).unwrap());
                        } else {
                            let names: Vec<_> = report.detections.iter().map(|d| d.rule.as_str()).collect();
                            println!("MENACE   {}  [{}]", report.path.display(), names.join(", "));
                            println!("         sha256 {}", report.sha256);
                            if let Some(id) = quarantine_id {
                                println!("         -> mis en quarantaine (id {id})");
                            }
                        }
                    }
                    ScanEvent::Skipped { path, reason } => {
                        s.skipped += 1;
                        if verbose && !json {
                            println!("IGNORÉ   {} ({reason})", path.display());
                        }
                    }
                    ScanEvent::Error { path, error } => {
                        s.errors += 1;
                        if !json {
                            eprintln!("ERREUR   {} : {error}", path.display());
                        }
                    }
                });
            }
            s.seconds = start.elapsed().as_secs_f64();

            if json {
                println!("{}", serde_json::json!({ "summary": s }));
            } else {
                println!();
                println!(
                    "Analysés : {}  |  Menaces : {}  |  En quarantaine : {}  |  Ignorés : {}  |  Erreurs : {}  |  {:.2} s",
                    s.scanned, s.infected, s.quarantined, s.skipped, s.errors, s.seconds
                );
            }
            Ok(if s.infected > 0 {
                ExitCode::from(1)
            } else if s.errors > 0 {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }

        Command::Update { url } => {
            let data = cubic_engine::data_dir();
            let url = url.or_else(|| config_update_url(&data)).unwrap_or_else(|| cubic_update::DEFAULT_UPDATE_URL.to_string());
            println!("Recherche de mises à jour sur {url}");
            let outcome = cubic_update::check_and_install(&url, &data).map_err(anyhow::Error::msg)?;
            println!("{outcome}");
            Ok(ExitCode::SUCCESS)
        }

        Command::Info => {
            let data = cubic_engine::data_dir();
            let engine = Engine::load(&data, None)?;
            println!("CUBIC DEFENDER {}", env!("CARGO_PKG_VERSION"));
            println!("Règles : version {} ({} règles)", engine.rules_version(), engine.rule_count());
            println!("Règles intégrées : version {}", cubic_engine::bundle::RuleBundle::embedded().version);
            println!("Données : {}", data.display());
            Ok(ExitCode::SUCCESS)
        }

        Command::Quarantine { action } => {
            let vault = Quarantine::open(&qdir).with_context(|| format!("ouverture de la quarantaine {}", qdir.display()))?;
            match action {
                QuarantineAction::List => {
                    let items = vault.list()?;
                    if items.is_empty() {
                        println!("Quarantaine vide ({}).", vault.dir().display());
                    }
                    for e in items {
                        println!("{}  {}  [{}]", e.id, e.original_path.display(), e.rules.join(", "));
                    }
                }
                QuarantineAction::Restore { id, to } => {
                    let p = vault.restore(&id, to.as_deref())?;
                    println!("Restauré vers {}", p.display());
                }
                QuarantineAction::Delete { id } => {
                    vault.delete(&id)?;
                    println!("Supprimé définitivement : {id}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Lit `update_url` dans `config.json` sans dépendre du service.
fn config_update_url(data: &std::path::Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(data.join("config.json")).ok()?).ok()?;
    v.get("update_url")?.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

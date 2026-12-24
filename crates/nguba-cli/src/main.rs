//! `nguba` : scanner en ligne de commande de NGUBA.
//!
//! Codes de sortie : 0 = rien trouvé, 1 = menace(s) détectée(s), 2 = erreur.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nguba_engine::quarantine::Quarantine;
use nguba_engine::{Engine, ScanEvent};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "nguba", version, about = "NGUBA - scanner antivirus (MVP)")]
struct Cli {
    /// Dossier de quarantaine (par défaut : %ProgramData%\Nguba\Quarantine)
    #[arg(long, global = true)]
    quarantine_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum OwnerVoiceAction {
    /// Enregistre l'empreinte vocale du propriétaire (produite par l'interface).
    /// Il n'existe pas de commande pour la supprimer.
    Definir {
        /// Profil encodé par l'interface
        profil: String,
        /// Remplace l'empreinte existante (nouvel enregistrement de la voix)
        #[arg(long)]
        remplacer: bool,
    },
    /// Indique si une voix de propriétaire est enregistrée
    Etat,
}

#[derive(Subcommand)]
enum Command {
    /// Analyse des fichiers ou dossiers
    Scan {
        /// Fichiers ou dossiers à analyser
        #[arg(required_unless_present_any = ["quick", "full"])]
        paths: Vec<PathBuf>,
        /// Analyse rapide : dossiers sensibles, programmes lancés au démarrage et en cours d'exécution
        #[arg(long, conflicts_with = "full")]
        quick: bool,
        /// Analyse complète : tous les disques fixes
        #[arg(long)]
        full: bool,
        /// Analyse rapide de tous les utilisateurs (et non du seul utilisateur courant)
        #[arg(long)]
        all_users: bool,
        /// Dossiers à exclure
        #[arg(long = "exclude")]
        exclude: Vec<PathBuf>,
        /// Nombre de fils d'analyse (par défaut : la moitié des cœurs)
        #[arg(long)]
        threads: Option<usize>,
        /// Affiche seulement la liste des cibles, sans analyser
        #[arg(long)]
        list_targets: bool,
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
        /// Relit tous les fichiers, même ceux déjà vus sains et inchangés
        #[arg(long = "sans-cache", alias = "no-cache")]
        no_cache: bool,
        /// Fichier du cache des verdicts (par défaut : celui du service, enregistré si on a les droits)
        #[arg(long = "cache")]
        cache_file: Option<PathBuf>,
    },
    /// Télécharge et installe les dernières règles signées (administrateur)
    Update {
        /// Adresse de mise à jour (par défaut : celle de config.json, sinon l'officielle)
        #[arg(long)]
        url: Option<String>,
        /// Retélécharger les bases communautaires même si elles n'ont pas changé
        #[arg(long)]
        force: bool,
    },
    /// Affiche la version du logiciel et des règles
    Info,
    /// Gère la quarantaine
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Analyse réseau sur le périmètre autorisé (code de sortie 3 si refusé)
    Net {
        #[command(subcommand)]
        action: NetAction,
    },
    /// Intelligence réseau : anomalies apprises, explications, riposte simulée puis appliquée
    Intel {
        #[command(subcommand)]
        action: IntelAction,
    },
    /// Renseignement en sources ouvertes : pays et opérateur des IP, listes de blocage, carte des menaces
    Osint {
        #[command(subcommand)]
        action: OsintAction,
    },
    /// Confidentialité : trafic par programme, démarrage, caméra et micro, logiciels non signés
    Privacy {
        #[command(subcommand)]
        action: PrivacyAction,
    },
    /// Pare-feu Windows : bloquer ou débloquer un programme (administrateur)
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
    /// Voix du propriétaire (super admin de l'assistant vocal), en administrateur
    #[command(name = "voix-proprietaire")]
    OwnerVoice {
        #[command(subcommand)]
        action: OwnerVoiceAction,
    },
    /// Protection avancée : score de risque, garde anti-exploit, coffre anti-rançongiciel
    Protect {
        #[command(subcommand)]
        action: ProtectAction,
    },
    /// Banc d'évaluation : contrôles intégrés, faux positifs sur des fichiers sains,
    /// taux de détection sur un corpus malveillant, débit avec et sans cache
    #[command(alias = "evaluer")]
    Evaluate {
        /// Dossiers de fichiers sains (par défaut : System32 et Program Files)
        #[arg(long = "sains")]
        benign: Vec<PathBuf>,
        /// Dossiers d'échantillons malveillants (à constituer dans une machine virtuelle isolée)
        #[arg(long = "malveillants")]
        malicious: Vec<PathBuf>,
        /// Ne mesure pas le débit (2 passes de plus sur le corpus sain)
        #[arg(long = "sans-debit")]
        no_speed: bool,
        /// Dossier de règles YARA supplémentaires
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Écrit le rapport Markdown dans ce fichier
        #[arg(long = "rapport")]
        report: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProtectAction {
    /// Score de risque d'un exécutable (indices statiques, sans signature connue)
    Analyze {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Teste les règles de la garde anti-exploit sur un lancement de programme
    CheckLaunch {
        /// Programme lancé (chemin complet)
        #[arg(long)]
        image: String,
        /// Programme parent (chemin complet)
        #[arg(long, default_value = "")]
        parent: String,
        /// Ligne de commande
        #[arg(long, default_value = "")]
        cmd: String,
    },
    /// État du coffre de sauvegarde des documents
    VaultStatus {
        #[arg(long)]
        json: bool,
    },
    /// Liste les fichiers sauvegardés (filtre sur le chemin)
    VaultList {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Restaure un fichier depuis le coffre (administrateur)
    VaultRestore {
        /// Chemin d'origine du fichier
        path: PathBuf,
        /// Version (1 = la plus ancienne ; par défaut la plus récente)
        #[arg(long)]
        version: Option<usize>,
        /// Restaurer vers ce fichier au lieu de l'emplacement d'origine
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Restaure tous les fichiers d'un dossier tels qu'ils étaient avant une date (administrateur)
    VaultRollback {
        /// Dossier à restaurer
        folder: PathBuf,
        /// Date limite, en secondes Unix (versions sauvegardées avant)
        #[arg(long)]
        before: u64,
    },
}

#[derive(Subcommand)]
enum PrivacyAction {
    /// Octets envoyés et reçus par programme (relevés par le service)
    Usage {
        #[arg(long)]
        json: bool,
        /// Nombre de programmes affichés
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Programmes lancés au démarrage, avec leur signature
    Startup {
        #[arg(long)]
        json: bool,
    },
    /// Désactive un programme au démarrage (identifiant donné par `privacy startup --json`)
    StartupDisable { id: String },
    /// Réactive un programme au démarrage
    StartupEnable { id: String },
    /// Historique d'accès à la caméra et au micro
    Camera {
        #[arg(long)]
        json: bool,
    },
    /// Programmes en cours d'exécution non signés
    Unsigned {
        #[arg(long)]
        json: bool,
    },
    /// Signature numérique de fichiers
    Signature {
        files: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum IntelAction {
    /// Observe les connexions et le cache DNS pendant N secondes, signale les anomalies
    Watch {
        #[arg(long, default_value_t = 60)]
        secs: u64,
        #[arg(long)]
        json: bool,
    },
    /// Niveau de menace, programmes et anomalies (état enregistré)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Explication complète d'une anomalie
    Explain { id: String },
    /// Marque une anomalie : open, ack (vue) ou allow (c'est normal)
    Set { id: String, status: String },
    /// Recommence l'apprentissage du comportement normal
    Reset,
    /// Analyse les noms du cache DNS de Windows
    Dns {
        #[arg(long)]
        json: bool,
    },
    /// Riposte : block-program <exe>, unblock-program <exe>, block-ip <ip>, unblock-ip <ip>,
    /// isolate internet|total, release. Simulation sans --apply.
    Respond {
        verb: String,
        arg: Option<String>,
        /// Exécute vraiment (administrateur)
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Ripostes en place (isolement, adresses et programmes bloqués)
    Active {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum FirewallAction {
    /// Bloque un programme (entrant et sortant)
    Block { program: PathBuf },
    /// Retire le blocage
    Unblock { program: PathBuf },
    /// Programmes bloqués par NGUBA
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum OsintAction {
    /// État des bases (géolocalisation, opérateurs, listes de blocage)
    Status,
    /// Télécharge les listes publiques (abuse.ch Feodo Tracker, opérateurs BGP ~40 Mo)
    Update {
        /// Seulement les listes de blocage (quelques Ko)
        #[arg(long)]
        lists_only: bool,
    },
    /// Pays, opérateur et listes de blocage d'une ou plusieurs adresses (hors ligne)
    Lookup {
        #[arg(required = true)]
        ips: Vec<std::net::IpAddr>,
        #[arg(long)]
        json: bool,
    },
    /// Carte des menaces : pays des machines avec lesquelles l'ordinateur communique
    Map {
        /// N'utilise pas les connexions actives
        #[arg(long)]
        no_connections: bool,
        /// Inclut la capture la plus récente
        #[arg(long)]
        latest_capture: bool,
        /// Inclut ce fichier de capture (.pcapng / .pcap)
        #[arg(long)]
        capture: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Définit le pays de « chez soi » (code ISO à deux lettres, ou « auto »)
    Home { code: String },
    /// Vulnérabilités connues (NVD + catalogue KEV) d'un logiciel : `osint vulns openssh 8.2`
    Vulns {
        product: String,
        version: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum NetAction {
    /// Cartes réseau, adresses, passerelles et réseaux locaux
    Info,
    /// Gère le périmètre autorisé (réseaux et adresses que vous avez le droit d'analyser)
    Scope {
        #[command(subcommand)]
        action: ScopeAction,
    },
    /// Découvre les appareils d'un réseau du périmètre (ping + table ARP)
    Discover {
        /// Réseau ou adresse, ex. 192.168.1.0/24
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Scan de ports (TCP, et UDP sur demande) avec identification des services
    Scan {
        /// Réseau, adresse ou nom d'hôte
        target: String,
        /// Ports TCP : top (défaut), all, 1-1024, 22,80,443... ou none
        #[arg(long, default_value = "top")]
        ports: String,
        /// Ports UDP : top, 53,161... (par défaut : pas de scan UDP)
        #[arg(long, default_value = "")]
        udp: String,
        /// Ne pas identifier les services et versions (plus rapide)
        #[arg(long)]
        no_version: bool,
        /// Profil : rapide, standard, complet, discret (remplace --ports, --udp, --no-version)
        #[arg(long)]
        profile: Option<String>,
        /// Ne pas lancer les vérifications de sécurité sur les services trouvés
        #[arg(long)]
        no_checks: bool,
        /// Recherche ensuite les CVE connues des logiciels repérés (base NVD)
        #[arg(long)]
        vulns: bool,
        #[arg(long)]
        json: bool,
    },
    /// Liste les profils de scan
    Profiles,
    /// Scans enregistrés (historique), du plus récent au plus ancien
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Rapport HTML (imprimable en PDF) d'un scan enregistré : le plus récent par défaut
    Report {
        /// Scan enregistré à utiliser (fichier de l'historique)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Fichier HTML à écrire (par défaut : %LOCALAPPDATA%\Nguba\rapports)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Ajoute les CVE connues des logiciels repérés (base NVD)
        #[arg(long)]
        vulns: bool,
    },
    /// Chemin réseau jusqu'à une adresse du périmètre (IPv4)
    Traceroute {
        target: String,
        #[arg(long, default_value_t = 30)]
        max_hops: u8,
        #[arg(long)]
        json: bool,
    },
    /// Appareils connus du réseau local ; signale les nouveaux (écoute passive de la table ARP)
    Devices {
        /// Marque un appareil (adresse MAC ou IP) comme connu et fiable
        #[arg(long)]
        trust: Option<String>,
        /// Retire la confiance accordée à un appareil
        #[arg(long)]
        untrust: Option<String>,
        /// Nom à donner à l'appareil désigné par --trust ou --untrust
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Connexions actives de cet ordinateur, par programme
    Connections {
        /// Seulement les connexions vers Internet
        #[arg(long)]
        internet: bool,
        #[arg(long)]
        json: bool,
    },
    /// Capture le trafic des adresses du périmètre avec pktmon (administrateur), puis l'analyse
    Capture {
        /// Durée en secondes (5 à 3600)
        #[arg(long, default_value_t = 30)]
        seconds: u64,
        /// Taille maximale de la capture brute, en Mo
        #[arg(long, default_value_t = 256)]
        max_mb: u64,
        /// Dossier où enregistrer le .pcapng (par défaut : %LOCALAPPDATA%\Nguba\captures)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Arrête la capture dès que ce fichier existe
        #[arg(long, hide = true)]
        stop_file: Option<PathBuf>,
        /// Instantané en direct (JSON réécrit chaque seconde)
        #[arg(long)]
        live_file: Option<PathBuf>,
        /// Périmètre à utiliser (par défaut : celui de l'utilisateur)
        #[arg(long, hide = true)]
        scope_file: Option<PathBuf>,
        /// Journal d'audit à utiliser
        #[arg(long, hide = true)]
        audit_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Analyse un fichier de capture existant (.pcapng ou .pcap)
    Analyze {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Dernières entrées du journal d'audit réseau
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ScopeAction {
    /// Affiche le périmètre
    List,
    /// Ajoute un réseau ou une adresse
    Add {
        target: String,
        /// Description (ex. « Réseau du bureau », « Client X, mandat du 12/01 »)
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Ajoute les réseaux locaux de cet ordinateur
    AddLocal,
    /// Retire un réseau ou une adresse
    Remove { target: String },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Liste les fichiers en quarantaine
    List,
    /// Restaure un fichier (à son emplacement d'origine, ou vers --to) et l'autorise :
    /// tant qu'il ne change pas, il ne sera plus signalé
    Restore {
        id: String,
        #[arg(long)]
        to: Option<PathBuf>,
        /// Restaure sans autoriser : le fichier pourra être repris aussitôt
        #[arg(long)]
        sans_autoriser: bool,
    },
    /// Liste les fichiers autorisés après une restauration
    Allowed,
    /// N'autorise plus un fichier (SHA-256) : il sera de nouveau analysé
    Disallow { sha256: String },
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
    /// Fichiers sains inchangés, non relus grâce au cache des verdicts.
    cached: u64,
    /// Octets couverts par l'analyse.
    bytes: u64,
}

fn main() -> ExitCode {
    // Reprise des données de l'ancienne version (CUBIC DEFENDER, jusqu'à la 0.16).
    nguba_engine::legacy::migrate_user_data();
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Erreur : {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse_from(nguba_engine::elevout::args());
    let qdir = cli.quarantine_dir.clone().unwrap_or_else(Quarantine::default_dir);

    match cli.command {
        Command::Scan { mut paths, quick, full, all_users, mut exclude, threads, list_targets, rules, quarantine, max_size_mb, json, verbose, no_cache, cache_file } => {
            let profile = quick || full;
            if quick {
                paths.extend(nguba_engine::targets::quick(all_users));
            } else if full {
                paths.extend(nguba_engine::targets::full());
            }
            // Les règles et la quarantaine de NGUBA ne sont jamais analysées.
            exclude.push(nguba_engine::data_dir());
            if list_targets {
                for p in &paths {
                    println!("{}", p.display());
                }
                return Ok(ExitCode::SUCCESS);
            }
            let mut engine = Engine::load(&nguba_engine::data_dir(), rules.as_deref())?;
            engine.set_max_file_size(max_size_mb.saturating_mul(1024 * 1024));
            if !no_cache {
                engine.use_cache_file(&cache_file.unwrap_or_else(|| nguba_engine::data_dir().join(nguba_engine::cache::FILE_NAME)));
            }
            let vault = if quarantine {
                Some(Quarantine::open(&qdir).with_context(|| format!("ouverture de la quarantaine {}", qdir.display()))?)
            } else {
                None
            };
            if !json {
                println!(
                    "NGUBA {} - {} règle(s) chargée(s), version des règles {}",
                    env!("CARGO_PKG_VERSION"),
                    engine.rule_count(),
                    engine.rules_version()
                );
            }

            let start = Instant::now();
            let mut s = Summary::default();
            let mut roots = Vec::new();
            for root in paths {
                if root.exists() {
                    roots.push(root);
                } else {
                    eprintln!("Introuvable : {}", root.display());
                    s.errors += 1;
                }
            }
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let nthreads = threads.unwrap_or_else(nguba_engine::default_threads);
            {
                engine.scan_targets(&roots, &exclude, nthreads, &cancel, |ev| match ev {
                    ScanEvent::Scanned(report) => {
                        s.scanned += 1;
                        s.bytes += report.size;
                        s.cached += report.cached as u64;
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
                                report: &'a nguba_engine::FileReport,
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
                        // Fichiers verrouillés ou protégés : nombreux et normaux pendant une analyse complète.
                        if !json && (!profile || verbose) {
                            eprintln!("ERREUR   {} : {error}", path.display());
                        }
                    }
                });
            }
            s.seconds = start.elapsed().as_secs_f64();
            engine.save_cache();

            if json {
                println!("{}", serde_json::json!({ "summary": s }));
            } else {
                println!();
                println!(
                    "Analysés : {}  |  Menaces : {}  |  En quarantaine : {}  |  Ignorés : {}  |  Erreurs : {}  |  {:.2} s",
                    s.scanned, s.infected, s.quarantined, s.skipped, s.errors, s.seconds
                );
                let secs = s.seconds.max(0.001);
                println!(
                    "Débit : {:.0} fichiers/s, {:.1} Mo/s  |  Inchangés depuis la dernière analyse (non relus) : {}",
                    s.scanned as f64 / secs,
                    s.bytes as f64 / 1_048_576.0 / secs,
                    s.cached
                );
            }
            Ok(if s.infected > 0 {
                ExitCode::from(1)
            } else if s.errors > 0 && !profile {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }

        Command::Evaluate { mut benign, malicious, no_speed, rules, report, json } => {
            if benign.is_empty() && malicious.is_empty() {
                benign = nguba_engine::eval::default_benign_roots();
            }
            let mut engine = Engine::load(&nguba_engine::data_dir(), rules.as_deref())?;
            if !json {
                eprintln!("Évaluation en cours ({} règles)...", engine.rule_count());
            }
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let r = nguba_engine::eval::evaluate(&mut engine, &benign, &malicious, !no_speed, &cancel);
            let md = nguba_engine::eval::to_markdown(&r);
            if let Some(path) = &report {
                std::fs::write(path, &md).with_context(|| format!("écriture de {}", path.display()))?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!("{md}");
            }
            let failed = r.controls.iter().any(|c| !c.detected);
            Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }

        Command::Update { url, force } => {
            let data = nguba_engine::data_dir();
            let url = url.or_else(|| config_update_url(&data)).unwrap_or_else(|| nguba_update::DEFAULT_UPDATE_URL.to_string());
            println!("Recherche de mises à jour sur {url}");
            let mut failed = false;
            match nguba_update::check_and_install(&url, &data) {
                Ok(outcome) => println!("{outcome}"),
                Err(e) => {
                    println!("Règles NGUBA : {e}");
                    failed = true;
                }
            }
            for r in nguba_update::sources::update_all(&data, config_community_rules(&data), force) {
                match r {
                    Ok(o) => println!("{o}"),
                    Err(e) => {
                        println!("{e}");
                        failed = true;
                    }
                }
            }
            Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }

        Command::Info => {
            let data = nguba_engine::data_dir();
            let engine = Engine::load(&data, None)?;
            println!("NGUBA {}", env!("CARGO_PKG_VERSION"));
            println!("Règles : version {} ({} règles)", engine.rules_version(), engine.rule_count());
            println!("Règles intégrées : version {}", nguba_engine::bundle::RuleBundle::embedded().version);
            for s in nguba_engine::sources::COMMUNITY {
                match nguba_engine::sources::load_state(&data, s.id) {
                    Some(st) => println!("Base {} : version {}, {} règles gardées sur {} (téléchargée le {})", s.name, st.tag, st.kept, st.rules_total, st.fetched_at),
                    None => println!("Base {} : pas encore téléchargée (lancez `nguba update`)", s.name),
                }
            }
            println!("Données : {}", data.display());
            println!("Règles téléchargées : {}", nguba_engine::bundle::rules_dir(&data).display());
            Ok(ExitCode::SUCCESS)
        }

        Command::Net { action } => run_net(action),
        Command::Osint { action } => run_osint(action),
        Command::Intel { action } => run_intel(action),
        Command::Privacy { action } => run_privacy(action),
        Command::Firewall { action } => run_firewall(action),
        Command::Protect { action } => run_protect(action),

        Command::OwnerVoice { action } => {
            let dir = nguba_engine::data_dir();
            let path = nguba_voice::owner::path(&dir);
            match action {
                OwnerVoiceAction::Etat => match nguba_voice::owner::load(&dir) {
                    Some(p) => println!("Voix du propriétaire enregistrée : {} ({} phrases, qualité {:.2}).", p.name, p.phrases, p.quality),
                    None => println!("Aucune voix de propriétaire enregistrée."),
                },
                OwnerVoiceAction::Definir { profil, remplacer } => {
                    let p = nguba_voice::owner::OwnerProfile::decode(&profil).map_err(|e| anyhow::anyhow!(e))?;
                    if path.exists() && !remplacer {
                        anyhow::bail!("Une voix de propriétaire est déjà enregistrée ; utilisez --remplacer pour la réenregistrer.");
                    }
                    nguba_engine::safefs::create_dirs_no_links(&dir)?;
                    nguba_engine::safefs::write_verified(&path, &serde_json::to_vec_pretty(&p)?, true)?;
                    println!("Voix du propriétaire enregistrée : {}.", p.name);
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Quarantine { action } => {
            let vault = Quarantine::open(&qdir).with_context(|| format!("ouverture de la quarantaine {}", qdir.display()))?;
            match action {
                QuarantineAction::List => {
                    let c = vault.contents()?;
                    if c.entries.is_empty() && c.locked.is_empty() {
                        println!("Quarantaine vide ({}).", vault.dir().display());
                    }
                    for e in c.entries {
                        println!("{}  {}  [{}]", e.id, e.original_path.display(), e.rules.join(", "));
                    }
                    for e in c.locked {
                        println!("{}  (détails réservés à l'administrateur)", e.id);
                    }
                }
                QuarantineAction::Restore { id, to, sans_autoriser } => {
                    let data = nguba_engine::data_dir();
                    let entry = vault.entry(&id)?;
                    // Autorisé AVANT de reparaître : la protection en temps réel
                    // analyse le fichier moins d'une seconde après son retour.
                    let allowed = if sans_autoriser { Ok(false) } else { allow_restored(&data, &entry, to.as_deref()) };
                    let p = match vault.restore(&id, to.as_deref()) {
                        Ok(p) => p,
                        Err(e) => {
                            if matches!(allowed, Ok(true)) {
                                let _ = nguba_engine::allow::remove(&data, &entry.sha256);
                            }
                            return Err(e.into());
                        }
                    };
                    println!("Restauré vers {}", p.display());
                    match allowed {
                        Ok(_) if !sans_autoriser => println!("NGUBA ne le signalera plus tant qu'il ne change pas."),
                        Err(e) => eprintln!("Autorisation non enregistrée ({e}) : la protection peut reprendre ce fichier."),
                        _ => {}
                    }
                }
                QuarantineAction::Allowed => {
                    let l = nguba_engine::allow::list(&nguba_engine::data_dir());
                    if l.is_empty() {
                        println!("Aucun fichier autorisé.");
                    }
                    for a in l {
                        println!("{}  {}  [{}]", a.sha256, a.path.display(), a.rules.join(", "));
                    }
                }
                QuarantineAction::Disallow { sha256 } => {
                    if nguba_engine::allow::remove(&nguba_engine::data_dir(), &sha256)? {
                        println!("Ce fichier sera de nouveau analysé.");
                    } else {
                        println!("Ce fichier n'était pas autorisé.");
                    }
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

/// Autorise un fichier que l'on sort de quarantaine, et demande au service
/// d'oublier qu'il l'avait retenu comme dangereux. `true` s'il vient d'être ajouté.
fn allow_restored(data: &std::path::Path, e: &nguba_engine::quarantine::QuarantineEntry, to: Option<&std::path::Path>) -> std::io::Result<bool> {
    use std::io::Write;
    let path = to.map(std::path::Path::to_path_buf).unwrap_or_else(|| e.original_path.clone());
    let added = nguba_engine::allow::add(
        data,
        nguba_engine::allow::Allowed { sha256: e.sha256.clone(), path, rules: e.rules.clone(), added: nguba_privacy::now_secs() },
    )?;
    // Lu par le service chaque minute (voir `shield::apply_forgets`).
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(data.join("posture-forget.txt"))?;
    write!(f, "exe_sha256\t{}\nexe_path\t{}\n", e.sha256, e.original_path.to_string_lossy().to_lowercase())?;
    Ok(added)
}

fn ago(t: Option<u64>) -> String {
    let Some(t) = t else { return "jamais".into() };
    let d = nguba_privacy::now_secs().saturating_sub(t);
    match d {
        d if d < 60 => "à l'instant".into(),
        d if d < 3600 => format!("il y a {} min", d / 60),
        d if d < 86400 => format!("il y a {} h", d / 3600),
        d => format!("il y a {} j", d / 86400),
    }
}

fn run_privacy(action: PrivacyAction) -> Result<ExitCode> {
    use nguba_privacy::{autoruns, capability, signature, with_signature};
    match action {
        PrivacyAction::Usage { json, top } => {
            let Some(mut u) = nguba_privacy::read_usage() else {
                anyhow::bail!("aucun relevé : le service de protection n'a pas encore écrit {}", nguba_privacy::usage_path().display());
            };
            u.programs.sort_by_key(|p| std::cmp::Reverse(p.sent + p.recv));
            if json {
                println!("{}", serde_json::to_string_pretty(&u)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("Trafic par programme depuis {} ({} programme(s))", ago(Some(u.since)), u.programs.len());
            for p in u.programs.iter().take(top) {
                println!(
                    "{:>10} envoyés {:>10} reçus  {}  [Internet depuis : {}]",
                    human_bytes(p.sent),
                    human_bytes(p.recv),
                    p.exe,
                    ago(p.first_online)
                );
            }
        }
        PrivacyAction::Startup { json } => {
            let list = autoruns::list();
            if json {
                let v: Vec<_> = list.iter().map(|e| with_signature(e, e.image.as_deref())).collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(ExitCode::SUCCESS);
            }
            for e in &list {
                let sig = e.image.as_deref().map(|i| signature::check_cached(std::path::Path::new(i)).label()).unwrap_or_default();
                println!("[{}] {:<8} {:<8} {}  ->  {}  ({sig})", if e.enabled { "actif " } else { "désact" }, e.source, e.scope, e.name, e.command);
            }
            println!("{} élément(s) au démarrage.", list.len());
        }
        PrivacyAction::StartupDisable { id } => {
            autoruns::set_enabled(&id, false).map_err(anyhow::Error::msg)?;
            println!("Désactivé au démarrage : {id}");
        }
        PrivacyAction::StartupEnable { id } => {
            autoruns::set_enabled(&id, true).map_err(anyhow::Error::msg)?;
            println!("Réactivé au démarrage : {id}");
        }
        PrivacyAction::Camera { json } => {
            let r = capability::report();
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(ExitCode::SUCCESS);
            }
            for a in &r.accesses {
                let what = if a.capability == "webcam" { "caméra" } else { "micro " };
                let state = if a.in_use { "EN COURS".to_string() } else { ago(a.last_start) };
                println!("{what}  {:<14} {}", state, a.path.as_deref().unwrap_or(&a.app));
            }
            if r.accesses.is_empty() {
                println!("Aucun accès enregistré à la caméra ou au micro.");
            }
        }
        PrivacyAction::Unsigned { json } => {
            let r = signature::report(signature::check_many(nguba_engine::targets::running_images()));
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("{} programme(s) en cours vérifié(s) : {} signé(s), {} sans signature valide.", r.checked, r.signed, r.untrusted.len());
            for c in &r.untrusted {
                println!("  {}  ({})", c.path, c.signature.label());
            }
        }
        PrivacyAction::Signature { files, json } => {
            let r: Vec<_> = files.iter().map(|f| signature::Checked { path: f.display().to_string(), signature: signature::check(f) }).collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                for c in &r {
                    println!("{}  :  {}", c.path, c.signature.label());
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_finding(f: &nguba_intel::Finding, full: bool) {
    let sev = f.severity.label().to_uppercase();
    println!("[{sev}] {}  (id {})", f.title, f.id);
    if full {
        let e = &f.explanation;
        println!("  Ce qui se passe : {}", e.what);
        println!("  Pourquoi c'est suspect : {}", e.why);
        println!("  Explications sans danger : {}", e.benign);
        for (i, t) in e.todo.iter().enumerate() {
            println!("  {}. {t}", i + 1);
        }
        if let Some(a) = &f.attack {
            println!("  MITRE ATT&CK {} : {}", a.id, a.name);
        }
        println!("  Vu {} fois, confiance {} %.", f.count, f.confidence);
    }
}

fn run_intel(action: IntelAction) -> Result<ExitCode> {
    use nguba_intel::{respond, Engine};
    let dir = nguba_intel::default_dir();
    let now = nguba_net::now_secs;
    match action {
        IntelAction::Watch { secs, json } => {
            let osint = nguba_osint::Osint::load(&nguba_osint::default_dir());
            let ctx = nguba_intel::LiveContext { osint: &osint };
            let mut engine = Engine::load(&dir, now());
            let mut col = nguba_intel::collect::Collector::default();
            let end = now() + secs;
            if !json {
                println!("Observation pendant {secs} s (Ctrl+C pour arrêter)…");
                if engine.learning(now()) {
                    println!("Apprentissage du comportement normal : encore {} min.", engine.state.learning_until.saturating_sub(now()) / 60);
                }
            }
            let mut all = Vec::new();
            loop {
                let obs = col.sample(now());
                for f in engine.observe(&obs, &ctx) {
                    if !json {
                        print_finding(&f, false);
                    }
                    all.push(f);
                }
                let _ = engine.save(&dir);
                if now() >= end {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(nguba_intel::SAMPLE_SECS));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&all)?);
            } else if all.is_empty() {
                println!("Aucune nouvelle anomalie.");
            }
        }
        IntelAction::Status { json } => {
            let o = Engine::load(&dir, now()).overview(now());
            if json {
                println!("{}", serde_json::to_string_pretty(&o)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("{} (score {}/100), {} anomalie(s) à examiner", o.level_label, o.score, o.open);
            if o.learning {
                println!("Apprentissage en cours : encore {} min.", o.learning_left / 60);
            }
            println!("{} observations, {} connexions analysées, {} noms de domaine.", o.stats.samples, o.stats.connections, o.stats.dns_names);
            for f in o.findings.iter().filter(|f| f.status == nguba_intel::Status::Open).take(30) {
                print_finding(f, false);
            }
        }
        IntelAction::Explain { id } => {
            let e = Engine::load(&dir, now());
            let f = e.state.findings.iter().find(|f| f.id == id).ok_or_else(|| anyhow::anyhow!("anomalie inconnue : {id}"))?;
            print_finding(f, true);
        }
        IntelAction::Set { id, status } => {
            let st = match status.as_str() {
                "open" => nguba_intel::Status::Open,
                "ack" => nguba_intel::Status::Acknowledged,
                "allow" => nguba_intel::Status::Allowed,
                x => anyhow::bail!("état inconnu : {x} (open, ack, allow)"),
            };
            let mut e = Engine::load(&dir, now());
            if !e.set_status(&id, st) {
                anyhow::bail!("anomalie inconnue : {id}");
            }
            e.save(&dir)?;
            println!("Enregistré.");
        }
        IntelAction::Reset => {
            let mut e = Engine::load(&dir, now());
            e.reset(now());
            e.save(&dir)?;
            println!("Apprentissage recommencé ({} min).", nguba_intel::LEARNING_SECS / 60);
        }
        IntelAction::Dns { json } => {
            let v: Vec<nguba_intel::domains::DomainInfo> = nguba_intel::collect::dns_cache_names().iter().map(|n| nguba_intel::domains::analyze(n)).collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(ExitCode::SUCCESS);
            }
            for d in &v {
                let mut tags = Vec::new();
                if d.dga >= 65 {
                    tags.push(format!("nom aléatoire {}%", d.dga));
                }
                if d.dyndns {
                    tags.push("DNS dynamique".into());
                }
                if d.long_label {
                    tags.push("libellé très long".into());
                }
                println!("{:<60} {}", d.name, tags.join(", "));
            }
            println!("{} nom(s) dans le cache DNS.", v.len());
        }
        IntelAction::Respond { verb, arg, apply, json } => {
            let action = respond::Action::parse(&verb, arg.as_deref()).map_err(anyhow::Error::msg)?;
            let plan = respond::plan(&action).map_err(anyhow::Error::msg)?;
            if !apply {
                if json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                    return Ok(ExitCode::SUCCESS);
                }
                println!("SIMULATION : {}", plan.title);
                for e in &plan.effects {
                    println!("  - {e}");
                }
                if let Some(w) = &plan.warning {
                    println!("  Attention : {w}");
                }
                println!("  Commandes qui seront exécutées :");
                for c in plan.command_lines() {
                    println!("    {c}");
                }
                println!("  Pour annuler : {}", plan.undo);
                println!("Rien n'a été modifié. Ajoutez --apply (administrateur) pour exécuter.");
                return Ok(ExitCode::SUCCESS);
            }
            let msg = respond::apply(&action, &nguba_net::ops::Paths::default().audit).map_err(anyhow::Error::msg)?;
            println!("{msg}");
        }
        IntelAction::Active { json } => {
            let a = respond::active();
            if json {
                println!("{}", serde_json::to_string_pretty(&a)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("Isolement : {}", a.isolation.as_deref().unwrap_or("aucun"));
            for ip in &a.blocked_ips {
                println!("Adresse bloquée : {ip}");
            }
            for p in &a.blocked_programs {
                println!("Programme bloqué : {p}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_firewall(action: FirewallAction) -> Result<ExitCode> {
    use nguba_privacy::firewall;
    match action {
        FirewallAction::Block { program } => {
            let p = std::path::absolute(&program).unwrap_or(program);
            firewall::block(&p.to_string_lossy()).map_err(anyhow::Error::msg)?;
            println!("Bloqué par le pare-feu : {}", p.display());
        }
        FirewallAction::Unblock { program } => {
            let p = std::path::absolute(&program).unwrap_or(program);
            firewall::unblock(&p.to_string_lossy()).map_err(anyhow::Error::msg)?;
            println!("Débloqué : {}", p.display());
        }
        FirewallAction::List { json } => {
            let st = firewall::status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(ExitCode::SUCCESS);
            }
            for (profile, on) in &st.profiles {
                println!("Pare-feu {profile} : {}", match on { Some(true) => "actif", Some(false) => "DÉSACTIVÉ", None => "inconnu" });
            }
            for b in &st.blocked {
                println!("BLOQUÉ  {}  ({})", b.program, b.directions.join(", "));
            }
            if st.blocked.is_empty() {
                println!("Aucun programme bloqué par NGUBA.");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn human_bytes(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.1} Go", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} Mo", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} Ko", b as f64 / 1024.0),
        b => format!("{b} o"),
    }
}

fn run_osint(action: OsintAction) -> Result<ExitCode> {
    use nguba_osint::{map, Osint, Settings};
    let dir = nguba_osint::default_dir();
    match action {
        OsintAction::Status => {
            let o = Osint::load(&dir);
            let s = o.status();
            println!("Dossier : {}", s.dir);
            println!("Géolocalisation : DB-IP édition {} (intégrée) - {}", s.geo_edition, s.geo_attribution);
            println!("Opérateurs (AS) : {} plages{}", s.asn_entries, if s.asn_entries == 0 { " - lancez « osint update »" } else { "" });
            for l in &s.lists {
                println!("Liste {} [{}] : {} adresse(s){}", l.name, l.license, l.entries, if l.updated == 0 && !l.custom { ", jamais téléchargée" } else { "" });
            }
            match (&s.home, s.home_from) {
                (Some(h), Some(f)) => println!("Chez soi : {h} ({f})"),
                _ => println!("Chez soi : inconnu (nguba osint home XX)"),
            }
        }
        OsintAction::Update { lists_only } => {
            let items = nguba_osint::update_audited(&dir, &nguba_net::audit::default_path(), !lists_only, |name| println!("Téléchargement : {name}..."));
            let mut failed = 0;
            for i in &items {
                match &i.error {
                    None => println!("  {} : {} entrée(s), {}", i.name, i.entries, human_bytes(i.bytes)),
                    Some(e) => {
                        failed += 1;
                        println!("  {} : ÉCHEC - {e}", i.name)
                    }
                }
            }
            if failed == items.len() {
                return Ok(ExitCode::from(1));
            }
        }
        OsintAction::Vulns { product, version, json } => {
            let r = nguba_osint::vulns::check_all(&dir, &nguba_net::audit::default_path(), &[(product, version)]);
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                print_vulns(&r);
            }
        }
        OsintAction::Lookup { ips, json } => {
            let o = Osint::load(&dir);
            for ip in ips {
                let i = o.lookup(ip);
                if json {
                    println!("{}", serde_json::to_string(&i)?);
                    continue;
                }
                let place = if !i.public { "adresse locale ou réservée".to_string() } else { i.country.clone().unwrap_or_else(|| "pays inconnu".into()) };
                let op = match (i.asn, &i.org) {
                    (Some(a), Some(o)) => format!(", AS{a} {o}"),
                    _ => String::new(),
                };
                println!("{ip} : {place}{op}");
                for h in &i.blocklists {
                    println!("  LISTÉE par {} : {}", h.list, h.meaning);
                }
            }
        }
        OsintAction::Map { no_connections, latest_capture, capture, json } => {
            let o = Osint::load(&dir);
            let req = map::MapRequest {
                connections: !no_connections,
                capture: if capture.is_some() { Some(capture) } else if latest_capture { Some(None) } else { None },
            };
            let m = map::collect(&o, &req);
            if json {
                println!("{}", serde_json::to_string(&m)?);
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(f) = &m.capture_file {
                println!("Capture : {f}");
            }
            if let Some(e) = &m.capture_error {
                println!("Capture : {e}");
            }
            println!("{} adresse(s) publique(s) dans {} pays ({} de pays inconnu). Chez soi : {}", m.endpoints.len(), m.countries.len(), m.unknown, m.home.as_deref().unwrap_or("?"));
            for c in &m.countries {
                println!("  {}  {:>4} machine(s)  {:>4} connexion(s)  {:>9}{}", c.code, c.endpoints, c.connections, human_bytes(c.bytes), if c.blocked > 0 { format!("  {} LISTÉE(S)", c.blocked) } else { String::new() });
            }
            for a in &m.alerts {
                println!("ALERTE ({}) : {}", a.severity, a.text);
            }
        }
        OsintAction::Home { code } => {
            let code = code.trim().to_ascii_uppercase();
            let home = match code.as_str() {
                "AUTO" | "" => None,
                c if c.len() == 2 && c.chars().all(|x| x.is_ascii_uppercase()) => Some(c.to_string()),
                _ => anyhow::bail!("code pays attendu : deux lettres (FR, CM, SN...) ou « auto »"),
            };
            Settings { home }.save(&dir).map_err(anyhow::Error::msg)?;
            println!("Chez soi : {}", Osint::load(&dir).status().home.as_deref().unwrap_or("inconnu"));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_net(action: NetAction) -> Result<ExitCode> {
    use nguba_net::{connections, discover, ops, scope::Scope};
    use std::sync::atomic::AtomicBool;
    let paths = ops::Paths::default();
    let cancel = AtomicBool::new(false);
    let refused = |e: String| -> Result<ExitCode> {
        eprintln!("Refusé : {e}");
        Ok(ExitCode::from(3))
    };
    match action {
        NetAction::Info => {
            for i in discover::interfaces().into_iter().filter(|i| !i.addrs.is_empty()) {
                println!("{} ({}){}", i.name, i.description, if i.up { "" } else { " - inactive" });
                if let Some(m) = &i.mac {
                    println!("  MAC        {m}");
                }
                for a in &i.addrs {
                    println!("  Adresse    {}/{}", a.ip, a.prefix);
                }
                for g in &i.gateways {
                    println!("  Passerelle {g}");
                }
                for d in &i.dns {
                    println!("  DNS        {d}");
                }
            }
            let nets: Vec<String> = discover::local_networks().iter().map(|n| n.to_string()).collect();
            println!("Réseaux locaux : {}", if nets.is_empty() { "aucun".into() } else { nets.join(", ") });
        }
        NetAction::Scope { action } => match action {
            ScopeAction::List => {
                let s = Scope::load(&paths.scope);
                if s.entries.is_empty() {
                    println!("Périmètre vide. Ajoutez une cible : nguba net scope add 192.168.1.0/24 --label \"Mon réseau\"");
                }
                for e in s.entries {
                    println!("{:<22} {}", e.target.to_string(), e.label);
                }
                println!("({})", paths.scope.display());
            }
            ScopeAction::Add { target, label } => match ops::scope_add(&paths, &target, &label) {
                Ok(true) => println!("Ajouté au périmètre : {target}"),
                Ok(false) => println!("Déjà dans le périmètre : {target}"),
                Err(e) => return refused(e),
            },
            ScopeAction::AddLocal => {
                let nets = discover::local_networks();
                if nets.is_empty() {
                    println!("Aucun réseau local trouvé.");
                }
                for n in nets {
                    let t = n.to_string();
                    match ops::scope_add(&paths, &t, "Réseau local") {
                        Ok(true) => println!("Ajouté au périmètre : {t}"),
                        Ok(false) => println!("Déjà dans le périmètre : {t}"),
                        Err(e) => eprintln!("{t} : {e}"),
                    }
                }
            }
            ScopeAction::Remove { target } => match ops::scope_remove(&paths, &target) {
                Ok(true) => println!("Retiré du périmètre : {target}"),
                Ok(false) => println!("{target} n'était pas dans le périmètre"),
                Err(e) => return refused(e),
            },
        },
        NetAction::Discover { target, json } => {
            let r = match ops::discover(&paths, &target, &cancel, |d, t| {
                if !json {
                    eprint!("\rDécouverte : {d}/{t} adresses");
                }
            }) {
                Ok(r) => r,
                Err(e) => return refused(e),
            };
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                eprintln!();
                for h in &r.hosts {
                    let mut tags = Vec::new();
                    if h.is_self {
                        tags.push("cet ordinateur");
                    }
                    if h.is_gateway {
                        tags.push("passerelle");
                    }
                    println!(
                        "APPAREIL {:<16} {:<18} {:<8} {:<34} {} {}",
                        h.ip.to_string(),
                        h.mac.clone().unwrap_or_else(|| "-".into()),
                        h.rtt_ms.map(|r| format!("{r} ms")).unwrap_or_else(|| "-".into()),
                        h.os.as_ref().map(|o| o.family.clone()).unwrap_or_else(|| "-".into()),
                        h.hostname.clone().unwrap_or_default(),
                        if tags.is_empty() { String::new() } else { format!("[{}]", tags.join(", ")) }
                    );
                }
                println!("{} appareil(s) trouvé(s) sur {} adresse(s) en {:.1} s", r.hosts.len(), r.probed, r.seconds);
                for ip in &r.new_devices {
                    println!("NOUVEL APPAREIL {ip} (jamais vu auparavant)");
                }
                if let Some(d) = &r.diff {
                    print_diff(d);
                }
            }
        }
        NetAction::Scan { target, ports, udp, no_version, profile, no_checks, vulns, json } => {
            let mut req = ops::PortScanRequest { tcp: ports, udp, versions: !no_version, checks: !no_checks, profile };
            if req.profile.is_some() && no_checks {
                // --no-checks reste prioritaire sur le profil.
                req.checks = false;
            }
            let r = match ops::port_scan(&paths, &target, &req, &cancel, |d, t| {
                if !json {
                    eprint!("\rScan : {d}/{t} essais");
                }
            }) {
                Ok(r) => r,
                Err(e) => return refused(e),
            };
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                eprintln!();
                for h in &r.hosts {
                    let os = h.os.as_ref().map(|o| format!("  système probable : {} (confiance {})", o.family, o.confidence)).unwrap_or_default();
                    let ttl = h.ttl.map(|t| format!("  TTL {t}")).unwrap_or_default();
                    println!("{}{ttl}{os}", h.ip);
                    for o in &h.open {
                        let what = [o.product.clone(), o.version.clone()].into_iter().flatten().collect::<Vec<_>>().join(" ");
                        println!(
                            "  {:<9} {:<22} {}",
                            format!("{}/tcp", o.port),
                            o.service.clone().unwrap_or_else(|| "?".into()),
                            if what.is_empty() { o.banner.clone().unwrap_or_default() } else { what }
                        );
                        if !o.extra.is_empty() {
                            println!("            {}", o.extra.join(" · "));
                        }
                        if let Some(t) = &o.tls {
                            println!(
                                "            {} · certificat {} · émis par {} · expire {}{}",
                                t.version,
                                t.subject.as_deref().unwrap_or("?"),
                                t.issuer.as_deref().unwrap_or("?"),
                                t.not_after.as_deref().unwrap_or("?"),
                                if t.self_signed { " · auto-signé" } else { "" }
                            );
                        }
                        for w in o.weakness.iter().chain(o.risk.iter()) {
                            println!("            ! {w}");
                        }
                    }
                    for u in &h.udp {
                        println!(
                            "  {:<9} {:<22} {:<14} {}",
                            format!("{}/udp", u.port),
                            u.service.clone().unwrap_or_else(|| "?".into()),
                            u.state,
                            u.detail.clone().unwrap_or_default()
                        );
                        if let Some(w) = &u.weakness {
                            println!("            ! {w}");
                        }
                    }
                }
                let all: Vec<nguba_net::checks::Finding> = r.hosts.iter().flat_map(|h| h.findings.iter().cloned()).collect();
                if !all.is_empty() {
                    println!();
                    println!("VÉRIFICATIONS DE SÉCURITÉ");
                    for h in &r.hosts {
                        for f in &h.findings {
                            let port = f.port.map(|p| format!("{p}/{}", f.proto)).unwrap_or_else(|| "-".into());
                            println!("  [{:<8}] {:<16} {:<10} {}", f.severity, h.ip.to_string(), port, f.title);
                            if let Some(d) = &f.detail {
                                println!("             {d}");
                            }
                            println!("             → {}", f.fix);
                        }
                    }
                }
                let counts = nguba_net::checks::counts(&all);
                let (score, grade) = nguba_net::report::score(&counts);
                let n: usize = r.hosts.iter().map(|h| h.open.len() + h.udp.iter().filter(|u| u.state == "open").count()).sum();
                println!(
                    "{n} port(s) ouvert(s), {} essai(s) en {:.1} s{} · note {grade} ({score}/100) · {}",
                    r.probes,
                    r.seconds,
                    r.profile.as_ref().map(|p| format!(" · profil {p}")).unwrap_or_default(),
                    counts.iter().filter(|(_, n)| *n > 0).map(|(s, n)| format!("{n} {s}")).collect::<Vec<_>>().join(", ")
                );
                if let Some(d) = &r.diff {
                    print_diff(d);
                }
            }
            if vulns {
                let items: Vec<(String, String)> = r
                    .hosts
                    .iter()
                    .flat_map(|h| h.open.iter())
                    .filter_map(|o| Some((o.product.clone()?, o.version.clone()?)))
                    .collect();
                if items.is_empty() {
                    eprintln!("Aucun logiciel avec version repéré : pas de recherche de CVE.");
                } else {
                    eprintln!("Recherche des CVE connues (base NVD)...");
                    let v = nguba_osint::vulns::check_all(&nguba_osint::default_dir(), &paths.audit, &items);
                    if json {
                        println!("{}", serde_json::to_string(&v)?);
                    } else {
                        print_vulns(&v);
                    }
                }
            }
        }
        NetAction::Profiles => {
            for (name, what) in ops::PROFILES {
                println!("{name:<9} {what}");
            }
        }
        NetAction::History { limit, json } => {
            let list = nguba_net::history::list(&paths.history);
            if json {
                println!("{}", serde_json::to_string(&list[..list.len().min(limit)])?);
            } else {
                if list.is_empty() {
                    println!("Aucun scan enregistré.");
                }
                for e in list.iter().take(limit) {
                    println!(
                        "{}  {:<9} {:<20} {:<9} {:>3} appareil(s) {:>4} port(s) {:>3} constat(s)  {}",
                        nguba_net::report::fmt_time(e.time),
                        if e.kind == "ports" { "ports" } else { "découverte" },
                        e.target,
                        e.profile.clone().unwrap_or_else(|| "-".into()),
                        e.hosts,
                        e.ports,
                        e.findings,
                        e.file.display()
                    );
                }
            }
        }
        NetAction::Report { file, out, vulns } => {
            let out = out.unwrap_or_else(|| nguba_net::user_dir().join("rapports").join(format!("rapport-{}.html", nguba_net::now_secs())));
            let v = if vulns {
                let items = ops::report_products(&paths, file.as_deref());
                if items.is_empty() {
                    serde_json::Value::Array(Vec::new())
                } else {
                    eprintln!("Recherche des CVE connues (base NVD)...");
                    serde_json::to_value(nguba_osint::vulns::check_all(&nguba_osint::default_dir(), &paths.audit, &items))?
                }
            } else {
                serde_json::Value::Array(Vec::new())
            };
            match ops::report(&paths, file.as_deref(), &v, &out) {
                Ok(f) => println!("Rapport : {} (ouvrez-le dans un navigateur ; Ctrl+P pour l'enregistrer en PDF)", f.display()),
                Err(e) => anyhow::bail!(e),
            }
        }
        NetAction::Traceroute { target, max_hops, json } => {
            let t = match ops::traceroute(&paths, &target, max_hops) {
                Ok(t) => t,
                Err(e) if e.contains("périmètre") => return refused(e),
                Err(e) => anyhow::bail!(e),
            };
            if json {
                println!("{}", serde_json::to_string(&t)?);
            } else {
                for h in &t.hops {
                    let rtt = h.rtt_ms.iter().map(|r| r.map(|v| format!("{v} ms")).unwrap_or_else(|| "*".into())).collect::<Vec<_>>().join("  ");
                    println!(
                        "{:>2}  {:<16} {:<14} {}",
                        h.ttl,
                        h.ip.map(|i| i.to_string()).unwrap_or_else(|| "*".into()),
                        rtt,
                        h.name.clone().unwrap_or_default()
                    );
                }
                println!("{} en {} saut(s), {:.1} s", if t.reached { "Destination atteinte" } else { "Destination non atteinte" }, t.hops.len(), t.seconds);
            }
        }
        NetAction::Devices { trust, untrust, label, json } => {
            if let Some((key, trusted)) = trust.map(|k| (k, true)).or(untrust.map(|k| (k, false))) {
                let mut inv = nguba_net::inventory::Inventory::load(&paths.devices);
                if !inv.set(&key, label.clone(), trusted) {
                    anyhow::bail!("Appareil inconnu : {key}");
                }
                inv.save(&paths.devices)?;
                println!("{key} : {}", if trusted { "appareil connu et fiable" } else { "à surveiller" });
                return Ok(ExitCode::SUCCESS);
            }
            let new = ops::watch_new_devices(&paths);
            let inv = nguba_net::inventory::Inventory::load(&paths.devices);
            if json {
                println!("{}", serde_json::json!({ "devices": inv.devices, "new": new }));
            } else {
                for d in &inv.devices {
                    println!(
                        "{} {:<16} {:<18} {:<24} vu le {}",
                        if d.trusted { "  " } else { "? " },
                        d.ip,
                        d.mac.clone().unwrap_or_else(|| "-".into()),
                        d.label.clone().or(d.name.clone()).unwrap_or_default(),
                        nguba_net::report::fmt_time(d.last_seen)
                    );
                }
                for d in &new {
                    println!("NOUVEL APPAREIL {} {}", d.ip, d.mac.clone().unwrap_or_default());
                }
                println!("{} appareil(s) connu(s) ; « ? » = pas encore marqué comme fiable (--trust <MAC>)", inv.devices.len());
            }
        }
        NetAction::Connections { internet, json } => {
            let mut v = connections::list();
            if internet {
                v.retain(|c| c.remote_public);
            }
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else {
                for c in &v {
                    let remote = match (c.remote_ip, c.remote_port) {
                        (Some(ip), Some(p)) => format!("{ip}:{p}"),
                        _ => "-".into(),
                    };
                    println!(
                        "{} {:<28} {:<40} {:<12} {:>6} {}",
                        c.proto,
                        format!("{}:{}", c.local_ip, c.local_port),
                        remote,
                        c.state,
                        c.pid,
                        c.process.clone().unwrap_or_else(|| "?".into())
                    );
                }
                println!("{} connexion(s)", v.len());
            }
        }
        NetAction::Capture { seconds, max_mb, out_dir, stop_file, live_file, scope_file, audit_file, json } => {
            let mut p = paths.clone();
            if let Some(s) = scope_file {
                p.scope = s;
            }
            if let Some(a) = audit_file {
                p.audit = a;
            }
            if !json {
                println!("Capture pendant {seconds} s du trafic des adresses du périmètre…");
            }
            let r = ops::capture(&p, seconds, max_mb, out_dir.as_deref(), stop_file.as_deref(), live_file.as_deref(), &cancel, |e, t| {
                if !json {
                    eprint!("\rCapture : {e}/{t} s");
                }
            });
            match r {
                Ok(r) => {
                    if json {
                        println!("{}", serde_json::to_string(&r)?);
                    } else {
                        eprintln!();
                        print_analysis(&r.analysis);
                        println!("Fichier : {}", r.file);
                    }
                }
                Err(e) if e.contains("périmètre") => return refused(e),
                Err(e) => {
                    if json {
                        println!("{}", serde_json::json!({ "error": e }));
                    }
                    anyhow::bail!(e)
                }
            }
        }
        NetAction::Analyze { file, json } => {
            let bytes = std::fs::read(&file).with_context(|| format!("lecture de {}", file.display()))?;
            let a = nguba_net::packets::analyze_file(&bytes).map_err(anyhow::Error::msg)?;
            if json {
                println!("{}", serde_json::to_string(&a)?);
            } else {
                print_analysis(&a);
            }
        }
        NetAction::Audit { limit } => {
            for e in nguba_net::audit::recent(&paths.audit, limit) {
                println!("{}  {:<12} {:<20} {:<10} {}", e.time, e.action, e.target, e.user, e.detail);
            }
            println!("({})", paths.audit.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_diff(d: &nguba_net::history::Diff) {
    if d.is_empty() {
        println!("Aucun changement depuis le scan du {}.", nguba_net::report::fmt_time(d.since));
        return;
    }
    println!("CHANGEMENTS depuis le scan du {}", nguba_net::report::fmt_time(d.since));
    for h in &d.new_hosts {
        println!("  + appareil {h}");
    }
    for h in &d.gone_hosts {
        println!("  - appareil {h}");
    }
    for c in &d.opened {
        println!("  + port {}:{}/{} {}", c.ip, c.port, c.proto, c.service.clone().unwrap_or_default());
    }
    for c in &d.closed {
        println!("  - port {}:{}/{} {}", c.ip, c.port, c.proto, c.service.clone().unwrap_or_default());
    }
    for c in &d.changed {
        println!("  ~ {}:{}/{} {} → {}", c.ip, c.port, c.proto, c.before.clone().unwrap_or_else(|| "?".into()), c.after.clone().unwrap_or_else(|| "?".into()));
    }
}

fn print_analysis(a: &nguba_net::packets::Analysis) {
    println!("{} paquet(s), {} octet(s) sur {:.1} s ({} doublon(s) ignoré(s))", a.packets, a.bytes, a.seconds, a.duplicates);
    for al in &a.alerts {
        println!("ALERTE [{}] {}", al.severity, al.text);
    }
    println!("Protocoles : {}", a.protocols.iter().map(|c| format!("{} {}", c.name, c.count)).collect::<Vec<_>>().join(", "));
    println!("Machines :");
    for h in a.hosts.iter().take(10) {
        println!("  {:<40} {:>10} envoyés {:>10} reçus{}", h.ip.to_string(), h.bytes_sent, h.bytes_received, if h.public { "  (Internet)" } else { "" });
    }
    if !a.dns.is_empty() {
        println!("Noms DNS demandés : {}", a.dns.iter().take(20).map(|c| c.name.clone()).collect::<Vec<_>>().join(", "));
    }
    if !a.tls_sites.is_empty() {
        println!("Sites HTTPS : {}", a.tls_sites.iter().take(20).map(|c| c.name.clone()).collect::<Vec<_>>().join(", "));
    }
    if !a.http_sites.is_empty() {
        println!("Sites HTTP (en clair) : {}", a.http_sites.iter().take(20).map(|c| c.name.clone()).collect::<Vec<_>>().join(", "));
    }
}

/// Lit `update_url` dans `config.json` sans dépendre du service.
fn config_community_rules(data: &std::path::Path) -> bool {
    std::fs::read(data.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("community_rules")?.as_bool())
        .unwrap_or(true)
}

fn config_update_url(data: &std::path::Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(data.join("config.json")).ok()?).ok()?;
    v.get("update_url")?.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn print_vulns(list: &[nguba_osint::vulns::ProductVulns]) {
    for p in list {
        if let Some(e) = &p.error {
            println!("{} {} : non vérifié ({e})", p.product, p.version);
            continue;
        }
        let ex = p.vulns.iter().filter(|v| v.exploited).count();
        println!(
            "{} {} : {} CVE connue(s), pire gravité : {}{}",
            p.product,
            p.version,
            p.vulns.len(),
            p.verdict,
            if ex > 0 { format!(", {ex} EXPLOITÉE(S) ACTIVEMENT") } else { String::new() }
        );
        for v in p.vulns.iter().take(15) {
            let score = v.score.map(|s| format!(" {s:.1}")).unwrap_or_default();
            let flag = if v.exploited { if v.ransomware { " [exploitée, rançongiciel]" } else { " [exploitée]" } } else { "" };
            let mut sum: String = v.summary.chars().take(110).collect();
            if v.summary.chars().count() > 110 {
                sum.push('…');
            }
            println!("  {:<16} {}{score}{flag}  {sum}", v.id, v.severity);
        }
        if p.vulns.len() > 15 {
            println!("  … et {} autres", p.vulns.len() - 15);
        }
    }
    println!("{}", nguba_osint::vulns::NVD_NOTICE);
}

fn run_protect(action: ProtectAction) -> Result<ExitCode> {
    use nguba_monitor::vault;
    let data = nguba_engine::data_dir();
    match action {
        ProtectAction::Analyze { file, json } => {
            let Some(r) = nguba_engine::risk::assess_file(&file) else {
                anyhow::bail!("{} n'est pas un exécutable Windows lisible", file.display());
            };
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!("Score de risque : {}/100 ({})", r.score, match r.level { "eleve" => "élevé", l => l });
                if let Some(s) = &r.signer {
                    println!("Signé par : {s}");
                }
                for x in &r.reasons {
                    println!("  {:+4}  {}", x.points, x.text);
                }
            }
            Ok(if r.score >= nguba_engine::risk::HIGH { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }
        ProtectAction::CheckLaunch { image, parent, cmd } => {
            let ev = nguba_behavior::exploit::ProcStart { pid: 0, image, cmdline: cmd, parent_pid: 0, parent_image: parent };
            let all = nguba_behavior::exploit::evaluate_all(&ev);
            if all.is_empty() {
                println!("Aucune règle ne correspond : lancement normal.");
                return Ok(ExitCode::SUCCESS);
            }
            for f in all {
                println!("[{:?}] {} ({}, {})", f.severity, f.title, f.rule, f.mitre);
                println!("    {}", f.explanation);
            }
            Ok(ExitCode::from(1))
        }
        ProtectAction::VaultStatus { json } => {
            let (hist, _) = vault::read_index(&vault::index_path(&data));
            let versions: usize = hist.iter().map(|h| h.versions.len()).sum();
            let mut shas = std::collections::HashMap::new();
            for h in &hist {
                for v in &h.versions {
                    shas.insert(v.sha256.clone(), v.size);
                }
            }
            let bytes: u64 = shas.values().sum();
            let last = hist.iter().flat_map(|h| h.versions.iter().map(|v| v.saved)).max();
            if json {
                println!("{}", serde_json::json!({ "files": hist.len(), "versions": versions, "bytes": bytes, "last_backup": last }));
            } else {
                println!("Coffre : {} fichier(s), {versions} version(s), {} Mo ; dernière sauvegarde : {}", hist.len(), bytes / 1_048_576, ago(last));
            }
            Ok(ExitCode::SUCCESS)
        }
        ProtectAction::VaultList { filter, limit, json } => {
            let (mut hist, _) = vault::read_index(&vault::index_path(&data));
            if let Some(f) = filter {
                let f = f.to_lowercase();
                hist.retain(|h| h.path.to_string_lossy().to_lowercase().contains(&f));
            }
            hist.sort_by_key(|h| std::cmp::Reverse(h.versions.last().map(|v| v.saved).unwrap_or(0)));
            hist.truncate(limit);
            if json {
                println!("{}", serde_json::to_string(&hist)?);
            } else {
                for h in hist {
                    println!("{}  ({} version(s), dernière {})", h.path.display(), h.versions.len(), ago(h.versions.last().map(|v| v.saved)));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ProtectAction::VaultRestore { path, version, to } => {
            let v = vault::Vault::open(&data, Default::default()).context("ouverture du coffre (administrateur requis)")?;
            let h = v.history(&path).with_context(|| format!("{} n'est pas dans le coffre", path.display()))?;
            let ver = match version {
                Some(n) => h.versions.get(n.checked_sub(1).context("versions numérotées à partir de 1")?).context("version inexistante")?,
                None => h.versions.last().context("aucune version")?,
            };
            let dest = to.unwrap_or_else(|| path.clone());
            v.restore_to(&ver.sha256, &dest).map_err(anyhow::Error::msg)?;
            println!("Restauré vers {}", dest.display());
            Ok(ExitCode::SUCCESS)
        }
        ProtectAction::VaultRollback { folder, before } => {
            let v = vault::Vault::open(&data, Default::default()).context("ouverture du coffre (administrateur requis)")?;
            let (hist, _) = vault::read_index(&vault::index_path(&data));
            let fk = folder.to_string_lossy().to_lowercase();
            let touched: Vec<vault::Touched> = hist
                .iter()
                .filter(|h| h.path.to_string_lossy().to_lowercase().starts_with(&fk))
                .map(|h| vault::Touched { op: nguba_behavior::FileOp::Write, path: h.path.clone() })
                .collect();
            let rep = vault::undo_attack(&v, &touched, before);
            println!("{} fichier(s) restauré(s), {} échec(s)", rep.restored.len(), rep.failed.len());
            for (p, e) in rep.failed.iter().take(20) {
                println!("  échec : {} : {e}", p.display());
            }
            Ok(if rep.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
    }
}

//! Intelligence réseau de NGUBA.
//!
//! L'interface observe toutes les 5 secondes les connexions de l'ordinateur
//! (et le cache DNS de Windows), apprend le comportement normal de chaque
//! programme, puis signale les écarts avec une explication en français
//! simple ([`explain`]) et des ripostes proposées en simulation d'abord
//! ([`respond`]).
//!
//! Détections :
//! - adresse présente dans une liste de blocage (centres de commande) ;
//! - port réputé dangereux (Metasploit, IRC de botnets, Tor, minage, SMB vers Internet…) ;
//! - **balise** : connexions répétées vers le même serveur à rythme régulier ;
//! - **balayage** : un programme contacte beaucoup de machines en une minute ;
//! - après apprentissage : nouveau pays, nouveau port, nouvelle écoute ;
//! - programme non signé lancé depuis Téléchargements, Temp… qui va sur Internet ;
//! - DNS : noms générés par algorithme, tunnel DNS, DNS dynamique.
//!
//! Rien n'est envoyé en ligne : les réputations viennent des bases locales
//! de `nguba-osint`. Le contenu des échanges n'est jamais lu.

pub mod behavior_report;
pub mod collect;
pub mod domains;
pub mod explain;
pub mod respond;

use explain::{Attack, Explanation};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Intervalle conseillé entre deux observations.
pub const SAMPLE_SECS: u64 = 5;
/// Durée d'apprentissage global au premier lancement.
pub const LEARNING_SECS: u64 = 3600;
/// Un programme apparu après l'apprentissage a sa propre période de grâce.
pub const PROGRAM_GRACE_SECS: u64 = 1800;
const MAX_PROFILES: usize = 600;
const MAX_FINDINGS: usize = 400;
const MAX_DOMAINS: usize = 800;
const MAX_IP_NAMES: usize = 4000;
pub const STATE_FILE: &str = "intel-state.json";

pub fn default_dir() -> PathBuf {
    nguba_net::user_dir().join("intel")
}

// ------------------------------------------------------------ observations --

/// Une connexion vue à un instant donné.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConnObs {
    /// Chemin complet de l'exécutable (ou son nom si illisible).
    pub exe: String,
    pub name: String,
    pub proto: String,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// `established`, `syn_sent`, `listen`…
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsName {
    pub name: String,
    pub ips: Vec<IpAddr>,
    /// Programme qui a demandé ce nom (suivi DNS du service), si connu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Observation {
    pub time: u64,
    pub conns: Vec<ConnObs>,
    pub dns: Vec<DnsName>,
}

/// Réputation d'une adresse (bases locales).
#[derive(Debug, Clone, Default)]
pub struct Reputation {
    pub country: Option<String>,
    pub org: Option<String>,
    pub asn: Option<u32>,
    /// (liste, signification)
    pub lists: Vec<(String, String)>,
}

/// Ce dont le moteur a besoin du reste de l'application (remplaçable dans les tests).
pub trait Context {
    fn lookup(&self, ip: IpAddr) -> Reputation;
    /// Signature numérique valide ? `None` si inconnu.
    fn signed(&self, exe: &str) -> Option<bool>;
}

/// Contexte réel : bases OSINT + vérification des signatures Windows.
pub struct LiveContext<'a> {
    pub osint: &'a nguba_osint::Osint,
}

impl Context for LiveContext<'_> {
    fn lookup(&self, ip: IpAddr) -> Reputation {
        let i = self.osint.lookup(ip);
        Reputation { country: i.country, org: i.org, asn: i.asn, lists: i.blocklists.into_iter().map(|h| (h.list, h.meaning)).collect() }
    }
    fn signed(&self, exe: &str) -> Option<bool> {
        let p = Path::new(exe);
        if !p.is_absolute() {
            return None;
        }
        let s = nguba_privacy::signature::check_cached(p);
        Some(s.is_trusted())
    }
}

// ---------------------------------------------------------------- findings --

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 10,
            Severity::High => 25,
            Severity::Critical => 45,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "information",
            Severity::Low => "faible",
            Severity::Medium => "moyenne",
            Severity::High => "élevée",
            Severity::Critical => "critique",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Kind {
    Blocklisted { list: String, meaning: String },
    SuspiciousPort { reason: String },
    Beaconing { interval: u64, count: usize, jitter_pct: u32 },
    FanOut { hosts: usize, lan: bool },
    /// Connexions d'administration à distance vers plusieurs machines du réseau local.
    LateralMovement { hosts: usize, ports: Vec<u16> },
    NewCountry { country: String },
    NewPort,
    NewListener,
    UntrustedLocation { place: String },
    DgaDomain { score: u8 },
    DnsTunnel { subdomains: usize },
    DynDns,
    /// Programme qui interroge un service d'IA (agent possible).
    AiApi { provider: String, reseller: bool },
    /// Service de collecte, de partage ou de tunnel public (exfiltration possible).
    ExfilService { service: String },
}

impl Kind {
    pub fn tag(&self) -> &'static str {
        match self {
            Kind::Blocklisted { .. } => "blocklisted",
            Kind::SuspiciousPort { .. } => "suspicious_port",
            Kind::Beaconing { .. } => "beaconing",
            Kind::FanOut { .. } => "fan_out",
            Kind::LateralMovement { .. } => "lateral_movement",
            Kind::NewCountry { .. } => "new_country",
            Kind::NewPort => "new_port",
            Kind::NewListener => "new_listener",
            Kind::UntrustedLocation { .. } => "untrusted_location",
            Kind::DgaDomain { .. } => "dga_domain",
            Kind::DnsTunnel { .. } => "dns_tunnel",
            Kind::DynDns => "dyndns",
            Kind::AiApi { .. } => "ai_api",
            Kind::ExfilService { .. } => "exfil_service",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// À examiner.
    #[default]
    Open,
    /// Vu par l'utilisateur.
    Acknowledged,
    /// « C'est normal » : ne sera plus signalé.
    Allowed,
}

/// Ripostes proposées pour une anomalie.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Suggested {
    BlockProgram { exe: String },
    BlockIp { ip: String },
    IsolateInternet,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    pub kind: Kind,
    pub severity: Severity,
    /// Confiance dans la détection (0-100).
    pub confidence: u8,
    pub title: String,
    pub program: Option<String>,
    pub exe: Option<String>,
    pub remote: Option<String>,
    pub remote_port: Option<u16>,
    pub domain: Option<String>,
    pub country: Option<String>,
    pub org: Option<String>,
    pub signed: Option<bool>,
    pub explanation: Explanation,
    pub attack: Option<Attack>,
    pub actions: Vec<Suggested>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: u64,
    #[serde(default)]
    pub status: Status,
}

// ----------------------------------------------------------------- état ----

/// Comportement appris d'un programme.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub exe: String,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Nombre d'observations où le programme avait une connexion.
    pub samples: u64,
    /// Port distant -> nombre d'observations.
    pub ports: BTreeMap<u16, u32>,
    /// Pays -> nombre d'observations.
    pub countries: BTreeMap<String, u32>,
    pub orgs: BTreeMap<String, u32>,
    /// Ports locaux en écoute (accessibles depuis le réseau).
    pub listens: BTreeSet<u16>,
    /// Adresses distantes distinctes vues (plafonné).
    pub remotes: u32,
    /// Connexions Internet en cours à la dernière observation.
    pub current: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DomainSeen {
    #[serde(flatten)]
    pub info: domains::DomainInfo,
    pub ips: Vec<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Programmes qui ont demandé ce nom.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub samples: u64,
    pub connections: u64,
    pub dns_names: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub started: u64,
    pub learning_until: u64,
    pub updated: u64,
    pub profiles: BTreeMap<String, Profile>,
    pub findings: Vec<Finding>,
    pub domains: BTreeMap<String, DomainSeen>,
    /// IP -> (nom de domaine, date) d'après le cache DNS.
    pub ip_names: BTreeMap<String, (String, u64)>,
    pub stats: Stats,
}

/// Suivi des nouvelles connexions d'un couple programme / serveur.
#[derive(Debug, Default)]
struct Track {
    prev_local: BTreeSet<u16>,
    starts: VecDeque<u64>,
}

/// Moteur : état persistant + suivis en mémoire.
pub struct Engine {
    pub state: State,
    tracks: HashMap<(String, IpAddr, u16), Track>,
    /// Par programme : (date, adresse, port, réseau local) des nouvelles connexions sur 60 s.
    fan: HashMap<String, VecDeque<(u64, IpAddr, u16, bool)>>,
    /// Par programme : connexions d'administration vers le réseau local sur 10 min.
    lateral: HashMap<String, VecDeque<(u64, IpAddr, u16)>>,
    tunnels: domains::TunnelWatch,
    signed_cache: HashMap<String, Option<bool>>,
}

const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "vivaldi.exe", "iexplore.exe", "msedgewebview2.exe", "arc.exe"];
/// Ports d'administration à distance : partage de fichiers et exécution à
/// distance (SMB, RPC), WinRM, bureau à distance, SSH, Telnet, VNC.
const ADMIN_PORTS: &[u16] = &[445, 139, 135, 5985, 5986, 3389, 22, 23, 5900];
/// Fenêtre d'observation des déplacements latéraux.
const LATERAL_WINDOW: u64 = 600;
const WEB_PORTS: &[u16] = &[80, 443, 53, 853, 123, 8080, 8443, 5228, 5223, 3478, 19302];
const MAIL_APPS: &[&str] = &["outlook.exe", "thunderbird.exe", "hxoutlook.exe", "olk.exe", "mailbird.exe", "em client.exe", "mailclient.exe"];

fn is_own(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("nguba")
}

fn lower_name(n: &str) -> String {
    n.rsplit(['\\', '/']).next().unwrap_or(n).to_ascii_lowercase()
}

/// Port distant réputé dangereux : (raison, gravité).
pub fn port_reputation(port: u16, program: &str) -> Option<(&'static str, Severity)> {
    let p = lower_name(program);
    Some(match port {
        4444 | 4445 => ("le port par défaut de Metasploit, un outil de prise de contrôle à distance utilisé lors d'attaques", Severity::High),
        1337 | 31337 | 12345 | 54321 | 6666 => ("des portes dérobées et chevaux de Troie historiques", Severity::Medium),
        6667..=6669 | 6697 => ("le clavardage IRC, très utilisé pour piloter des réseaux de machines zombies (botnets)", Severity::Medium),
        9001 | 9030 | 9050 | 9051 | 9150 => ("le réseau d'anonymisation Tor, qui sert aussi à cacher les serveurs de commande de logiciels malveillants", Severity::Medium),
        3333 | 5555 | 7777 | 14433 | 14444 | 45560 | 45700 => ("les serveurs de minage de cryptomonnaie (un mineur caché utilise votre ordinateur à votre insu)", Severity::Medium),
        445 | 139 => ("le partage de fichiers Windows (SMB), qui ne devrait jamais sortir vers Internet : c'est le chemin des vers comme WannaCry et du vol de mots de passe", Severity::High),
        23 => ("Telnet, un accès à distance ancien et non chiffré", Severity::Medium),
        25 if !MAIL_APPS.contains(&p.as_str()) => ("l'envoi direct de courriels : un programme qui n'est pas une messagerie et qui envoie des courriels peut être un robot de spam", Severity::Medium),
        _ => return None,
    })
}

/// Dossiers où les logiciels sérieux ne s'installent pas.
pub fn untrusted_place(exe: &str) -> Option<&'static str> {
    let e = exe.to_ascii_lowercase().replace('/', "\\");
    if !e.contains('\\') {
        return None;
    }
    if e.contains("\\appdata\\local\\temp\\") || e.contains("\\windows\\temp\\") {
        Some("un dossier temporaire")
    } else if e.contains("\\downloads\\") || e.contains("\\téléchargements\\") {
        Some("le dossier Téléchargements")
    } else if e.contains("\\users\\public\\") {
        Some("le dossier public des utilisateurs")
    } else if e.contains("\\$recycle.bin\\") {
        Some("la corbeille")
    } else if e.contains("\\desktop\\") || e.contains("\\bureau\\") {
        Some("le Bureau")
    } else if let Some(rest) = e.split("\\appdata\\roaming\\").nth(1) {
        // Directement dans Roaming (pas dans un sous-dossier d'éditeur).
        (!rest.contains('\\')).then_some("le dossier AppData\\Roaming")
    } else if let Some(rest) = e.strip_prefix("c:\\programdata\\") {
        (!rest.contains('\\')).then_some("la racine de ProgramData")
    } else {
        None
    }
}

/// Services d'IA (API de modèles de langage) : (suffixe de domaine, nom, revendeur douteux).
/// D'après l'alerte du FBI sur ARTEX (FLASH-20261113-001), les agents
/// d'attaque appellent ces API ; xcai.pro est un revendeur cité comme indicateur.
pub const AI_APIS: &[(&str, &str, bool)] = &[
    ("api.anthropic.com", "Anthropic (Claude)", false),
    ("api.openai.com", "OpenAI (GPT)", false),
    ("api.deepseek.com", "DeepSeek", false),
    ("open.bigmodel.cn", "Zhipu (GLM)", false),
    ("api.x.ai", "xAI (Grok)", false),
    ("api.moonshot.cn", "Moonshot (Kimi)", false),
    ("api.moonshot.ai", "Moonshot (Kimi)", false),
    ("generativelanguage.googleapis.com", "Google (Gemini)", false),
    ("openrouter.ai", "OpenRouter", false),
    ("api.mistral.ai", "Mistral", false),
    ("api.groq.com", "Groq", false),
    ("api.together.xyz", "Together AI", false),
    ("dashscope.aliyuncs.com", "Alibaba (Qwen)", false),
    ("dashscope-intl.aliyuncs.com", "Alibaba (Qwen)", false),
    ("api.siliconflow.cn", "SiliconFlow", false),
    ("api.fireworks.ai", "Fireworks AI", false),
    ("xcai.pro", "xcai.pro (revendeur d'accès IA cité par le FBI)", true),
];

/// Services de collecte, partage de fichiers ou tunnels publics.
pub const EXFIL_SERVICES: &[(&str, &str)] = &[
    ("webhook.site", "webhook.site"),
    ("pipedream.net", "Pipedream"),
    ("requestbin.net", "RequestBin"),
    ("interact.sh", "interactsh"),
    ("oast.pro", "interactsh (OAST)"),
    ("oast.fun", "interactsh (OAST)"),
    ("oast.live", "interactsh (OAST)"),
    ("oast.me", "interactsh (OAST)"),
    ("burpcollaborator.net", "Burp Collaborator"),
    ("ngrok.io", "ngrok"),
    ("ngrok-free.app", "ngrok"),
    ("ngrok.app", "ngrok"),
    ("trycloudflare.com", "tunnel Cloudflare éphémère"),
    ("transfer.sh", "transfer.sh"),
    ("file.io", "file.io"),
    ("gofile.io", "Gofile"),
    ("temp.sh", "temp.sh"),
    ("api.telegram.org", "robot Telegram"),
];

/// Applications qui utilisent normalement un service d'IA.
const AI_APPS: &[&str] = &[
    "claude.exe", "chatgpt.exe", "code.exe", "cursor.exe", "windsurf.exe", "msedgewebview2.exe", "copilot.exe", "m365copilot.exe",
    "notion.exe", "obsidian.exe", "slack.exe", "teams.exe", "ms-teams.exe", "zed.exe", "warp.exe", "lm studio.exe", "ollama.exe",
    "jan.exe", "trae.exe", "kiro.exe", "idea64.exe", "pycharm64.exe", "rider64.exe", "devenv.exe", "raycast.exe", "perplexity.exe",
];

fn domain_match<'a, T: Copy>(name: &str, table: &'a [(&'a str, T)]) -> Option<(&'a str, T)> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    table.iter().find(|(d, _)| n == *d || n.ends_with(&format!(".{d}"))).map(|(d, t)| (*d, *t))
}

/// Service d'IA correspondant à un nom de domaine : (nom, revendeur douteux).
pub fn ai_provider(name: &str) -> Option<(&'static str, bool)> {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    AI_APIS.iter().find(|(d, _, _)| n == *d || n.ends_with(&format!(".{d}"))).map(|(_, p, r)| (*p, *r))
}

pub fn exfil_service(name: &str) -> Option<&'static str> {
    domain_match(name, EXFIL_SERVICES).map(|(_, s)| s)
}

fn is_lan(ip: IpAddr) -> bool {
    !nguba_net::connections::is_public(ip) && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

fn short_id(key: &str) -> String {
    // FNV-1a 64 bits : identifiant stable et court.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Niveau de menace réseau, pour l'écran principal.
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    /// `calme`, `surveillance`, `eleve`, `critique`
    pub level: &'static str,
    pub level_label: &'static str,
    /// 0 (rien à signaler) à 100.
    pub score: u32,
    pub learning: bool,
    pub learning_left: u64,
    pub started: u64,
    pub updated: u64,
    pub stats: Stats,
    pub open: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
    pub programs: Vec<ProgramView>,
    pub domains: Vec<DomainSeen>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramView {
    pub name: String,
    pub exe: String,
    pub risk: u32,
    pub findings: usize,
    pub countries: Vec<(String, u32)>,
    pub ports: Vec<(u16, u32)>,
    pub listens: Vec<u16>,
    pub remotes: u32,
    pub current: u32,
    pub first_seen: u64,
    pub last_seen: u64,
    pub learning: bool,
}

impl Engine {
    pub fn new(now: u64) -> Self {
        let state = State { started: now, learning_until: now + LEARNING_SECS, ..Default::default() };
        Self::from_state(state)
    }

    fn from_state(state: State) -> Self {
        Self { state, tracks: HashMap::new(), fan: HashMap::new(), lateral: HashMap::new(), tunnels: Default::default(), signed_cache: HashMap::new() }
    }

    pub fn load(dir: &Path, now: u64) -> Self {
        match std::fs::read(dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice::<State>(&b).ok()) {
            Some(s) if s.started > 0 => Self::from_state(s),
            _ => Self::new(now),
        }
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!("{STATE_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec(&self.state).unwrap_or_default())?;
        std::fs::rename(&tmp, dir.join(STATE_FILE))
    }

    pub fn learning(&self, now: u64) -> bool {
        now < self.state.learning_until
    }

    fn signed(&mut self, ctx: &dyn Context, exe: &str) -> Option<bool> {
        if let Some(s) = self.signed_cache.get(exe) {
            return *s;
        }
        let s = ctx.signed(exe);
        self.signed_cache.insert(exe.to_string(), s);
        s
    }

    /// Nom de domaine connu pour une IP.
    pub fn name_of(&self, ip: &IpAddr) -> Option<&str> {
        self.state.ip_names.get(&ip.to_string()).map(|(n, _)| n.as_str())
    }

    fn describe_remote(&self, ip: IpAddr, rep: &Reputation) -> String {
        let mut parts = Vec::new();
        if let Some(n) = self.name_of(&ip) {
            parts.push(n.to_string());
        }
        if let Some(c) = &rep.country {
            parts.push(c.clone());
        }
        match (&rep.asn, &rep.org) {
            (Some(a), Some(o)) => parts.push(format!("AS{a} {o}")),
            (None, Some(o)) => parts.push(o.clone()),
            _ => {}
        }
        if parts.is_empty() {
            ip.to_string()
        } else {
            format!("{ip} ({})", parts.join(", "))
        }
    }

    /// Ajoute ou met à jour une anomalie. Renvoie `Some` si elle est nouvelle (ou rouverte).
    #[allow(clippy::too_many_arguments)]
    fn raise(
        &mut self,
        now: u64,
        kind: Kind,
        severity: Severity,
        confidence: u8,
        exe: Option<&str>,
        remote: Option<(IpAddr, &Reputation)>,
        port: Option<u16>,
        domain: Option<&str>,
        signed: Option<bool>,
    ) -> Option<Finding> {
        // Clé de regroupement : même type, même programme, même cible.
        let target = match (&kind, remote, domain) {
            (Kind::NewCountry { country }, _, _) => country.clone(),
            (Kind::FanOut { .. }, _, _) => port.map(|p| p.to_string()).unwrap_or_default(),
            (Kind::NewListener | Kind::NewPort | Kind::SuspiciousPort { .. }, _, _) => format!("{}:{}", remote.map(|r| r.0.to_string()).unwrap_or_default(), port.unwrap_or(0)),
            (Kind::DgaDomain { .. } | Kind::DnsTunnel { .. } | Kind::DynDns, _, Some(d)) => d.to_string(),
            (Kind::AiApi { provider, .. }, _, _) => provider.clone(),
            (Kind::ExfilService { service }, _, _) => service.clone(),
            (_, Some((ip, _)), _) => ip.to_string(),
            _ => String::new(),
        };
        let key = format!("{}|{}|{}", kind.tag(), exe.map(|e| e.to_ascii_lowercase()).unwrap_or_default(), target);
        let id = short_id(&key);
        if let Some(f) = self.state.findings.iter_mut().find(|f| f.id == id) {
            if f.status == Status::Allowed {
                return None;
            }
            let reopened = f.status == Status::Acknowledged && severity > f.severity;
            f.last_seen = now;
            f.count += 1;
            if severity > f.severity {
                f.severity = severity;
            }
            if reopened {
                f.status = Status::Open;
                return Some(f.clone());
            }
            return None;
        }
        let program = exe.map(|e| e.rsplit(['\\', '/']).next().unwrap_or(e).to_string());
        let remote_txt = remote.map(|(ip, rep)| self.describe_remote(ip, rep)).unwrap_or_default();
        let domain_owned = domain.map(str::to_string).or_else(|| remote.and_then(|(ip, _)| self.name_of(&ip).map(str::to_string)));
        let ctx = explain::Ctx { program: program.as_deref().unwrap_or("Un programme"), remote: &remote_txt, port, domain: domain_owned.as_deref(), signed };
        let (title, explanation, attack) = explain::explain(&kind, &ctx);
        let mut actions = Vec::new();
        if let Some(e) = exe {
            if Path::new(e).is_absolute() || e.contains('\\') {
                actions.push(Suggested::BlockProgram { exe: e.to_string() });
            }
        }
        if let Some((ip, _)) = remote {
            if nguba_net::connections::is_public(ip) {
                actions.push(Suggested::BlockIp { ip: ip.to_string() });
            }
        }
        if severity >= Severity::High {
            actions.push(Suggested::IsolateInternet);
        }
        let f = Finding {
            id,
            kind,
            severity,
            confidence,
            title,
            program,
            exe: exe.map(str::to_string),
            remote: remote.map(|(ip, _)| ip.to_string()),
            remote_port: port,
            domain: domain_owned,
            country: remote.and_then(|(_, r)| r.country.clone()),
            org: remote.and_then(|(_, r)| r.org.clone()),
            signed,
            explanation,
            attack,
            actions,
            first_seen: now,
            last_seen: now,
            count: 1,
            status: Status::Open,
        };
        self.state.findings.push(f.clone());
        if self.state.findings.len() > MAX_FINDINGS {
            // On oublie d'abord les plus anciennes déjà traitées.
            self.state.findings.sort_by_key(|f| (f.status == Status::Open, f.last_seen));
            let excess = self.state.findings.len() - MAX_FINDINGS;
            self.state.findings.drain(..excess);
        }
        Some(f)
    }

    /// Services d'IA et de collecte contactés par un programme.
    fn service_findings(&mut self, now: u64, ctx: &dyn Context, exe: &str, domain: &str, remote: Option<(IpAddr, &Reputation)>, port: Option<u16>) -> Vec<Finding> {
        let mut out = Vec::new();
        let lname = lower_name(exe);
        if is_own(&lname) || BROWSERS.contains(&lname.as_str()) {
            return out;
        }
        let interpreter = matches!(lname.as_str(), "node.exe" | "python.exe" | "python3.exe" | "pythonw.exe" | "bun.exe" | "deno.exe" | "uv.exe" | "java.exe" | "powershell.exe" | "pwsh.exe");
        if let Some((provider, reseller)) = ai_provider(domain) {
            if !AI_APPS.contains(&lname.as_str()) || reseller {
                let signed = self.signed(ctx, exe);
                let place = untrusted_place(exe);
                let sev = if reseller || place.is_some() || signed == Some(false) && !interpreter {
                    Severity::High
                } else if interpreter || signed == Some(true) {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                let conf = if reseller { 85 } else { 50 };
                out.extend(self.raise(now, Kind::AiApi { provider: provider.into(), reseller }, sev, conf, Some(exe), remote, port, Some(domain), signed));
            }
        }
        if let Some(service) = exfil_service(domain) {
            if !(service == "robot Telegram" && lname.starts_with("telegram")) {
                let signed = self.signed(ctx, exe);
                let sev = if signed == Some(false) || untrusted_place(exe).is_some() { Severity::High } else { Severity::Medium };
                out.extend(self.raise(now, Kind::ExfilService { service: service.into() }, sev, 70, Some(exe), remote, port, Some(domain), signed));
            }
        }
        out
    }

    /// Analyse une observation. Renvoie les anomalies nouvelles.
    pub fn observe(&mut self, obs: &Observation, ctx: &dyn Context) -> Vec<Finding> {
        let now = obs.time;
        let mut out = Vec::new();
        self.state.updated = now;
        self.state.stats.samples += 1;
        let learning = self.learning(now);

        // 1. DNS : correspondances IP -> nom, et analyse des nouveaux noms.
        for d in &obs.dns {
            let name = d.name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            for ip in &d.ips {
                self.state.ip_names.insert(ip.to_string(), (name.clone(), now));
            }
            let fresh = !self.state.domains.contains_key(&name);
            let e = self.state.domains.entry(name.clone()).or_insert_with(|| DomainSeen { info: domains::analyze(&name), first_seen: now, ..Default::default() });
            e.last_seen = now;
            for ip in &d.ips {
                let s = ip.to_string();
                if !e.ips.contains(&s) && e.ips.len() < 8 {
                    e.ips.push(s);
                }
            }
            let new_program = d.program.as_ref().is_some_and(|p| !e.programs.iter().any(|x| x.eq_ignore_ascii_case(p)));
            if let Some(p) = &d.program {
                if new_program && e.programs.len() < 6 {
                    e.programs.push(p.clone());
                }
            }
            // Un nom déjà vu est réexaminé s'il est demandé par un nouveau programme.
            if !fresh && !new_program {
                continue;
            }
            if fresh {
                self.state.stats.dns_names += 1;
            }
            let info = e.info.clone();
            let exe = d.program.clone().filter(|p| !is_own(&lower_name(p)));
            let signed = exe.as_deref().and_then(|p| self.signed(ctx, p));
            // Programme connu : non signé = plus grave, signé = moins grave.
            let adjust = |s: Severity| match signed {
                Some(false) => match s {
                    Severity::Low => Severity::Medium,
                    Severity::Medium => Severity::High,
                    x => x,
                },
                Some(true) => match s {
                    Severity::High => Severity::Medium,
                    Severity::Medium => Severity::Low,
                    _ => Severity::Info,
                },
                None => s,
            };
            let exe = exe.as_deref();
            if let Some(e) = exe {
                let found = self.service_findings(now, ctx, e, &name, None, None);
                out.extend(found);
            }
            if info.dga >= 65 {
                let sev = if info.dga >= 80 { Severity::Medium } else { Severity::Low };
                out.extend(self.raise(now, Kind::DgaDomain { score: info.dga }, adjust(sev), info.dga, exe, None, None, Some(&name), signed));
            }
            if info.dyndns {
                out.extend(self.raise(now, Kind::DynDns, adjust(Severity::Low), 60, exe, None, None, Some(&name), signed));
            }
            if fresh {
                if let Some((parent, n)) = self.tunnels.observe(&name, now) {
                    out.extend(self.raise(now, Kind::DnsTunnel { subdomains: n }, adjust(Severity::High).max(Severity::Medium), 70, exe, None, None, Some(&parent), signed));
                }
            }
        }

        // 2. Connexions.
        let mut seen_keys: HashMap<(String, IpAddr, u16), BTreeSet<u16>> = HashMap::new();
        let mut current: HashMap<String, u32> = HashMap::new();
        let mut touched: BTreeSet<String> = BTreeSet::new();
        for c in &obs.conns {
            if is_own(&c.name) || c.exe.is_empty() {
                continue;
            }
            let key = c.exe.to_ascii_lowercase();
            let lname = lower_name(&c.name);
            // Écoute accessible depuis le réseau.
            if c.state == "listen" {
                if !c.local_ip.is_unspecified() || c.local_port >= 49152 || c.proto != "TCP" {
                    continue;
                }
                let known = self.state.profiles.get(&key).map(|p| (p.listens.contains(&c.local_port), p.first_seen, p.samples));
                let prof = self.profile(&key, c, now);
                prof.listens.insert(c.local_port);
                if let Some((false, first, samples)) = known {
                    if !learning && now.saturating_sub(first) > PROGRAM_GRACE_SECS && samples > 30 {
                        let signed = self.signed(ctx, &c.exe);
                        let sev = if signed == Some(true) { Severity::Low } else { Severity::Medium };
                        out.extend(self.raise(now, Kind::NewListener, sev, 55, Some(&c.exe), None, Some(c.local_port), None, signed));
                    }
                }
                continue;
            }
            let (Some(rip), Some(rport)) = (c.remote, c.remote_port) else { continue };
            if rip.is_loopback() || rip.is_unspecified() {
                continue;
            }
            if c.state != "established" && c.state != "syn_sent" {
                continue;
            }
            self.state.stats.connections += 1;
            seen_keys.entry((key.clone(), rip, rport)).or_default().insert(c.local_port);
            let public = nguba_net::connections::is_public(rip);
            let rep = if public { ctx.lookup(rip) } else { Reputation::default() };
            if public {
                *current.entry(key.clone()).or_default() += 1;
            }

            // Profil (avant mise à jour, pour les nouveautés).
            let before = self.state.profiles.get(&key).map(|p| (p.first_seen, p.samples, p.ports.contains_key(&rport), rep.country.as_ref().map(|cc| p.countries.contains_key(cc))));
            {
                let first_touch = touched.insert(key.clone());
                let prof = self.profile(&key, c, now);
                if first_touch {
                    prof.samples += 1;
                }
                *prof.ports.entry(rport).or_default() += 1;
                if let Some(cc) = &rep.country {
                    *prof.countries.entry(cc.clone()).or_default() += 1;
                }
                if let Some(o) = &rep.org {
                    if prof.orgs.len() < 40 || prof.orgs.contains_key(o) {
                        *prof.orgs.entry(o.clone()).or_default() += 1;
                    }
                }
            }

            if !public {
                continue;
            }
            // Services d'IA et de collecte (nom connu grâce au cache DNS).
            if let Some(n) = self.name_of(&rip).map(str::to_string) {
                let found = self.service_findings(now, ctx, &c.exe, &n, Some((rip, &rep)), Some(rport));
                out.extend(found);
            }
            // Listes de blocage.
            for (list, meaning) in &rep.lists {
                let signed = self.signed(ctx, &c.exe);
                out.extend(self.raise(now, Kind::Blocklisted { list: list.clone(), meaning: meaning.clone() }, Severity::Critical, 90, Some(&c.exe), Some((rip, &rep)), Some(rport), None, signed));
            }
            // Ports réputés.
            if let Some((reason, sev)) = port_reputation(rport, &c.name) {
                let signed = self.signed(ctx, &c.exe);
                let sev = if signed == Some(true) && sev > Severity::Low { Severity::Low } else { sev };
                out.extend(self.raise(now, Kind::SuspiciousPort { reason: reason.into() }, sev, 60, Some(&c.exe), Some((rip, &rep)), Some(rport), None, signed));
            }
            // Emplacement douteux.
            if let Some(place) = untrusted_place(&c.exe) {
                let signed = self.signed(ctx, &c.exe);
                if signed != Some(true) {
                    let sev = if signed == Some(false) { Severity::High } else { Severity::Medium };
                    out.extend(self.raise(now, Kind::UntrustedLocation { place: place.into() }, sev, 65, Some(&c.exe), Some((rip, &rep)), Some(rport), None, signed));
                }
            }
            // Nouveautés (après apprentissage, hors navigateurs).
            if let Some((first, samples, port_known, country_known)) = before {
                let mature = !learning && now.saturating_sub(first) > PROGRAM_GRACE_SECS && samples >= 60;
                if mature && !BROWSERS.contains(&lname.as_str()) {
                    if country_known == Some(false) {
                        let cc = rep.country.clone().unwrap_or_default();
                        let signed = self.signed(ctx, &c.exe);
                        let sev = if signed == Some(false) { Severity::Medium } else { Severity::Low };
                        out.extend(self.raise(now, Kind::NewCountry { country: cc }, sev, 40, Some(&c.exe), Some((rip, &rep)), Some(rport), None, signed));
                    }
                    if !port_known && !WEB_PORTS.contains(&rport) && rport < 49152 {
                        out.extend(self.raise(now, Kind::NewPort, Severity::Low, 35, Some(&c.exe), Some((rip, &rep)), Some(rport), None, None));
                    }
                }
            }
        }
        for (k, n) in &current {
            if let Some(p) = self.state.profiles.get_mut(k) {
                p.current = *n;
            }
        }
        for (k, p) in self.state.profiles.iter_mut() {
            if !current.contains_key(k) {
                p.current = 0;
            }
        }

        // 3. Nouvelles connexions : balises et balayages.
        let mut starts: Vec<(String, IpAddr, u16)> = Vec::new();
        for (k, locals) in &seen_keys {
            let t = self.tracks.entry(k.clone()).or_default();
            if locals.iter().any(|l| !t.prev_local.contains(l)) {
                t.starts.push_back(now);
                if t.starts.len() > 24 {
                    t.starts.pop_front();
                }
                starts.push(k.clone());
            }
            t.prev_local = locals.clone();
        }
        for (k, t) in self.tracks.iter_mut() {
            if !seen_keys.contains_key(k) {
                t.prev_local.clear();
            }
        }
        self.tracks.retain(|_, t| t.starts.back().is_some_and(|&s| now.saturating_sub(s) < 7200));

        for (exe_key, ip, port) in starts {
            let fan = self.fan.entry(exe_key.clone()).or_default();
            fan.push_back((now, ip, port, is_lan(ip)));
            while fan.front().is_some_and(|(t, ..)| now.saturating_sub(*t) > 60) {
                fan.pop_front();
            }
            if fan.len() > 2000 {
                fan.pop_front();
            }
            let exe = obs.conns.iter().find(|c| c.exe.eq_ignore_ascii_case(&exe_key)).map(|c| c.exe.clone()).unwrap_or(exe_key.clone());

            // Balayage : beaucoup d'hôtes distincts en 60 s.
            let lan_hosts: BTreeSet<IpAddr> = fan.iter().filter(|x| x.3).map(|x| x.1).collect();
            let same_port: BTreeSet<IpAddr> = fan.iter().filter(|x| x.2 == port && !WEB_PORTS.contains(&x.2)).map(|x| x.1).collect();
            if lan_hosts.len() >= 20 {
                out.extend(self.raise(now, Kind::FanOut { hosts: lan_hosts.len(), lan: true }, Severity::High, 75, Some(&exe), None, None, None, None));
            } else if same_port.len() >= 15 {
                out.extend(self.raise(now, Kind::FanOut { hosts: same_port.len(), lan: false }, Severity::High, 70, Some(&exe), None, Some(port), None, None));
            }

            // Déplacement latéral : administration à distance de plusieurs machines du réseau.
            if is_lan(ip) && ADMIN_PORTS.contains(&port) && !is_own(&lower_name(&exe)) {
                let lat = self.lateral.entry(exe_key.clone()).or_default();
                lat.push_back((now, ip, port));
                while lat.front().is_some_and(|(t, ..)| now.saturating_sub(*t) > LATERAL_WINDOW) {
                    lat.pop_front();
                }
                if lat.len() > 500 {
                    lat.pop_front();
                }
                let hosts: BTreeSet<IpAddr> = lat.iter().map(|x| x.1).collect();
                if hosts.len() >= 3 && lan_hosts.len() < 20 {
                    let ports: Vec<u16> = lat.iter().map(|x| x.2).collect::<BTreeSet<_>>().into_iter().collect();
                    let signed = self.signed(ctx, &exe);
                    let system = lower_name(&exe) == "system";
                    let sev = match signed {
                        Some(false) if !system => Severity::High,
                        _ => Severity::Medium,
                    };
                    out.extend(self.raise(now, Kind::LateralMovement { hosts: hosts.len(), ports }, sev, 70, Some(&exe), None, None, None, signed));
                }
            }

            // Balise : intervalles réguliers vers un serveur Internet.
            if !nguba_net::connections::is_public(ip) {
                continue;
            }
            let Some(t) = self.tracks.get(&(exe_key.clone(), ip, port)) else { continue };
            if let Some((interval, count, jitter)) = beacon(&t.starts) {
                let rep = ctx.lookup(ip);
                let signed = self.signed(ctx, &exe);
                let mut sev = match signed {
                    Some(true) => Severity::Low,
                    Some(false) => Severity::High,
                    None => Severity::Medium,
                };
                if !rep.lists.is_empty() {
                    sev = Severity::Critical;
                }
                if BROWSERS.contains(&lower_name(&exe).as_str()) && sev < Severity::Critical {
                    sev = Severity::Info;
                }
                out.extend(self.raise(now, Kind::Beaconing { interval, count, jitter_pct: jitter }, sev, 60, Some(&exe), Some((ip, &rep)), Some(port), None, signed));
            }
        }

        self.trim(now);
        out.retain(|f| f.severity > Severity::Info);
        out
    }

    fn profile(&mut self, key: &str, c: &ConnObs, now: u64) -> &mut Profile {
        let p = self.state.profiles.entry(key.to_string()).or_insert_with(|| Profile { name: c.name.clone(), exe: c.exe.clone(), first_seen: now, ..Default::default() });
        p.last_seen = now;
        p
    }

    fn trim(&mut self, now: u64) {
        if self.state.profiles.len() > MAX_PROFILES {
            let mut v: Vec<(u64, String)> = self.state.profiles.iter().map(|(k, p)| (p.last_seen, k.clone())).collect();
            v.sort();
            for (_, k) in v.into_iter().take(self.state.profiles.len() - MAX_PROFILES) {
                self.state.profiles.remove(&k);
            }
        }
        if self.state.domains.len() > MAX_DOMAINS {
            let mut v: Vec<(u64, String)> = self.state.domains.iter().map(|(k, d)| (d.last_seen, k.clone())).collect();
            v.sort();
            for (_, k) in v.into_iter().take(self.state.domains.len() - MAX_DOMAINS) {
                self.state.domains.remove(&k);
            }
        }
        if self.state.ip_names.len() > MAX_IP_NAMES {
            let mut v: Vec<(u64, String)> = self.state.ip_names.iter().map(|(k, (_, t))| (*t, k.clone())).collect();
            v.sort();
            for (_, k) in v.into_iter().take(self.state.ip_names.len() - MAX_IP_NAMES) {
                self.state.ip_names.remove(&k);
            }
        }
        let _ = now;
    }

    /// Change l'état d'une anomalie (`open`, `acknowledged`, `allowed`).
    pub fn set_status(&mut self, id: &str, status: Status) -> bool {
        match self.state.findings.iter_mut().find(|f| f.id == id) {
            Some(f) => {
                f.status = status;
                true
            }
            None => false,
        }
    }

    /// Recommence l'apprentissage (garde les anomalies marquées « normales »).
    pub fn reset(&mut self, now: u64) {
        let allowed: Vec<Finding> = self.state.findings.iter().filter(|f| f.status == Status::Allowed).cloned().collect();
        *self = Self::new(now);
        self.state.findings = allowed;
    }

    pub fn overview(&self, now: u64) -> Overview {
        let open: Vec<&Finding> = self.state.findings.iter().filter(|f| f.status == Status::Open && f.severity > Severity::Info).collect();
        let recent = |f: &&&Finding| now.saturating_sub(f.last_seen) < 86400;
        let score: u32 = open.iter().filter(recent).map(|f| f.severity.weight()).sum::<u32>().min(100);
        let max = open.iter().filter(recent).map(|f| f.severity).max();
        let (level, level_label) = match max {
            Some(Severity::Critical) => ("critique", "Menace active"),
            Some(Severity::High) => ("eleve", "Risque élevé"),
            Some(Severity::Medium) => ("surveillance", "À surveiller"),
            _ => ("calme", "Réseau calme"),
        };
        let mut by_severity = BTreeMap::new();
        for f in &open {
            *by_severity.entry(f.severity.label().to_string()).or_insert(0) += 1;
        }
        let mut findings: Vec<Finding> = self.state.findings.iter().filter(|f| f.severity > Severity::Info).cloned().collect();
        findings.sort_by(|a, b| (b.status == Status::Open).cmp(&(a.status == Status::Open)).then(b.severity.cmp(&a.severity)).then(b.last_seen.cmp(&a.last_seen)));
        findings.truncate(200);
        let learning = self.learning(now);
        let mut programs: Vec<ProgramView> = self
            .state
            .profiles
            .values()
            .map(|p| {
                let mine: Vec<&Finding> = self.state.findings.iter().filter(|f| f.status == Status::Open && f.exe.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(&p.exe))).collect();
                let mut countries: Vec<(String, u32)> = p.countries.iter().map(|(k, v)| (k.clone(), *v)).collect();
                countries.sort_by_key(|c| std::cmp::Reverse(c.1));
                countries.truncate(8);
                let mut ports: Vec<(u16, u32)> = p.ports.iter().map(|(k, v)| (*k, *v)).collect();
                ports.sort_by_key(|c| std::cmp::Reverse(c.1));
                ports.truncate(8);
                ProgramView {
                    name: p.name.clone(),
                    exe: p.exe.clone(),
                    risk: mine.iter().map(|f| f.severity.weight()).sum::<u32>().min(100),
                    findings: mine.len(),
                    countries,
                    ports,
                    listens: p.listens.iter().copied().collect(),
                    remotes: p.remotes,
                    current: p.current,
                    first_seen: p.first_seen,
                    last_seen: p.last_seen,
                    learning: learning || now.saturating_sub(p.first_seen) < PROGRAM_GRACE_SECS,
                }
            })
            .collect();
        programs.sort_by(|a, b| b.risk.cmp(&a.risk).then(b.current.cmp(&a.current)).then(b.last_seen.cmp(&a.last_seen)));
        programs.truncate(80);
        let mut domains: Vec<DomainSeen> = self.state.domains.values().cloned().collect();
        domains.sort_by(|a, b| {
            let ra = a.info.dga as u32 + if a.info.dyndns { 70 } else { 0 } + if a.info.long_label { 70 } else { 0 };
            let rb = b.info.dga as u32 + if b.info.dyndns { 70 } else { 0 } + if b.info.long_label { 70 } else { 0 };
            (rb >= 65).cmp(&(ra >= 65)).then(rb.cmp(&ra)).then(b.last_seen.cmp(&a.last_seen))
        });
        domains.truncate(200);
        Overview {
            level,
            level_label,
            score,
            learning,
            learning_left: self.state.learning_until.saturating_sub(now),
            started: self.state.started,
            updated: self.state.updated,
            stats: self.state.stats.clone(),
            open: open.len(),
            by_severity,
            findings,
            programs,
            domains,
        }
    }
}

/// Rythme régulier ? Renvoie (intervalle typique en s, nombre, écart en %).
///
/// Deux cas :
/// - **régulier** (6 connexions ou plus) : écart-type ≤ 12 % de la moyenne
///   (ou ≤ 3,5 s, le bruit de l'observation toutes les 5 s) ;
/// - **régulier avec gigue** (10 connexions ou plus) : les outils de commande
///   à distance ajoutent volontairement un hasard (« jitter », souvent 10 à
///   50 %) pour échapper au critère précédent. On regarde alors la médiane :
///   au moins 80 % des intervalles à ±50 % de la médiane, aucun plus de 3 fois
///   la médiane (sauf un : une mise en veille), et une dispersion (écart
///   absolu médian) ≤ 30 %. L'écart renvoyé est alors cet écart absolu médian.
pub fn beacon(starts: &VecDeque<u64>) -> Option<(u64, usize, u32)> {
    if starts.len() < 6 {
        return None;
    }
    let v: Vec<f64> = starts.iter().copied().collect::<Vec<_>>().windows(2).map(|w| w[1].saturating_sub(w[0]) as f64).collect();
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / v.len() as f64;
    let sd = var.sqrt();
    // L'observation toutes les 5 s ajoute jusqu'à ±5 s de bruit.
    if (20.0..=3600.0).contains(&mean) && (sd <= 0.12 * mean || sd <= 3.5) {
        return Some((mean.round() as u64, starts.len(), ((sd / mean) * 100.0).round() as u32));
    }
    if starts.len() < 10 {
        return None;
    }
    let median = |xs: &mut Vec<f64>| {
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = xs.len();
        if n % 2 == 1 { xs[n / 2] } else { (xs[n / 2 - 1] + xs[n / 2]) / 2.0 }
    };
    let med = median(&mut v.clone());
    if !(20.0..=3600.0).contains(&med) {
        return None;
    }
    let near = v.iter().filter(|x| (**x - med).abs() <= 0.5 * med).count();
    let far = v.iter().filter(|x| **x > 3.0 * med).count();
    let mad = median(&mut v.iter().map(|x| (x - med).abs()).collect());
    let ok = near * 5 >= v.len() * 4 && far <= 1 && mad <= 0.3 * med;
    ok.then(|| (med.round() as u64, starts.len(), ((mad / med) * 100.0).round() as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    struct Fake;
    impl Context for Fake {
        fn lookup(&self, ip: IpAddr) -> Reputation {
            let bad = ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
            Reputation {
                country: Some(if ip.to_string().starts_with("198.") { "NL" } else { "FR" }.into()),
                org: Some("Exemple".into()),
                asn: Some(64500),
                lists: if bad { vec![("Feodo Tracker".into(), "serveur de commande de botnet".into())] } else { vec![] },
            }
        }
        fn signed(&self, exe: &str) -> Option<bool> {
            Some(!exe.to_ascii_lowercase().contains("downloads"))
        }
    }

    fn conn(exe: &str, ip: [u8; 4], port: u16, lport: u16) -> ConnObs {
        ConnObs {
            exe: exe.into(),
            name: exe.rsplit('\\').next().unwrap().into(),
            proto: "TCP".into(),
            local_ip: "192.168.1.10".parse().unwrap(),
            local_port: lport,
            remote: Some(IpAddr::from(ip)),
            remote_port: Some(port),
            state: "established".into(),
        }
    }

    #[test]
    fn ai_apis_and_exfil_services() {
        let mut e = Engine::new(1000);
        let agent = r"C:\Users\bob\Downloads\svc.exe";
        let obs = Observation {
            time: 1000,
            conns: vec![conn(agent, [198, 51, 100, 7], 443, 50010), conn(r"C:\Program Files\Claude\claude.exe", [198, 51, 100, 8], 443, 50011)],
            dns: vec![
                DnsName { name: "api.deepseek.com".into(), ips: vec![IpAddr::from([198, 51, 100, 7])], program: None },
                DnsName { name: "api.anthropic.com".into(), ips: vec![IpAddr::from([198, 51, 100, 8])], program: None },
                DnsName { name: "abc.webhook.site".into(), ips: vec![IpAddr::from([198, 51, 100, 9])], program: Some(r"C:\Tools\up.exe".into()) },
            ],
        };
        let f = e.observe(&obs, &Fake);
        let ai: Vec<&Finding> = f.iter().filter(|f| f.kind.tag() == "ai_api").collect();
        assert_eq!(ai.len(), 1, "seul l'agent inconnu est signalé, pas Claude");
        assert_eq!(ai[0].severity, Severity::High);
        assert_eq!(ai[0].domain.as_deref(), Some("api.deepseek.com"));
        let ex = f.iter().find(|f| f.kind.tag() == "exfil_service").unwrap();
        assert_eq!(ex.severity, Severity::Medium);
        assert_eq!(ai_provider("xcai.pro"), Some(("xcai.pro (revendeur d'accès IA cité par le FBI)", true)));
        assert!(exfil_service("evil.ngrok-free.app").is_some());
        assert!(exfil_service("notwebhook.site").is_none());
    }

    #[test]
    fn blocklist_port_and_place() {
        let mut e = Engine::new(1000);
        let obs = Observation {
            time: 1000,
            conns: vec![
                conn(r"C:\Program Files\A\a.exe", [203, 0, 113, 66], 443, 50000),
                conn(r"C:\Users\bob\Downloads\facture.exe", [203, 0, 113, 9], 4444, 50001),
            ],
            dns: vec![],
        };
        let f = e.observe(&obs, &Fake);
        let tags: Vec<&str> = f.iter().map(|f| f.kind.tag()).collect();
        assert!(tags.contains(&"blocklisted"));
        assert!(tags.contains(&"suspicious_port"));
        assert!(tags.contains(&"untrusted_location"));
        let bl = f.iter().find(|f| f.kind.tag() == "blocklisted").unwrap();
        assert_eq!(bl.severity, Severity::Critical);
        assert!(bl.actions.contains(&Suggested::BlockIp { ip: "203.0.113.66".into() }));
        // Même situation : pas de doublon, compteur augmenté.
        assert!(e.observe(&Observation { time: 1005, ..obs.clone() }, &Fake).is_empty());
        assert_eq!(e.state.findings.iter().find(|x| x.kind.tag() == "blocklisted").unwrap().count, 2);
        let o = e.overview(1005);
        assert_eq!(o.level, "critique");
        // « C'est normal » : plus jamais signalé.
        let id = bl.id.clone();
        assert!(e.set_status(&id, Status::Allowed));
        assert!(e.observe(&Observation { time: 1010, ..obs }, &Fake).iter().all(|f| f.id != id));
    }

    #[test]
    fn beacon_detected_and_irregular_ignored() {
        let mut e = Engine::new(0);
        let exe = r"C:\Users\bob\AppData\Local\x\agent.exe";
        let mut found = None;
        // Une connexion courte toutes les 60 s (nouveau port local à chaque fois).
        for i in 0..80u64 {
            let t = 10_000 + i * 5;
            let conns = if i % 12 == 0 { vec![conn(exe, [198, 51, 100, 7], 8443, 50000 + i as u16)] } else { vec![] };
            for f in e.observe(&Observation { time: t, conns, dns: vec![] }, &Fake) {
                if let Kind::Beaconing { interval, .. } = f.kind {
                    found = Some(interval);
                }
            }
        }
        assert_eq!(found, Some(60));
        // Irrégulier : rien.
        let mut e = Engine::new(0);
        let times = [0u64, 25, 140, 160, 400, 420, 900, 1300];
        for (i, t) in times.iter().enumerate() {
            let f = e.observe(&Observation { time: 10_000 + t, conns: vec![conn(exe, [198, 51, 100, 7], 8443, 50000 + i as u16)], dns: vec![] }, &Fake);
            assert!(f.iter().all(|f| f.kind.tag() != "beaconing"));
            e.observe(&Observation { time: 10_000 + t + 5, conns: vec![], dns: vec![] }, &Fake);
        }
        assert!(beacon(&[0u64, 60, 121, 180, 240, 302].into_iter().collect()).is_some());
    }

    #[test]
    fn jittered_beacon_detected() {
        // Balise de 120 s avec 40 % de gigue (intervalle tiré entre 72 et 120 s).
        let mut x: u32 = 7;
        let mut t = 0u64;
        let mut starts = VecDeque::new();
        for _ in 0..16 {
            starts.push_back(t);
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            t += 72 + (x % 49) as u64;
        }
        let (interval, n, jitter) = beacon(&starts).expect("balise avec gigue");
        assert!((80..=115).contains(&interval), "{interval}");
        assert_eq!(n, 16);
        assert!(jitter > 3, "{jitter}");
        // Activité humaine (rafales puis longues pauses) : rien.
        let human: VecDeque<u64> = [0u64, 30, 45, 400, 410, 1500, 1520, 1600, 3000, 3005, 3100, 5000].into_iter().collect();
        assert!(beacon(&human).is_none());
        // Moins de 10 connexions avec gigue : pas assez de preuves.
        let few: VecDeque<u64> = starts.iter().take(8).copied().collect();
        assert!(beacon(&few).is_none() || beacon(&few).unwrap().2 <= 12);
    }

    #[test]
    fn lateral_movement_to_admin_ports() {
        let mut e = Engine::new(0);
        let exe = r"C:\Users\bob\AppData\Local\Temp\tool.exe";
        let mut kinds = Vec::new();
        for (i, host) in [20u8, 21, 22, 23].iter().enumerate() {
            let t = 10_000 + i as u64 * 30;
            let c = conn(exe, [192, 168, 1, *host], 445, 51000 + i as u16);
            kinds.extend(e.observe(&Observation { time: t, conns: vec![c], dns: vec![] }, &Fake).into_iter().map(|f| (f.kind.tag(), f.severity)));
            e.observe(&Observation { time: t + 5, conns: vec![], dns: vec![] }, &Fake);
        }
        assert!(kinds.iter().any(|(k, s)| *k == "lateral_movement" && *s >= Severity::Medium), "{kinds:?}");
        // Un seul NAS consulté souvent : rien.
        let mut e = Engine::new(0);
        for i in 0..10u64 {
            let c = conn(exe, [192, 168, 1, 10], 445, 52000 + i as u16);
            let f = e.observe(&Observation { time: 10_000 + i * 20, conns: vec![c], dns: vec![] }, &Fake);
            assert!(f.iter().all(|f| f.kind.tag() != "lateral_movement"));
            e.observe(&Observation { time: 10_000 + i * 20 + 5, conns: vec![], dns: vec![] }, &Fake);
        }
    }

    #[test]
    fn lan_sweep_is_fan_out() {
        let mut e = Engine::new(0);
        let conns: Vec<ConnObs> = (1..=30).map(|i| ConnObs { state: "syn_sent".into(), ..conn(r"C:\x\worm.exe", [192, 168, 1, i], 445, 51000 + i as u16) }).collect();
        let f = e.observe(&Observation { time: 5, conns, dns: vec![] }, &Fake);
        assert!(f.iter().any(|f| matches!(f.kind, Kind::FanOut { lan: true, .. })));
        // Nos propres scans ne comptent pas.
        let mut e = Engine::new(0);
        let conns: Vec<ConnObs> = (1..=30).map(|i| conn(r"C:\cd\nguba.exe", [192, 168, 1, i], 445, 52000 + i as u16)).collect();
        assert!(e.observe(&Observation { time: 5, conns, dns: vec![] }, &Fake).is_empty());
    }

    #[test]
    fn novelty_only_after_learning() {
        let mut e = Engine::new(0);
        let exe = r"C:\Program Files\Sync\sync.exe";
        // Pendant l'apprentissage : pays FR, port 443.
        for i in 0..100u64 {
            e.observe(&Observation { time: i * 5, conns: vec![conn(exe, [203, 0, 113, 9], 443, 50000)], dns: vec![] }, &Fake);
        }
        let t = LEARNING_SECS + PROGRAM_GRACE_SECS + 10;
        // Pendant l'apprentissage, rien n'est signalé, même un pays nouveau.
        let f = e.observe(&Observation { time: 400, conns: vec![conn(exe, [198, 51, 100, 1], 443, 50001)], dns: vec![] }, &Fake);
        assert!(f.is_empty());
        let f = e.observe(&Observation { time: t, conns: vec![conn(exe, [198, 18, 0, 1], 2222, 50002)], dns: vec![] }, &Fake);
        assert!(f.iter().any(|f| f.kind.tag() == "new_port"), "{f:?}");
        // NL a été appris pendant l'apprentissage (198.51.100.1) : pas de nouveau pays.
        assert!(f.iter().all(|f| f.kind.tag() != "new_country"));
    }

    #[test]
    fn dns_findings_and_names() {
        let mut e = Engine::new(0);
        let dns = vec![
            DnsName { name: "xkqzjvbwptrq.com".into(), ips: vec!["203.0.113.5".parse().unwrap()], program: None },
            DnsName { name: "monpc.duckdns.org".into(), ips: vec![], program: Some(r"C:\Users\a\Downloads\rat.exe".into()) },
            DnsName { name: "www.wikipedia.org".into(), ips: vec!["198.51.100.20".parse().unwrap()], program: None },
        ];
        let f = e.observe(&Observation { time: 1, conns: vec![], dns }, &Fake);
        assert!(f.iter().any(|f| f.kind.tag() == "dga_domain"));
        let dyn_f = f.iter().find(|f| f.kind.tag() == "dyndns").expect("dyndns");
        // Attribué au programme qui a demandé le nom.
        assert_eq!(dyn_f.program.as_deref(), Some("rat.exe"));
        assert!(e.state.domains["monpc.duckdns.org"].programs.len() == 1);
        assert_eq!(e.name_of(&"198.51.100.20".parse().unwrap()), Some("www.wikipedia.org"));
    }

    #[test]
    fn save_load_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let mut e = Engine::new(5);
        e.observe(&Observation { time: 6, conns: vec![conn(r"C:\a\b.exe", [203, 0, 113, 66], 443, 1)], dns: vec![] }, &Fake);
        e.save(d.path()).unwrap();
        let l = Engine::load(d.path(), 99);
        assert_eq!(l.state.started, 5);
        assert_eq!(l.state.findings.len(), e.state.findings.len());
        assert_eq!(untrusted_place(r"C:\Users\a\AppData\Roaming\evil.exe"), Some("le dossier AppData\\Roaming"));
        assert_eq!(untrusted_place(r"C:\Users\a\AppData\Roaming\Zoom\bin\zoom.exe"), None);
    }
}

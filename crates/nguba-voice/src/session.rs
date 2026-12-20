//! Conversation avec l'assistant : mot d'éveil, fenêtre d'écoute, demande de
//! confirmation, et réponse à dire (avec l'action que l'interface exécute).
//!
//! L'assistant ne fait rien lui-même : il renvoie une [`UiAction`] que
//! l'interface exécute par ses chemins habituels (mêmes boutons, même
//! demande d'autorisation Windows). Ainsi la voix n'ouvre aucun accès que la
//! souris n'avait pas.

use crate::explain;
use crate::intent::{self, Intent, VIEWS};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// D'où vient la phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Micro en écoute permanente : le mot d'éveil est exigé.
    Microphone,
    /// Bouton « parler » ou raccourci : pas besoin du mot d'éveil.
    PushToTalk,
    /// Texte tapé dans la vue Assistant.
    Typed,
}

/// Qui parle, du point de vue des droits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Caller {
    /// La personne devant l'écran (texte tapé, clic) : mêmes droits que la souris.
    #[default]
    Local,
    /// Voix reconnue du propriétaire (super admin).
    Owner,
    /// Voix d'une autre personne (un profil de propriétaire existe).
    Guest,
    /// Phrase trop courte pour reconnaître la voix (un profil existe).
    Unsure,
    /// Aucun profil de propriétaire enregistré : on ne sait pas qui parle.
    Unverified,
}

impl Caller {
    /// Peut demander ce qui affaiblit la protection (toujours avec l'accord de Windows).
    pub fn may_weaken(self) -> bool {
        matches!(self, Caller::Local | Caller::Owner)
    }
    /// Peut lancer des actions et obtenir les détails.
    pub fn may_act(self) -> bool {
        matches!(self, Caller::Local | Caller::Owner | Caller::Unverified)
    }
}

/// Ce que l'interface doit faire après la réponse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum UiAction {
    Navigate { view: String },
    QuickScan,
    FullScan,
    UpdateRules,
    EnableProtection,
    /// Riposte de l'intelligence réseau (même format que `intel_apply`).
    Respond { action: Value },
    Report,
    StopListening,
    Silence,
    /// Action qui affaiblit la protection, demandée par le propriétaire et
    /// confirmée : l'interface la lance par le chemin habituel, qui passe par
    /// la fenêtre d'autorisation administrateur de Windows.
    Weaken { kind: String },
}

/// Faits sur l'état de l'ordinateur, fournis par l'interface.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Facts {
    /// `running`, `stopped`, `not_installed`, `unknown`…
    pub service: String,
    pub rules: Option<usize>,
    /// Date des signatures, déjà lisible (« 20/12/2026 »).
    pub rules_date: Option<String>,
    pub quarantine_count: usize,
    pub threats_total: usize,
    /// Événements récents du journal, du plus récent au plus ancien.
    pub recent: Vec<Value>,
    /// Niveau de l'intelligence réseau (« calme », « élevé »…).
    pub network_level: Option<String>,
    pub network_open: usize,
    /// Programmes vus sur Internet par l'intelligence réseau.
    pub network_programs: usize,
    /// Anomalies réseau ouvertes, la plus grave d'abord : (titre, quoi, pourquoi, que faire, programme).
    pub findings: Vec<FindingFacts>,
    /// Posture du bouclier IA : normal, vigilance, alerte, siege.
    pub posture: Option<String>,
    /// Heure locale déjà formatée (« 23 h 05 »).
    pub clock: Option<String>,
    /// Décalage du fuseau local en minutes (UTC+1 → 60).
    pub tz_offset_min: i32,
    pub version: Option<String>,
    pub rules_version: Option<String>,
    pub engine_error: Option<String>,
    pub watch_paths: Vec<String>,
    pub auto_quarantine: bool,
    /// Contenu de la quarantaine.
    pub quarantine: Vec<QuarantineItem>,
    pub network_connections: u64,
    /// Pourquoi le bouclier IA a changé de posture.
    pub posture_cause: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub name: String,
    pub threat: String,
    pub time: u64,
    pub original: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingFacts {
    pub title: String,
    pub what: String,
    pub why: String,
    /// Explications possibles sans danger.
    pub benign: String,
    /// Que faire, dans l'ordre.
    pub todo: Vec<String>,
    pub exe: Option<String>,
    pub program: Option<String>,
    pub remote: Option<String>,
    pub severity: String,
    pub confidence: u8,
    pub last_seen: u64,
    pub count: u64,
}

/// Réponse de l'assistant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    /// Phrase entendue (ou tapée).
    pub heard: String,
    /// Phrase ignorée (pas de mot d'éveil) : ni réponse ni action.
    pub ignored: bool,
    pub intent: Option<Intent>,
    /// Ce que l'assistant dit (et affiche).
    pub say: String,
    pub action: Option<UiAction>,
    /// Question de confirmation en attente (bouton « Confirmer » dans l'interface).
    pub confirm: Option<String>,
    /// L'assistant écoute la suite sans mot d'éveil (quelques secondes).
    pub listening: bool,
    /// Qui a parlé (droits appliqués).
    pub caller: Caller,
}

struct Pending {
    by_owner: bool,
    action: UiAction,
    summary: String,
    deadline_ms: u64,
}

/// État de la conversation.
#[derive(Default)]
pub struct Session {
    awake_until_ms: u64,
    pending: Option<Pending>,
    /// Dernière information donnée (pour « donne-moi les détails »).
    last_topic: Option<Intent>,
    /// Nom du propriétaire, pour le saluer.
    pub owner_name: Option<String>,
}

/// Durée d'écoute après « Nguba » seul ou après une question.
pub const FOLLOW_UP_MS: u64 = 8_000;
/// Délai pour confirmer une action sensible.
pub const CONFIRM_MS: u64 = 30_000;

/// « aucun fichier », « un fichier », « 3 fichiers » (masculin) ; féminin si `fem`.
fn plural(n: usize, one: &str, many: &str, fem: bool) -> String {
    match n {
        0 => format!("{} {one}", if fem { "aucune" } else { "aucun" }),
        1 => format!("{} {one}", if fem { "une" } else { "un" }),
        _ => format!("{n} {many}"),
    }
}

fn cap(t: &str) -> String {
    let mut c = t.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn view_label(id: &str) -> &'static str {
    VIEWS.iter().find(|(v, _, _)| *v == id).map(|(_, l, _)| *l).unwrap_or("cet écran")
}

fn posture_label(p: &str) -> &'static str {
    match p {
        "vigilance" => "en vigilance",
        "alerte" => "en alerte",
        "siege" => "en état de siège",
        _ => "normal",
    }
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_pending(&self, now_ms: u64) -> bool {
        self.pending.as_ref().is_some_and(|p| now_ms < p.deadline_ms)
    }

    pub fn is_listening(&self, now_ms: u64) -> bool {
        now_ms < self.awake_until_ms
    }

    /// Ouvre la fenêtre d'écoute (bouton « parler »).
    pub fn wake(&mut self, now_ms: u64) {
        self.awake_until_ms = now_ms + FOLLOW_UP_MS;
    }

    /// Confirmation ou annulation par un clic.
    pub fn resolve(&mut self, confirm: bool, now_ms: u64) -> Reply {
        let text = if confirm { "confirme" } else { "annule" };
        self.handle(text, Source::Typed, now_ms, &Facts::default())
    }

    /// Traite une phrase (sans reconnaissance du locuteur : texte tapé = personne
    /// devant l'écran, micro = voix non vérifiée).
    pub fn handle(&mut self, text: &str, source: Source, now_ms: u64, facts: &Facts) -> Reply {
        let caller = if source == Source::Microphone { Caller::Unverified } else { Caller::Local };
        self.handle_as(text, source, caller, now_ms, facts)
    }

    /// Traite une phrase en appliquant les droits de `caller`.
    pub fn handle_as(&mut self, text: &str, source: Source, caller: Caller, now_ms: u64, facts: &Facts) -> Reply {
        let heard = text.trim().to_string();
        let mut r = Reply { heard: heard.clone(), caller, ..Default::default() };
        if self.pending.as_ref().is_some_and(|p| now_ms >= p.deadline_ms) {
            self.pending = None;
        }
        if intent::normalize(&heard).is_empty() {
            r.ignored = true;
            return r;
        }
        let command = match (intent::strip_wake(&heard), source) {
            (Some(rest), _) => rest,
            (None, Source::Microphone) => {
                let i = intent::parse(&heard);
                let answers_question = self.pending.is_some() && matches!(i, Intent::Confirm | Intent::Cancel);
                if self.is_listening(now_ms) || answers_question {
                    heard.clone()
                } else {
                    r.ignored = true;
                    return r;
                }
            }
            (None, _) => heard.clone(),
        };
        self.awake_until_ms = 0;
        let mut intent = intent::parse(&command);
        let asked_details = intent == Intent::Details;
        let mut detail = intent::wants_detail(&command);
        if intent == Intent::Details {
            detail = true;
            intent = self.last_topic.clone().unwrap_or(Intent::Status);
        }
        if matches!(intent, Intent::Status | Intent::LastAlerts | Intent::ExplainAlert | Intent::Quarantine | Intent::Network | Intent::Shield | Intent::Help) {
            self.last_topic = Some(intent.clone());
        }
        r.intent = Some(intent.clone());

        // Réponse à une question en attente.
        if let Some(p) = self.pending.take() {
            // Une action demandée par le propriétaire ne se confirme que par lui
            // (ou par un « confirme » trop court pour être vérifié, juste après).
            let can_answer = !p.by_owner || matches!(caller, Caller::Owner | Caller::Unsure | Caller::Local);
            if !can_answer && matches!(intent, Intent::Confirm | Intent::Cancel) {
                self.pending = Some(p);
                r.say = "Je ne reconnais pas votre voix : seul le propriétaire peut confirmer.".into();
                return r;
            }
            match intent {
                Intent::Confirm => {
                    r.say = format!("C'est parti : {}.", p.summary);
                    r.action = Some(p.action);
                    return r;
                }
                Intent::Cancel => {
                    r.say = "D'accord, j'annule.".into();
                    return r;
                }
                _ => {} // autre demande : la question est abandonnée
            }
        }

        // Voix inconnue alors qu'un propriétaire est enregistré : réponses simples seulement.
        if matches!(caller, Caller::Guest | Caller::Unsure) && (asked_details || !matches!(intent, Intent::Wake | Intent::Status | Intent::Time | Intent::Hello | Intent::Thanks | Intent::Help | Intent::Silence | Intent::Confirm | Intent::Cancel)) {
            r.say = if caller == Caller::Unsure {
                "Je n'ai pas eu le temps de reconnaître votre voix. Redites votre demande en une phrase un peu plus longue.".into()
            } else {
                "Je ne reconnais pas votre voix. Je ne réponds qu'aux questions simples, comme l'état de la protection ; les autres demandes sont réservées au propriétaire de l'ordinateur.".into()
            };
            return r;
        }
        if matches!(caller, Caller::Guest | Caller::Unsure) {
            detail = false;
        }

        match intent {
            Intent::Wake => {
                r.say = match (&self.owner_name, caller) {
                    (Some(n), Caller::Owner) if !n.is_empty() => format!("Oui, {n} ?"),
                    _ => "Oui ?".into(),
                };
                self.awake_until_ms = now_ms + FOLLOW_UP_MS;
                r.listening = true;
            }
            Intent::Status => r.say = if detail { status_detail(facts) } else { status_text(facts) },
            Intent::QuickScan => {
                r.say = "Je lance une analyse rapide des endroits où les virus se cachent le plus souvent. Je vous préviens à la fin.".into();
                r.action = Some(UiAction::QuickScan);
            }
            Intent::FullScan => {
                self.ask(&mut r, now_ms, UiAction::FullScan, "analyse complète de tous les disques", "Une analyse complète de tous les disques peut durer une heure ou plus. Je la lance ?");
            }
            Intent::UpdateRules => {
                r.say = "Je cherche de nouvelles signatures. Windows va vous demander l'autorisation administrateur.".into();
                r.action = Some(UiAction::UpdateRules);
            }
            Intent::EnableProtection => {
                if facts.service == "running" {
                    r.say = "La protection en temps réel est déjà active.".into();
                } else {
                    r.say = "J'active la protection en temps réel. Windows va vous demander l'autorisation administrateur.".into();
                    r.action = Some(UiAction::EnableProtection);
                }
            }
            Intent::LastAlerts => r.say = if detail { alerts_detail(facts) } else { alerts_text(facts) },
            Intent::ExplainAlert => r.say = if detail { explain_detail(facts) } else { explain_text(facts) },
            Intent::Quarantine if detail => r.say = quarantine_detail(facts),
            Intent::Network if detail => r.say = network_detail(facts),
            Intent::Shield if detail => r.say = shield_detail(facts),
            Intent::Help if detail => r.say = HELP_DETAIL.into(),
            Intent::Quarantine => {
                r.say = match facts.quarantine_count {
                    0 => "La quarantaine est vide.".into(),
                    n => format!("Il y a {} en quarantaine. Ils sont enfermés et ne peuvent plus rien faire. Je vous ouvre la quarantaine.", plural(n, "fichier", "fichiers", false)),
                };
                if facts.quarantine_count > 0 {
                    r.action = Some(UiAction::Navigate { view: "quarantine".into() });
                }
            }
            Intent::Network => r.say = network_text(facts),
            Intent::Shield => {
                let p = facts.posture.as_deref().unwrap_or("normal");
                let n = facts.recent.iter().filter(|e| matches!(e.get("event").and_then(Value::as_str), Some("exploit_behavior" | "decoy_touched" | "logon_attack"))).count();
                r.say = if p == "normal" && n == 0 {
                    "Aucune attaque automatisée n'a été vue. Le bouclier IA est en posture normale et surveille le rythme des commandes, les fichiers pièges et les connexions.".into()
                } else {
                    format!("Le bouclier IA est {}. {} récemment. Je vous ouvre le bouclier pour le détail.", posture_label(p), if n == 0 { "Pas d'attaque vue".to_string() } else { format!("{} d'attaque vu{}", plural(n, "signe", "signes", false), if n > 1 { "s" } else { "" }) })
                };
                if p != "normal" || n > 0 {
                    r.action = Some(UiAction::Navigate { view: "shield".into() });
                }
            }
            Intent::IsolateProgram => match last_culprit(facts) {
                Some(exe) => {
                    let name = explain::short_name(&exe);
                    let action = UiAction::Respond { action: serde_json::json!({"action": "block_program", "exe": exe}) };
                    let q = format!("Je vais couper l'accès à Internet du programme {name}, signalé récemment. Il pourra continuer à tourner mais plus communiquer. Vous pourrez annuler depuis l'écran Intelligence. Dites « confirme » ou cliquez sur Confirmer.");
                    self.ask(&mut r, now_ms, action, &format!("Internet coupé pour {name}"), &q);
                }
                None => {
                    r.say = "Je ne vois aucun programme signalé récemment. Ouvrez l'écran Intelligence pour choisir le programme à bloquer.".into();
                    r.action = Some(UiAction::Navigate { view: "intel".into() });
                }
            },
            Intent::IsolateComputer => {
                let action = UiAction::Respond { action: serde_json::json!({"action": "isolate_internet"}) };
                self.ask(&mut r, now_ms, action, "ordinateur isolé d'Internet", "Je vais couper Internet pour tout l'ordinateur. Le réseau local, comme l'imprimante, reste accessible. Vous pourrez rétablir Internet depuis l'écran Intelligence. Dites « confirme » ou cliquez sur Confirmer.");
            }
            Intent::Report => {
                r.say = "Je vous ouvre le bouclier IA : le bouton « Rapport comportemental » prépare un rapport imprimable du réseau et des programmes.".into();
                r.action = Some(UiAction::Navigate { view: "shield".into() });
            }
            Intent::Open { view } => {
                r.say = format!("J'ouvre {}.", view_label(&view));
                r.action = Some(UiAction::Navigate { view });
            }
            Intent::Help => r.say = HELP.into(),
            Intent::Time => r.say = facts.clock.as_ref().map(|c| format!("Il est {c}.")).unwrap_or_else(|| "Je n'ai pas l'heure.".into()),
            Intent::Hello => r.say = "Bonjour ! Je suis l'assistant de NGUBA. Demandez-moi l'état de la protection, une analyse, ou de vous expliquer une alerte.".into(),
            Intent::Thanks => r.say = "Avec plaisir.".into(),
            Intent::Silence => r.action = Some(UiAction::Silence),
            Intent::StopListening => {
                r.say = "Je n'écoute plus. Cliquez sur le micro pour me réveiller.".into();
                r.action = Some(UiAction::StopListening);
            }
            Intent::Details => r.say = status_detail(facts),
            Intent::Confirm | Intent::Cancel => r.say = "Il n'y a rien à confirmer en ce moment.".into(),
            Intent::Weaken { kind } if kind == "exclusion" && caller.may_weaken() => {
                r.say = "NGUBA n'a pas de liste d'exclusions : aucun dossier n'échappe aux analyses. Si un fichier sain a été mis en quarantaine par erreur, dites « restaure le fichier de la quarantaine ».".into();
            }
            Intent::Weaken { kind } => {
                let what = weaken_label(&kind);
                if caller.may_weaken() {
                    let q = format!("Vous me demandez de {what}. Cela affaiblit la protection. Après votre confirmation, Windows vous demandera l'autorisation administrateur à l'écran. Dites « confirme » ou cliquez sur Confirmer.");
                    let by_owner = caller == Caller::Owner;
                    self.ask(&mut r, now_ms, UiAction::Weaken { kind: kind.clone() }, &format!("je lance la demande pour {what} ; acceptez la fenêtre de Windows si c'est bien vous"), &q);
                    if let Some(p) = self.pending.as_mut() {
                        p.by_owner = by_owner;
                    }
                } else if caller == Caller::Unverified {
                    r.say = format!("Par sécurité, je ne peux pas {what} à la voix : une voix peut être imitée ou venir d'une vidéo. Enregistrez votre voix de propriétaire dans les Réglages pour pouvoir me le demander, toujours avec l'accord de Windows, ou faites-le dans l'interface.");
                } else {
                    r.say = format!("Je ne reconnais pas votre voix : seul le propriétaire peut me demander de {what}.");
                }
            }
            Intent::Unknown => r.say = "Je n'ai pas compris. Dites par exemple : « état de la protection », « lance une analyse rapide » ou « explique la dernière alerte ».".into(),
        }
        if !detail && caller.may_act() && matches!(r.intent, Some(Intent::Status | Intent::LastAlerts | Intent::ExplainAlert | Intent::Network | Intent::Shield | Intent::Quarantine)) && !r.say.is_empty() && !r.say.contains("détail") {
            r.say.push_str(" Dites « détails » pour tout savoir.");
        }
        r
    }

    fn ask(&mut self, r: &mut Reply, now_ms: u64, action: UiAction, summary: &str, question: &str) {
        self.pending = Some(Pending { by_owner: false, action, summary: summary.into(), deadline_ms: now_ms + CONFIRM_MS });
        self.awake_until_ms = now_ms + FOLLOW_UP_MS;
        r.say = question.into();
        r.confirm = Some(question.into());
        r.listening = true;
    }
}

pub const HELP: &str = "Voici ce que je sais faire. « État de la protection ». « Lance une analyse rapide » ou « complète ». « Mets à jour les signatures ». « Quelles sont les dernières alertes » et « explique la dernière alerte ». « Qu'y a-t-il en quarantaine ». « Qui est connecté à Internet ». « Y a-t-il une attaque ». « Isole ce programme » ou « coupe Internet », toujours avec confirmation. Et « ouvre » suivi d'un écran, comme le journal ou les réglages. Pour votre sécurité, ce qui affaiblit la protection n'est possible qu'avec la voix enregistrée du propriétaire, et toujours avec l'accord de Windows.";

pub const HELP_DETAIL: &str = "Toutes les commandes, à dire après « Nguba », ou directement après avoir cliqué sur le micro. Pour l'état : « état de la protection », « suis-je protégé ? ». Pour les analyses : « lance une analyse rapide », « lance une analyse complète », qui demande confirmation car elle est longue. Pour les signatures : « mets à jour les signatures ». Pour les alertes : « quelles sont les dernières alertes », « explique la dernière alerte », « pourquoi ? ». Pour la quarantaine : « qu'y a-t-il en quarantaine ». Pour le réseau : « qui est connecté à Internet », « état du réseau ». Pour les attaques : « y a-t-il une attaque », « état du bouclier ». Pour réagir : « isole ce programme » coupe Internet au dernier programme signalé, « coupe Internet » isole tout l'ordinateur ; les deux demandent votre confirmation, par « confirme » ou par un clic, et s'annulent par « annule ». Pour naviguer : « ouvre » suivi de l'accueil, l'analyse, la quarantaine, le journal, le réseau, la carte, l'intelligence, le bouclier, la protection avancée, la confidentialité, les bases, les réglages ou À propos. Après chaque réponse, dites « détails » pour avoir toute l'information, ou ajoutez « en détail » à votre question. Enfin : « tais-toi » coupe ma voix, « arrête d'écouter » met le micro en pause. Ce qui affaiblit la protection, comme la désactiver, débloquer un programme, sortir un fichier de quarantaine ou rétablir Internet, n'est accepté que de la voix enregistrée du propriétaire ou au clavier, après votre confirmation, puis la fenêtre d'autorisation administrateur de Windows. Les autres voix n'obtiennent que des réponses simples : l'état de la protection, l'heure et l'aide. Le son du micro est traité sur cet ordinateur et n'est jamais enregistré ni envoyé.";

fn when(f: &Facts, secs: u64) -> String {
    explain::when(secs, f.tz_offset_min)
}

fn service_said(service: &str) -> &'static str {
    match service {
        "running" => "La protection en temps réel est active : chaque fichier créé ou modifié dans les dossiers surveillés est analysé aussitôt, et les comportements de rançongiciel sont bloqués.",
        "stopped" => "La protection en temps réel est arrêtée : seuls les fichiers que vous analysez vous-même sont vérifiés. Dites « active la protection » pour la relancer.",
        "starting" => "La protection en temps réel est en train de démarrer.",
        "not_installed" => "Le service de protection en temps réel n'est pas installé. Seules les analyses à la demande fonctionnent ; réinstallez NGUBA pour l'avoir.",
        _ => "Je n'arrive pas à lire l'état du service de protection en temps réel.",
    }
}

fn status_detail(f: &Facts) -> String {
    let mut p: Vec<String> = Vec::new();
    if let Some(v) = &f.version {
        p.push(format!("Voici l'état complet de NGUBA, version {v}."));
    }
    p.push(service_said(&f.service).into());
    if !f.watch_paths.is_empty() {
        let names: Vec<String> = f.watch_paths.iter().map(|w| explain::short_name(w)).collect();
        p.push(format!("Dossiers surveillés : {}.", names.join(", ")));
    }
    p.push(if f.auto_quarantine { "Les menaces trouvées sont mises en quarantaine automatiquement.".into() } else { "Les menaces trouvées sont signalées mais pas mises en quarantaine automatiquement.".to_string() });
    match (f.rules, &f.rules_date) {
        (Some(n), Some(d)) => p.push(format!("{n} signatures de virus sont chargées, à jour du {d}{}.", f.rules_version.as_ref().map(|v| format!(", version {v}")).unwrap_or_default())),
        (Some(n), None) => p.push(format!("{n} signatures de virus sont chargées.")),
        _ => p.push("Les signatures sont encore en cours de chargement.".into()),
    }
    if let Some(e) = &f.engine_error {
        p.push(format!("Problème du moteur d'analyse : {e}."));
    }
    p.push(format!("Depuis l'installation, {} au total.", plural(f.threats_total, "menace détectée", "menaces détectées", true)));
    p.push(format!("En quarantaine : {}.", plural(f.quarantine_count, "fichier", "fichiers", false)));
    let alerts: Vec<String> = f.recent.iter().filter(|e| explain::headline(e).is_some()).take(5).map(|e| {
        let w = when(f, e.get("time").and_then(Value::as_u64).unwrap_or(0));
        format!("{}{}", explain::headline(e).unwrap_or_default(), if w.is_empty() { String::new() } else { format!(", {w}") })
    }).collect();
    if alerts.is_empty() {
        p.push("Aucune alerte récente.".into());
    } else {
        p.push(format!("Alertes récentes : {}.", alerts.join(" ; ")));
    }
    if let Some(l) = &f.network_level {
        p.push(format!("Réseau : {l}, {} à examiner.", plural(f.network_open, "anomalie", "anomalies", true)));
    }
    let posture = f.posture.as_deref().unwrap_or("normal");
    p.push(format!("Bouclier IA : posture {}{}.", posture_label(posture), f.posture_cause.as_ref().filter(|_| posture != "normal").map(|c| format!(", à cause de : {c}")).unwrap_or_default()));
    p.join(" ")
}

fn alerts_detail(f: &Facts) -> String {
    let evs: Vec<&Value> = f.recent.iter().filter(|e| explain::headline(e).is_some()).take(8).collect();
    let mut p: Vec<String> = Vec::new();
    if evs.is_empty() {
        p.push("Aucune alerte récente dans le journal.".into());
    } else {
        p.push(format!("{} récentes, de la plus récente à la plus ancienne.", if evs.len() == 1 { "Une alerte".to_string() } else { format!("{} alertes", evs.len()) }));
        for (i, e) in evs.iter().enumerate() {
            let w = when(f, e.get("time").and_then(Value::as_u64).unwrap_or(0));
            p.push(format!("Alerte {} {}: {}", i + 1, if w.is_empty() { String::new() } else { format!("{w} ") }, explain::explain(e)));
        }
    }
    if !f.findings.is_empty() {
        let t: Vec<&str> = f.findings.iter().take(5).map(|x| x.title.trim_end_matches('.')).collect();
        p.push(format!("Côté réseau, {} à examiner : {}.", plural(f.network_open.max(f.findings.len()), "anomalie", "anomalies", true), t.join(" ; ")));
    }
    p.join(" ")
}

fn explain_detail(f: &Facts) -> String {
    if let Some(ev) = f.recent.iter().find(|e| explain::headline(e).is_some()) {
        return explain::explain_full(ev, f.tz_offset_min);
    }
    if let Some(x) = f.findings.first() {
        return finding_detail(f, x);
    }
    "Il n'y a aucune alerte récente à expliquer. Tout est calme.".into()
}

fn finding_detail(f: &Facts, x: &FindingFacts) -> String {
    let mut p = vec![format!("{}.", x.title.trim_end_matches('.'))];
    if !x.severity.is_empty() {
        p.push(format!("Gravité : {}, confiance {} sur 100.", x.severity, x.confidence));
    }
    if let Some(prog) = x.program.as_ref().or(x.exe.as_ref()) {
        p.push(format!("Programme : {prog}."));
    }
    if let Some(r) = &x.remote {
        p.push(format!("Destination : {r}."));
    }
    if x.count > 0 {
        let w = when(f, x.last_seen);
        p.push(format!("Vu {} fois{}.", x.count, if w.is_empty() { String::new() } else { format!(", la dernière {w}") }));
    }
    for t in [&x.what, &x.why] {
        if !t.is_empty() {
            p.push(t.trim().to_string());
        }
    }
    if !x.benign.is_empty() {
        p.push(format!("Explication possible sans danger : {}", x.benign.trim()));
    }
    if !x.todo.is_empty() {
        p.push(format!("Que faire : {}.", x.todo.iter().map(|t| t.trim_end_matches('.')).collect::<Vec<_>>().join(" ; puis ")));
    }
    p.join(" ")
}

fn quarantine_detail(f: &Facts) -> String {
    if f.quarantine.is_empty() {
        return if f.quarantine_count == 0 { "La quarantaine est vide : aucun fichier n'y est enfermé.".into() } else { format!("Il y a {} en quarantaine, mais je n'arrive pas à lire leur liste.", plural(f.quarantine_count, "fichier", "fichiers", false)) };
    }
    let mut p = vec![format!("{} en quarantaine. Ces fichiers sont chiffrés et enfermés : ils ne peuvent plus rien faire.", cap(&plural(f.quarantine.len(), "fichier", "fichiers", false)))];
    for (i, q) in f.quarantine.iter().take(10).enumerate() {
        let w = when(f, q.time);
        p.push(format!("{} : {}, reconnu comme {}{}{}.", i + 1, q.name, if q.threat.is_empty() { "menace" } else { &q.threat }, if w.is_empty() { String::new() } else { format!(", mis en quarantaine {w}") }, if q.original.is_empty() { String::new() } else { format!(", il venait de {}", q.original) }));
    }
    if f.quarantine.len() > 10 {
        p.push(format!("Et {} autres, visibles dans l'écran Quarantaine.", f.quarantine.len() - 10));
    }
    p.push("Pour en supprimer ou en restaurer un, utilisez l'écran Quarantaine : je ne restaure jamais un fichier à la voix.".into());
    p.join(" ")
}

fn network_detail(f: &Facts) -> String {
    let mut p = vec![match f.network_level.as_deref() {
        Some(l) => format!("Le réseau est {l}."),
        None => "L'intelligence réseau n'a pas encore de résultat.".into(),
    }];
    p.push(format!("{} programmes vus sur Internet, {} connexions observées.", f.network_programs, f.network_connections));
    if f.findings.is_empty() {
        p.push("Aucune anomalie à examiner.".into());
    } else {
        p.push(format!("{} à examiner, la plus grave d'abord.", cap(&plural(f.network_open.max(f.findings.len()), "anomalie", "anomalies", true))));
        for (i, x) in f.findings.iter().take(5).enumerate() {
            p.push(format!("Anomalie {} : {}", i + 1, finding_detail(f, x)));
        }
        if f.findings.len() > 5 {
            p.push(format!("Et {} autres dans l'écran Intelligence.", f.findings.len() - 5));
        }
    }
    p.join(" ")
}

fn shield_detail(f: &Facts) -> String {
    let posture = f.posture.as_deref().unwrap_or("normal");
    let meaning = match posture {
        "vigilance" => "des signes d'attaque ont été vus : NGUBA arrête aussi les lancements suspects de gravité haute.",
        "alerte" => "une attaque est probable : les réactions sont renforcées.",
        "siege" => "une attaque est en cours : pensez à isoler l'ordinateur d'Internet ; dites « coupe Internet ».",
        _ => "aucune attaque en cours, réglages habituels.",
    };
    let mut p = vec![format!("Le bouclier IA est en posture {} : {meaning}", posture_label(posture))];
    if let Some(c) = f.posture_cause.as_ref().filter(|_| posture != "normal") {
        p.push(format!("Cause : {c}."));
    }
    p.push("Il surveille le rythme des commandes lancées, les fichiers pièges, les tentatives de connexion à vos comptes et la configuration des agents d'IA.".into());
    let evs: Vec<&Value> = f.recent.iter().filter(|e| matches!(e.get("event").and_then(Value::as_str), Some("exploit_behavior" | "decoy_touched" | "logon_attack" | "posture_changed"))).take(6).collect();
    if evs.is_empty() {
        p.push("Aucun événement du bouclier récemment.".into());
    } else {
        for (i, e) in evs.iter().enumerate() {
            p.push(format!("Événement {} : {}", i + 1, explain::explain_full(e, f.tz_offset_min)));
        }
    }
    p.join(" ")
}

fn weaken_label(kind: &str) -> &'static str {
    match kind {
        "unblock" => "débloquer un programme",
        "restore" => "sortir de la quarantaine le dernier fichier isolé",
        "exclusion" => "ajouter une exclusion",
        "restore_internet" => "rétablir Internet",
        _ => "désactiver la protection en temps réel",
    }
}

fn last_culprit(facts: &Facts) -> Option<String> {
    facts
        .recent
        .iter()
        .filter(|e| explain::headline(e).is_some())
        .find_map(explain::culprit)
        .or_else(|| facts.findings.iter().find_map(|f| f.exe.clone()))
        .filter(|exe| !is_system_critical(exe))
}

/// Programmes qu'on ne coupe jamais d'Internet à la voix (Windows en a besoin).
fn is_system_critical(exe: &str) -> bool {
    let n = explain::short_name(exe).to_ascii_lowercase();
    ["svchost", "lsass", "services", "wininit", "csrss", "smss", "winlogon", "system", "nguba", "nguba-service", "nguba-ui"].contains(&n.as_str())
}

fn status_text(f: &Facts) -> String {
    let mut out = match f.service.as_str() {
        "running" => "Vous êtes protégé : la protection en temps réel est active.".to_string(),
        "stopped" => "Attention : la protection en temps réel est arrêtée. Dites « active la protection » pour la relancer.".to_string(),
        "not_installed" => "La protection en temps réel n'est pas installée. Seules les analyses à la demande fonctionnent.".to_string(),
        _ => "Je n'arrive pas à lire l'état de la protection en temps réel.".to_string(),
    };
    if let Some(n) = f.rules {
        out.push_str(&format!(" {} signatures de virus sont chargées", n));
        if let Some(d) = &f.rules_date {
            out.push_str(&format!(", à jour du {d}"));
        }
        out.push('.');
    }
    let alerts: Vec<String> = f.recent.iter().filter_map(explain::headline).collect();
    if alerts.is_empty() {
        out.push_str(" Rien à signaler récemment.");
    } else {
        out.push_str(&format!(" Dernière alerte : {}.", alerts[0]));
    }
    if f.quarantine_count > 0 {
        out.push_str(&format!(" En quarantaine : {}.", plural(f.quarantine_count, "fichier", "fichiers", false)));
    }
    if let Some(p) = f.posture.as_deref().filter(|p| *p != "normal") {
        out.push_str(&format!(" Le bouclier IA est {}.", posture_label(p)));
    }
    out
}

fn alerts_text(f: &Facts) -> String {
    let alerts: Vec<String> = f.recent.iter().filter_map(explain::headline).take(3).collect();
    let mut out = if alerts.is_empty() {
        "Aucune alerte récente. Tout est calme.".to_string()
    } else if alerts.len() == 1 {
        format!("Une alerte récente : {}.", alerts[0])
    } else {
        format!("Les {} dernières alertes : {}.", alerts.len(), alerts.join(" ; "))
    };
    if f.network_open > 0 {
        out.push_str(&format!(" Côté réseau, {} à examiner.", plural(f.network_open, "anomalie", "anomalies", true)));
    }
    if !alerts.is_empty() {
        out.push_str(" Dites « explique la dernière alerte » pour le détail.");
    }
    out
}

fn explain_text(f: &Facts) -> String {
    if let Some(ev) = f.recent.iter().find(|e| explain::headline(e).is_some()) {
        return explain::explain(ev);
    }
    if let Some(x) = f.findings.first() {
        return explain::explain_finding(&x.title, &x.what, &x.why, x.todo.first().map(String::as_str));
    }
    "Il n'y a aucune alerte récente à expliquer. Tout est calme.".into()
}

fn network_text(f: &Facts) -> String {
    let mut out = match f.network_level.as_deref() {
        Some(l) => format!("Le réseau est {l}."),
        None => "L'intelligence réseau n'a pas encore de résultat.".into(),
    };
    if f.network_programs > 0 {
        out.push_str(&if f.network_programs == 1 { " Un programme utilise Internet.".to_string() } else { format!(" {} programmes utilisent Internet.", f.network_programs) });
    }
    match f.findings.first() {
        Some(x) => out.push_str(&format!(" {} à examiner ; la plus importante : {}. Dites « explique » pour le détail.", cap(&plural(f.network_open.max(1), "anomalie", "anomalies", true)), x.title.trim_end_matches('.'))),
        None => out.push_str(" Aucune anomalie."),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn facts() -> Facts {
        Facts {
            service: "running".into(),
            rules: Some(1240),
            rules_date: Some("20/12/2026".into()),
            quarantine_count: 2,
            threats_total: 3,
            recent: vec![
                json!({"event":"learned","kind":"ip","value":"1.2.3.4"}),
                json!({"event":"exploit_behavior","title":"Word lance PowerShell","explanation":"Un document a lancé une commande cachée.","image":"C:\\Users\\a\\AppData\\evil.exe","severity":"haute"}),
            ],
            clock: Some("23 h 05".into()),
            ..Default::default()
        }
    }

    #[test]
    fn micro_sans_mot_d_eveil_ignore() {
        let mut s = Session::new();
        let r = s.handle("lance une analyse rapide", Source::Microphone, 0, &facts());
        assert!(r.ignored && r.action.is_none());
        let r = s.handle("Nguba, lance une analyse rapide", Source::Microphone, 0, &facts());
        assert!(!r.ignored);
        assert_eq!(r.action, Some(UiAction::QuickScan));
    }

    #[test]
    fn eveil_puis_commande() {
        let mut s = Session::new();
        let r = s.handle("Nguba", Source::Microphone, 1000, &facts());
        assert_eq!(r.say, "Oui ?");
        assert!(r.listening);
        let r = s.handle("état de la protection", Source::Microphone, 4000, &facts());
        assert!(r.say.starts_with("Vous êtes protégé"), "{}", r.say);
        assert!(r.say.contains("1240") && r.say.contains("Word lance PowerShell"), "{}", r.say);
        // la fenêtre d'écoute est refermée
        assert!(s.handle("état de la protection", Source::Microphone, 5000, &facts()).ignored);
        // et expire seule
        s.handle("Nguba", Source::Microphone, 10_000, &facts());
        assert!(s.handle("état", Source::Microphone, 10_000 + FOLLOW_UP_MS + 1, &facts()).ignored);
    }

    #[test]
    fn isolement_demande_confirmation() {
        let mut s = Session::new();
        let r = s.handle("Nguba, isole ce programme", Source::Microphone, 0, &facts());
        assert!(r.action.is_none());
        assert!(r.confirm.as_deref().unwrap().contains("evil"), "{:?}", r.confirm);
        let r = s.handle("confirme", Source::Microphone, 3000, &facts());
        assert_eq!(r.action, Some(UiAction::Respond { action: json!({"action":"block_program","exe":"C:\\Users\\a\\AppData\\evil.exe"}) }));
        // plus rien en attente
        assert!(s.handle("confirme", Source::Microphone, 4000, &facts()).ignored);
    }

    #[test]
    fn annulation_et_expiration() {
        let mut s = Session::new();
        s.handle("Nguba coupe internet", Source::Microphone, 0, &facts());
        let r = s.handle("non annule", Source::Microphone, 2000, &facts());
        assert_eq!(r.say, "D'accord, j'annule.");
        assert!(r.action.is_none());
        s.handle("Nguba coupe internet", Source::Microphone, 10_000, &facts());
        let r = s.handle("confirme", Source::Typed, 10_000 + CONFIRM_MS + 1, &facts());
        assert!(r.action.is_none(), "confirmation trop tardive");
    }

    #[test]
    fn clic_confirmer() {
        let mut s = Session::new();
        s.handle("lance une analyse complète", Source::Typed, 0, &facts());
        assert_eq!(s.resolve(true, 1000).action, Some(UiAction::FullScan));
    }

    #[test]
    fn refus_et_protection_systeme() {
        let mut s = Session::new();
        let r = s.handle("Nguba désactive la protection", Source::Microphone, 0, &facts());
        assert!(r.action.is_none() && r.confirm.is_none() && r.say.starts_with("Par sécurité"));
        let mut f = facts();
        f.recent = vec![json!({"event":"exploit_behavior","title":"x","image":"C:\\Windows\\System32\\svchost.exe"})];
        let r = s.handle("isole ce programme", Source::Typed, 0, &f);
        assert!(r.confirm.is_none());
        assert_eq!(r.action, Some(UiAction::Navigate { view: "intel".into() }));
    }

    #[test]
    fn explications() {
        let mut s = Session::new();
        let r = s.handle("explique la dernière alerte", Source::Typed, 0, &facts());
        assert!(r.say.starts_with("Word lance PowerShell."), "{}", r.say);
        let r = s.handle("quelle heure est-il", Source::Typed, 0, &facts());
        assert_eq!(r.say, "Il est 23 h 05.");
        let r = s.handle("dernières alertes", Source::Typed, 0, &Facts::default());
        assert!(r.say.starts_with("Aucune alerte"));
    }

    #[test]
    fn details_sur_chaque_information() {
        let mut f = facts();
        f.tz_offset_min = 60;
        f.version = Some("0.24.0".into());
        f.watch_paths = vec!["C:\\Users\\a\\Downloads".into()];
        f.recent[1]["time"] = json!(1_797_804_300u64);
        f.recent[1]["cmdline"] = json!("powershell -enc AAAA");
        f.quarantine = vec![QuarantineItem { name: "facture.exe".into(), threat: "EICAR".into(), time: 1_797_804_300, original: "C:\\Users\\a\\Downloads".into() }];
        f.findings = vec![FindingFacts { title: "Balise régulière".into(), what: "Le programme x contacte 1.2.3.4 toutes les 60 s.".into(), why: "Typique d'un logiciel espion.".into(), benign: "Une mise à jour automatique.".into(), todo: vec!["Vérifiez le programme".into(), "Bloquez-le".into()], severity: "élevée".into(), confidence: 80, count: 12, last_seen: 1_797_804_300, ..Default::default() }];
        f.network_open = 1;
        f.network_level = Some("sous surveillance".into());
        let mut s = Session::new();

        // réponse courte, puis « détails » sur le même sujet
        let r = s.handle("explique la dernière alerte", Source::Typed, 0, &f);
        assert!(r.say.contains("Dites « détails »"), "{}", r.say);
        let r = s.handle("Nguba, donne-moi les détails", Source::Microphone, 1000, &f);
        assert_eq!(r.intent, Some(Intent::ExplainAlert));
        assert!(r.say.contains("powershell -enc AAAA") && r.say.contains("23 h 05") && r.say.contains("Que faire"), "{}", r.say);

        // « en détail » dans la question
        let r = s.handle("état de la protection en détail", Source::Typed, 0, &f);
        for want in ["0.24.0", "Downloads", "1240 signatures", "20/12/2026", "Word lance PowerShell", "sous surveillance", "posture normal"] {
            assert!(r.say.contains(want), "état détaillé sans « {want} » : {}", r.say);
        }
        let r = s.handle("qu'y a-t-il en quarantaine", Source::Typed, 0, &f);
        assert!(r.say.contains("Dites « détails »"));
        let r = s.handle("détails", Source::Typed, 0, &f);
        assert!(r.say.contains("facture.exe") && r.say.contains("EICAR") && r.say.contains("20/12"), "{}", r.say);
        let r = s.handle("réseau en détail", Source::Typed, 0, &f);
        assert!(r.say.contains("Balise régulière") && r.say.contains("12 fois") && r.say.contains("sans danger") && r.say.contains("puis Bloquez"), "{}", r.say);
        let r = s.handle("les dernières alertes en détail", Source::Typed, 0, &f);
        assert!(r.say.contains("Alerte 1") && r.say.contains("Balise"), "{}", r.say);
        let r = s.handle("y a-t-il une attaque, dis-moi tout", Source::Typed, 0, &f);
        assert!(r.say.contains("posture normal") && r.say.contains("Événement 1"), "{}", r.say);
        let r = s.handle("que sais-tu faire en détail", Source::Typed, 0, &f);
        assert_eq!(r.say, HELP_DETAIL);
        // sans sujet précédent : état complet
        let r = Session::new().handle("plus de détails", Source::Typed, 0, &f);
        assert!(r.say.starts_with("Voici l'état complet"));
    }

    #[test]
    fn super_admin_par_la_voix() {
        let f = facts();
        let mut s = Session::new();
        s.owner_name = Some("Éric".into());
        // le propriétaire est salué par son nom
        assert_eq!(s.handle_as("Nguba", Source::Microphone, Caller::Owner, 0, &f).say, "Oui, Éric ?");
        // il peut demander de désactiver : confirmation, puis action (qui passera par l'UAC)
        let r = s.handle_as("Nguba, désactive la protection", Source::Microphone, Caller::Owner, 1000, &f);
        assert!(r.confirm.as_deref().unwrap().contains("Windows"), "{:?}", r.confirm);
        // une autre voix ne peut pas confirmer à sa place
        let r = s.handle_as("confirme", Source::Microphone, Caller::Guest, 2000, &f);
        assert!(r.action.is_none() && r.say.contains("seul le propriétaire"));
        let r = s.handle_as("confirme", Source::Microphone, Caller::Owner, 3000, &f);
        assert_eq!(r.action, Some(UiAction::Weaken { kind: "disable_protection".into() }));

        // une voix inconnue : réponses simples seulement
        let r = s.handle_as("Nguba, état de la protection", Source::Microphone, Caller::Guest, 0, &f);
        assert!(r.say.starts_with("Vous êtes protégé"));
        let r = s.handle_as("Nguba, détails", Source::Microphone, Caller::Guest, 0, &f);
        assert!(r.say.contains("Je ne reconnais pas votre voix"), "{}", r.say);
        let r = s.handle_as("Nguba, état de la protection en détail", Source::Microphone, Caller::Guest, 0, &f);
        assert!(!r.say.contains("Voici l'état complet"), "pas de détails pour une voix inconnue");
        for q in ["Nguba, lance une analyse rapide", "Nguba, isole ce programme", "Nguba, désactive la protection", "Nguba, ouvre le journal"] {
            let r = s.handle_as(q, Source::Microphone, Caller::Guest, 0, &f);
            assert!(r.action.is_none() && r.confirm.is_none(), "{q}");
        }
        let r = s.handle_as("Nguba, rétablis Internet", Source::Microphone, Caller::Guest, 0, &f);
        assert!(r.say.contains("seul le propriétaire") || r.say.contains("Je ne reconnais pas"), "{}", r.say);

        // devant l'écran (texte tapé) : comme la souris, avec l'accord de Windows
        let r = s.handle("rétablis Internet", Source::Typed, 0, &f);
        assert!(r.confirm.is_some());
        assert_eq!(s.resolve(true, 100).action, Some(UiAction::Weaken { kind: "restore_internet".into() }));
    }

    #[test]
    fn pluriels() {
        assert_eq!(plural(0, "fichier", "fichiers", false), "aucun fichier");
        assert_eq!(plural(1, "anomalie", "anomalies", true), "une anomalie");
        assert_eq!(plural(3, "programme", "programmes", false), "3 programmes");
    }
}

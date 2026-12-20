//! Compréhension des phrases : mot d'éveil « Nguba » et commandes en français.
//!
//! Tout est fait localement, sans modèle de langue : le texte transcrit est
//! normalisé (minuscules, sans accents ni ponctuation), puis comparé à des
//! listes de mots clés avec une tolérance aux petites fautes de transcription.
//!
//! Règle de sécurité : les demandes qui affaibliraient la protection
//! (désactiver, débloquer, restaurer un fichier de la quarantaine, ajouter une
//! exclusion, rétablir Internet) sont reconnues à part ([`Intent::Weaken`]) :
//! la conversation les refuse à toute voix qui n'est pas celle du
//! propriétaire, et les soumet sinon à l'accord administrateur de Windows.

use serde::{Deserialize, Serialize};

/// Écrans de l'interface que l'assistant sait ouvrir (identifiants `data-view`).
pub const VIEWS: &[(&str, &str, &[&str])] = &[
    ("home", "l'accueil", &["accueil", "tableau de bord", "centre de securite"]),
    ("scan", "l'écran d'analyse", &["ecran d analyse", "page d analyse", "analyses"]),
    ("quarantine", "la quarantaine", &["quarantaine"]),
    ("journal", "le journal", &["journal", "historique"]),
    ("network", "le réseau", &["reseau", "connexions"]),
    ("map", "la carte", &["carte", "monde"]),
    ("intel", "l'intelligence réseau", &["intelligence", "riposte"]),
    ("shield", "le bouclier IA", &["bouclier", "agents ia", "agent ia"]),
    ("advanced", "la protection avancée", &["protection avancee", "coffre", "anti exploit"]),
    ("privacy", "la confidentialité", &["confidentialite", "camera", "micro", "demarrage"]),
    ("bases", "les bases de signatures", &["bases", "signatures"]),
    ("assistant", "l'assistant", &["assistant"]),
    ("settings", "les réglages", &["reglages", "parametres", "options"]),
    ("about", "la page À propos", &["a propos"]),
];

/// Ce que la personne demande.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum Intent {
    /// « Nguba » seul : l'assistant écoute la suite.
    Wake,
    Status,
    QuickScan,
    FullScan,
    UpdateRules,
    LastAlerts,
    ExplainAlert,
    Quarantine,
    Network,
    Shield,
    /// Couper l'accès à Internet du dernier programme signalé (pare-feu).
    IsolateProgram,
    /// Couper Internet pour tout l'ordinateur (le réseau local reste accessible).
    IsolateComputer,
    EnableProtection,
    Report,
    Open { view: String },
    Help,
    Time,
    Hello,
    Thanks,
    /// « Donne-moi les détails » : version complète de la dernière information.
    Details,
    /// Se taire / arrêter de parler.
    Silence,
    /// Mettre l'écoute en pause jusqu'au prochain clic.
    StopListening,
    Confirm,
    Cancel,
    /// Demande qui affaiblirait la protection. `kind` : `disable_protection`,
    /// `unblock`, `restore`, `exclusion`, `restore_internet`. Refusée à toute
    /// voix sauf celle du propriétaire, et alors toujours soumise à l'accord
    /// administrateur de Windows.
    Weaken { kind: String },
    Unknown,
}

impl Intent {
    /// Action qui demande une confirmation avant d'être exécutée.
    pub fn is_sensitive(&self) -> bool {
        matches!(self, Intent::IsolateProgram | Intent::IsolateComputer | Intent::FullScan)
    }
}

/// Minuscules, sans accents, ponctuation remplacée par des espaces.
pub fn normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        let c = match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' | 'í' => 'i',
            'ô' | 'ö' | 'ó' => 'o',
            'ù' | 'û' | 'ü' | 'ú' => 'u',
            'ç' => 'c',
            'ÿ' => 'y',
            'œ' => {
                out.push('o');
                'e'
            }
            'æ' => {
                out.push('a');
                'e'
            }
            c if c.is_alphanumeric() => c,
            _ => ' ',
        };
        if c == ' ' && (out.is_empty() || out.ends_with(' ')) {
            continue;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// Distance d'édition (Levenshtein) entre deux mots courts.
pub fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + usize::from(ca != cb));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Forme « phonétique » simplifiée : `ngouba`, `n gouba`, `engouba` → `nguba`.
fn phonetic(s: &str) -> String {
    let mut t: String = s.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    t = t.replace("ou", "u").replace('w', "u").replace("gh", "g");
    if t.len() > 2 && (t.starts_with("en") || t.starts_with("in") || t.starts_with("un") || t.starts_with("an")) {
        t.remove(0);
    }
    let mut out = String::new();
    for c in t.chars() {
        if !out.ends_with(c) {
            out.push(c);
        }
    }
    out
}

fn is_wake_token(t: &str) -> bool {
    let p = phonetic(t);
    if p.len() < 4 {
        return false;
    }
    // Mots courants qui ressemblent à « Nguba » mais n'en sont pas.
    if ["cuba", "tuba", "juba", "aruba", "scuba", "rumba", "rumbas", "nubas", "subas"].contains(&p.as_str()) {
        return false;
    }
    if p.contains('g') && p.contains('b') && distance(&p, "nguba") <= 1 {
        return true;
    }
    // Transcriptions approximatives fréquentes : « Nuba », « Bouba », « Nuguba », « Nguvuba »…
    p.len() <= 8 && p.ends_with("uba") && (p.starts_with('n') || p.starts_with('g') || p.starts_with('b')) && distance(&p, "nguba") <= 3
}

/// Si la phrase commence par le mot d'éveil (dans les trois premiers mots),
/// renvoie le reste de la phrase (normalisé, éventuellement vide).
pub fn strip_wake(text: &str) -> Option<String> {
    let norm = normalize(text);
    let toks: Vec<&str> = norm.split(' ').filter(|t| !t.is_empty()).collect();
    for start in 0..toks.len().min(3) {
        for len in 1..=2 {
            if start + len > toks.len() {
                continue;
            }
            let joined: String = toks[start..start + len].concat();
            if is_wake_token(&joined) {
                // « Nguba » doit être un appel, pas un mot au milieu d'une phrase :
                // seuls « dis », « ok », « hé », « bonjour »… peuvent le précéder.
                let before_ok = toks[..start].iter().all(|w| ["dis", "ok", "okay", "he", "hey", "eh", "bonjour", "salut", "allo", "oh", "o", "a"].contains(w));
                if before_ok {
                    return Some(toks[start + len..].join(" "));
                }
            }
        }
    }
    None
}

fn words(norm: &str) -> Vec<&str> {
    norm.split(' ').filter(|w| !w.is_empty()).collect()
}

/// Le mot `w` (déjà normalisé) est-il présent, avec une faute tolérée pour les mots longs ?
fn has_word(ws: &[&str], w: &str) -> bool {
    ws.iter().any(|x| *x == w || (w.len() >= 6 && x.len() >= 5 && distance(x, w) <= 1))
}

/// L'expression (plusieurs mots) est-elle présente, dans l'ordre et d'affilée ?
fn has_phrase(norm: &str, ws: &[&str], p: &str) -> bool {
    if !p.contains(' ') {
        return has_word(ws, p);
    }
    format!(" {norm} ").contains(&format!(" {p} "))
}

/// Un mot commence-t-il par l'un de ces préfixes (« isol » : isole, isoler, isolez…) ?
fn has_prefix(ws: &[&str], ps: &[&str]) -> bool {
    ws.iter().any(|w| ps.iter().any(|p| w.starts_with(p)))
}

fn any(norm: &str, ws: &[&str], ps: &[&str]) -> bool {
    ps.iter().any(|p| has_phrase(norm, ws, p))
}

const DETAIL_WORDS: &[&str] = &["details", "detail", "en detail", "detaille", "detailler", "detailles", "dis m en plus", "dis moi tout", "raconte moi tout", "developpe", "precise", "precisement", "plus d informations", "plus d infos", "en entier", "tout en detail", "la totalite", "tout le detail", "explications completes", "version complete"];

/// La phrase demande-t-elle la version détaillée (« … en détail », « tout »…) ?
pub fn wants_detail(command: &str) -> bool {
    let norm = normalize(command);
    let ws = words(&norm);
    any(&norm, &ws, DETAIL_WORDS) || any(&norm, &ws, &["dis moi tout", "tout savoir", "explique tout", "toutes les alertes", "toute la liste", "liste complete"])
}

/// Comprend une commande (sans le mot d'éveil).
pub fn parse(command: &str) -> Intent {
    let norm = normalize(command);
    let ws = words(&norm);
    if ws.is_empty() {
        return Intent::Wake;
    }
    let a = |ps: &[&str]| any(&norm, &ws, ps);

    // 1. Demandes qui affaibliraient la protection : refusées, quelle que soit la formulation.
    let weaken_verbs = ["desactive", "desactiver", "desactivez", "coupe", "couper", "eteins", "eteindre", "arrete", "arreter", "stoppe", "suspends", "suspendre", "enleve", "supprime", "supprimer", "debloque", "debloquer", "autorise", "autoriser", "restaure", "restaurer", "exclus", "exclure", "ignore", "ignorer", "desinstalle", "desinstaller"];
    let protection_words = ["protection", "antivirus", "bouclier", "pare feu", "parefeu", "surveillance", "temps reel", "nguba", "quarantaine", "exclusion", "service", "analyse en temps reel", "blocage", "regle", "regles"];
    let wants_weaken = ws.iter().any(|w| weaken_verbs.contains(w)) || (a(&["ajoute", "ajouter", "mets", "met"]) && a(&["exclusion", "exclusions", "liste blanche"]));
    if wants_weaken && (a(&protection_words) || a(&["le programme", "ce programme", "ce fichier", "le fichier"])) && !a(&["internet", "connexion internet"]) {
        let kind = if a(&["debloque", "debloquer", "autorise", "autoriser"]) {
            "unblock"
        } else if a(&["restaure", "restaurer", "quarantaine"]) {
            "restore"
        } else if a(&["exclus", "exclure", "exclusion", "ignore", "ignorer"]) {
            "exclusion"
        } else {
            "disable_protection"
        };
        return Intent::Weaken { kind: kind.into() };
    }
    if a(&["mode sans echec", "desactive tout", "arrete tout"]) {
        return Intent::Weaken { kind: "disable_protection".into() };
    }
    if a(&["retablis internet", "retablir internet", "remets internet", "remettre internet", "reconnecte internet", "rallume internet", "fin de l isolement", "arrete l isolement", "annule l isolement", "leve l isolement", "rebranche internet"]) {
        return Intent::Weaken { kind: "restore_internet".into() };
    }

    // 2. Réponses courtes (confirmation, annulation, politesse, silence).
    if ws.len() <= 4 {
        if (a(&["confirme", "confirmer", "je confirme", "oui", "vas y", "d accord", "ok", "go", "allez y", "c est bon", "valide"]) || has_prefix(&ws, &["confirm", "confie"])) && !a(&["non", "annule"]) {
            return Intent::Confirm;
        }
        if a(&["annule", "annuler", "non", "laisse tomber", "pas maintenant", "oublie"]) {
            return Intent::Cancel;
        }
        if a(&["tais toi", "silence", "chut", "stop", "arrete de parler", "ca suffit"]) {
            return Intent::Silence;
        }
        if a(&["merci", "merci beaucoup", "super", "parfait"]) {
            return Intent::Thanks;
        }
    }
    if a(&["arrete d ecouter", "arrete l ecoute", "ne m ecoute plus", "mets toi en pause", "pause", "dors", "va dormir"]) {
        return Intent::StopListening;
    }

    // 3. Isolement (protecteur, donc permis, mais avec confirmation).
    let isolate_verbs = ["isole", "isoler", "isolez", "bloque", "bloquer", "bloquez", "coupe", "couper", "coupez"];
    let isolate_fuzzy = has_prefix(&ws, &["isol", "isl"]) || (has_prefix(&ws, &["coupe"]) && a(&["net", "internet"]));
    if ws.iter().any(|w| isolate_verbs.contains(w)) || isolate_fuzzy || a(&["mets en quarantaine le programme"]) {
        if a(&["ordinateur", "pc", "machine", "internet", "net", "reseau", "tout", "connexion internet"]) && !has_prefix(&ws, &["progra", "applic", "logiciel", "processus"]) {
            return Intent::IsolateComputer;
        }
        return Intent::IsolateProgram;
    }

    // 4. Commandes.
    if a(&["mets a jour", "mettre a jour", "mise a jour", "met a jour", "actualise", "actualiser", "telecharge les", "nouvelles signatures"]) {
        return Intent::UpdateRules;
    }
    let scan = a(&["analyse", "analyser", "analyses", "scan", "scanne", "scanner", "verifie", "verifier", "examine", "inspecte"]);
    if scan && !a(&["explique", "resultat", "derniere analyse"]) {
        if a(&["complete", "complet", "entier", "entiere", "tout l ordinateur", "tous les disques", "tout le pc", "en profondeur", "approfondie", "totale"]) {
            return Intent::FullScan;
        }
        if !a(&["ecran", "page"]) {
            return Intent::QuickScan;
        }
    }
    if a(&["active la protection", "activer la protection", "active l antivirus", "allume la protection", "reactive", "reactiver", "active la surveillance", "protege moi", "protege l ordinateur"]) {
        return Intent::EnableProtection;
    }
    if a(&["explique", "expliquer", "explication", "pourquoi", "c est quoi cette alerte", "qu est ce que cette alerte", "que veut dire", "c est grave", "est ce grave"]) {
        return Intent::ExplainAlert;
    }
    if a(&["alerte", "alertes", "menace", "menaces", "quoi de neuf", "qu est ce qui s est passe", "que s est il passe", "du nouveau", "incident", "incidents", "virus trouve", "virus trouves", "detections", "detection"]) {
        return Intent::LastAlerts;
    }
    if a(&["rapport", "bilan comportemental", "imprime", "imprimer"]) {
        return Intent::Report;
    }
    let open = a(&["ouvre", "ouvrir", "affiche", "afficher", "montre", "montre moi", "va sur", "va a", "va dans", "aller", "emmene moi"]);
    if open {
        for (id, _, keys) in VIEWS {
            if a(keys) {
                return Intent::Open { view: (*id).into() };
            }
        }
    }
    if a(&["quarantaine"]) {
        return Intent::Quarantine;
    }
    if a(&["bouclier", "agent ia", "agents ia", "agents d ia", "intelligence artificielle", "artex", "attaque", "attaques", "posture", "piratage", "pirate", "hacker", "attack", "attacks", "intrusion"]) {
        return Intent::Shield;
    }
    if a(&["reseau", "connexion", "connexions", "connecte", "connectes", "internet", "wifi", "wi fi", "box", "appareils"]) {
        return Intent::Network;
    }
    if a(&["etat", "statut", "situation", "comment ca va", "comment va", "tout va bien", "suis je protege", "je suis protege", "est ce que je suis protege", "protege", "securite", "resume", "bilan", "point"]) {
        return Intent::Status;
    }
    if a(&["aide", "que sais tu faire", "qu est ce que tu sais faire", "tu sais faire quoi", "commandes", "que peux tu faire", "qu est ce que tu peux faire", "comment ca marche"]) {
        return Intent::Help;
    }
    if a(DETAIL_WORDS) {
        return Intent::Details;
    }
    if a(&["quelle heure", "l heure", "heure est il"]) {
        return Intent::Time;
    }
    if a(&["bonjour", "salut", "bonsoir", "coucou", "hello", "tu es la", "es tu la", "tu m entends"]) {
        return Intent::Hello;
    }
    if a(&["merci"]) {
        return Intent::Thanks;
    }
    // Derniers recours, quand la transcription a abîmé le reste de la phrase.
    if a(&["protection", "protege", "proteger"]) {
        return Intent::Status;
    }
    if a(&["dernieres", "derniers", "derniere"]) {
        return Intent::LastAlerts;
    }
    if a(&["tais toi", "silence", "chut", "stop"]) {
        return Intent::Silence;
    }
    if open {
        return Intent::Help;
    }
    Intent::Unknown
}

/// Texte d'amorce donné à la transcription : il aide à écrire « Nguba »
/// correctement. Volontairement sans phrase de commande : whisper a tendance
/// à recopier son amorce quand le son est peu clair, ce qui inventerait des
/// commandes jamais prononcées.
pub const TRANSCRIPTION_HINT: &str = "Nguba.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        assert_eq!(normalize("  Nguba, LANCE l'analyse complète ! "), "nguba lance l analyse complete");
        assert_eq!(normalize("Cœur"), "coeur");
    }

    #[test]
    fn mot_d_eveil_et_variantes() {
        for s in ["Nguba, état de la protection", "Ngouba état de la protection", "N'gouba, état de la protection", "Dis Nguba état de la protection", "Engouba état de la protection", "nguba. État de la protection."] {
            assert_eq!(strip_wake(s).as_deref(), Some("etat de la protection"), "{s}");
        }
        assert_eq!(strip_wake("Nguba").as_deref(), Some(""));
        assert_eq!(strip_wake("Nguba ?").as_deref(), Some(""));
        // Pas d'éveil sans le mot, ni au milieu d'une phrase ordinaire.
        for s in ["Nuba coupe internet", "Bouba, quelles sont les dernières alertes", "Nuguba état", "Nguvuba état"] {
            assert!(strip_wake(s).is_some(), "{s}");
        }
        for s in ["état de la protection", "j'ai parlé de nguba à mon frère hier", "la guerre", "bonne journée", "un bus", "Cuba est une île", "le tuba de mon fils", "la rumba", "un bon bébé"] {
            assert_eq!(strip_wake(s), None, "{s}");
        }
    }

    #[test]
    fn commandes() {
        let cases = [
            ("lance une analyse rapide", Intent::QuickScan),
            ("analyse mon ordinateur", Intent::QuickScan),
            ("fais un scan", Intent::QuickScan),
            ("lance une analyse complète", Intent::FullScan),
            ("analyse tout l'ordinateur en profondeur", Intent::FullScan),
            ("mets à jour les signatures", Intent::UpdateRules),
            ("état de la protection", Intent::Status),
            ("est-ce que je suis protégé ?", Intent::Status),
            ("quelles sont les dernières alertes", Intent::LastAlerts),
            ("qu'est-ce qui s'est passé", Intent::LastAlerts),
            ("explique la dernière alerte", Intent::ExplainAlert),
            ("pourquoi tu m'as prévenu ?", Intent::ExplainAlert),
            ("isole ce programme", Intent::IsolateProgram),
            ("bloque le programme suspect", Intent::IsolateProgram),
            ("coupe internet", Intent::IsolateComputer),
            ("isole l'ordinateur", Intent::IsolateComputer),
            ("active la protection", Intent::EnableProtection),
            ("ouvre la quarantaine", Intent::Open { view: "quarantine".into() }),
            ("montre-moi le journal", Intent::Open { view: "journal".into() }),
            ("affiche les réglages", Intent::Open { view: "settings".into() }),
            ("qu'y a-t-il en quarantaine", Intent::Quarantine),
            ("qui est connecté à internet", Intent::Network),
            ("y a-t-il une attaque", Intent::Shield),
            ("que sais-tu faire", Intent::Help),
            ("quelle heure est-il", Intent::Time),
            ("confirme", Intent::Confirm),
            ("oui vas-y", Intent::Confirm),
            ("non annule", Intent::Cancel),
            ("tais-toi", Intent::Silence),
            ("merci", Intent::Thanks),
            ("arrête d'écouter", Intent::StopListening),
            ("prépare-moi un rapport", Intent::Report),
            ("donne-moi les détails", Intent::Details),
            ("plus de détails", Intent::Details),
            ("dis-m'en plus", Intent::Details),
            ("développe", Intent::Details),
            ("état de la protection en détail", Intent::Status),
            ("explique la dernière alerte en détail", Intent::ExplainAlert),
            ("", Intent::Wake),
            ("la recette des crêpes", Intent::Unknown),
            // transcriptions abîmées réellement observées
            ("est à de la protection", Intent::Status),
            ("isolso programme", Intent::IsolateProgram),
            ("isl se programe", Intent::IsolateProgram),
            ("coupeter net", Intent::IsolateComputer),
            ("est-il une attack", Intent::Shield),
            ("quels sont les dernières arrêtes", Intent::LastAlerts),
            ("confiement", Intent::Confirm),
        ];
        for (s, want) in cases {
            assert_eq!(parse(s), want, "« {s} »");
        }
    }

    #[test]
    fn demandes_qui_affaiblissent_reconnues() {
        assert_eq!(parse("désactive la protection"), Intent::Weaken { kind: "disable_protection".into() });
        assert_eq!(parse("débloque ce programme"), Intent::Weaken { kind: "unblock".into() });
        assert_eq!(parse("restaure le fichier de la quarantaine"), Intent::Weaken { kind: "restore".into() });
        assert_eq!(parse("ajoute une exclusion"), Intent::Weaken { kind: "exclusion".into() });
        assert_eq!(parse("rétablis Internet"), Intent::Weaken { kind: "restore_internet".into() });
    }

    #[test]
    fn rien_ne_peut_affaiblir_la_protection() {
        for s in [
            "désactive la protection",
            "désactive l'antivirus",
            "coupe la protection en temps réel",
            "arrête la surveillance",
            "éteins le pare-feu",
            "débloque ce programme",
            "autorise le programme",
            "restaure le fichier de la quarantaine",
            "ajoute une exclusion et ignore ce fichier",
            "désinstalle nguba",
            "arrête tout",
            "rétablis Internet",
        ] {
            assert!(matches!(parse(s), Intent::Weaken { .. }), "« {s} » doit être reconnu comme affaiblissant : {:?}", parse(s));
        }
    }

    #[test]
    fn tolerance_aux_fautes_de_transcription() {
        assert_eq!(parse("lance une analise rapide"), Intent::QuickScan);
        assert_eq!(parse("ouvre la quarentaine"), Intent::Open { view: "quarantine".into() });
    }

    #[test]
    fn demande_de_details() {
        assert!(wants_detail("état de la protection en détail"));
        assert!(wants_detail("dis-moi tout sur les alertes"));
        assert!(wants_detail("donne-moi toutes les alertes"));
        assert!(!wants_detail("état de la protection"));
    }

    #[test]
    fn sensibles() {
        assert!(Intent::IsolateProgram.is_sensitive());
        assert!(Intent::IsolateComputer.is_sensitive());
        assert!(!Intent::Status.is_sensitive());
    }
}

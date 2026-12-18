//! Explications en français simple de chaque anomalie : ce qui se passe,
//! pourquoi c'est suspect, les explications sans danger possibles et quoi
//! faire. Chaque anomalie est reliée à la technique MITRE ATT&CK
//! correspondante (référence publique des techniques d'attaque).

use crate::Kind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Explanation {
    /// Ce qui se passe, avec les valeurs observées.
    pub what: String,
    /// Pourquoi c'est suspect.
    pub why: String,
    /// Explications possibles sans danger (honnêteté : un écart n'est pas une preuve).
    pub benign: String,
    /// Que faire, dans l'ordre.
    pub todo: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attack {
    pub id: String,
    pub name: String,
}

fn attack(id: &str, name: &str) -> Option<Attack> {
    Some(Attack { id: id.into(), name: name.into() })
}

/// Contexte d'une anomalie (valeurs déjà mises en forme).
pub struct Ctx<'a> {
    pub program: &'a str,
    /// « 203.0.113.7 (evil.example, NL, AS1234 Exemple) »
    pub remote: &'a str,
    pub port: Option<u16>,
    pub domain: Option<&'a str>,
    pub signed: Option<bool>,
}

fn sig_note(signed: Option<bool>) -> &'static str {
    match signed {
        Some(true) => " Le programme porte une signature numérique valide, ce qui rend une fausse alerte plus probable.",
        Some(false) => " Le programme n'a pas de signature numérique valide : on ne sait pas qui l'a publié.",
        None => "",
    }
}

/// Titre, explication et technique ATT&CK d'une anomalie.
pub fn explain(kind: &Kind, c: &Ctx) -> (String, Explanation, Option<Attack>) {
    let p = c.program;
    let r = c.remote;
    let port = c.port.map(|x| x.to_string()).unwrap_or_default();
    match kind {
        Kind::Blocklisted { list, meaning } => (
            format!("{p} communique avec une adresse malveillante connue"),
            Explanation {
                what: format!("{p} est connecté à {r}. Cette adresse figure dans la liste « {list} » : {meaning}."),
                why: "Les listes publiques recensent les serveurs qui pilotent des logiciels malveillants (centres de commande). Un programme qui leur parle est très probablement infecté ou détourné.".into(),
                benign: "Rarement : une adresse partagée (hébergeur) peut être listée à cause d'un autre client, ou un chercheur en sécurité l'étudie volontairement.".into(),
                todo: vec![
                    "Bloquer cette adresse tout de suite (bouton ci-dessous, simulation d'abord).".into(),
                    format!("Analyser le fichier de {p} avec l'antivirus (Analyse > personnalisée)."),
                    "Si d'autres alertes apparaissent, couper Internet (Isolement) le temps de nettoyer.".into(),
                ],
            },
            attack("T1071", "Protocole de la couche application (communication avec un centre de commande)"),
        ),
        Kind::SuspiciousPort { reason } => (
            format!("{p} utilise un port réputé dangereux ({port})"),
            Explanation {
                what: format!("{p} est connecté à {r}, port {port}."),
                why: format!("Ce port est connu pour : {reason}. Les programmes courants l'utilisent très peu.{}", sig_note(c.signed)),
                benign: "Un outil d'administration, un jeu, un logiciel de développement ou un outil de test peut utiliser ce port volontairement.".into(),
                todo: vec![
                    format!("Si vous ne reconnaissez pas {p}, bloquez-le (simulation d'abord)."),
                    "Sinon, cliquez « C'est normal » : NGUBA ne le signalera plus.".into(),
                ],
            },
            attack("T1571", "Port non standard"),
        ),
        Kind::Beaconing { interval, count, jitter_pct } => (
            format!("{p} contacte {} à intervalle régulier", c.domain.unwrap_or("le même serveur")),
            Explanation {
                what: format!("{p} a ouvert {count} connexions vers {r} environ toutes les {} (écart moyen {jitter_pct} %).", human_secs(*interval)),
                why: format!("Un rythme aussi régulier ressemble à une « balise » : un logiciel espion qui demande ses ordres à son serveur à heure fixe.{}", sig_note(c.signed)),
                benign: "Beaucoup de logiciels légitimes vérifient aussi régulièrement leurs mises à jour, leurs messages ou une licence.".into(),
                todo: vec![
                    format!("Vérifiez que vous connaissez {p} et le serveur contacté."),
                    "Si le programme est inconnu ou non signé : bloquez-le puis analysez-le.".into(),
                    "Sinon, cliquez « C'est normal ».".into(),
                ],
            },
            attack("T1071", "Protocole de la couche application (balise vers un centre de commande)"),
        ),
        Kind::LateralMovement { hosts, ports } => (
            format!("{p} prend la main sur d'autres ordinateurs du réseau"),
            Explanation {
                what: format!(
                    "En moins de 10 minutes, {p} a ouvert des connexions d'administration à distance vers {hosts} machines de votre réseau local (ports {}).",
                    ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
                ),
                why: format!(
                    "Ces ports servent à copier des fichiers et lancer des programmes sur une autre machine (partage Windows, RPC, WinRM, bureau à distance, SSH). Un attaquant ou un rançongiciel les utilise pour se propager d'un ordinateur à l'autre.{}",
                    sig_note(c.signed)
                ),
                benign: "Un administrateur qui gère plusieurs postes, une sauvegarde vers plusieurs NAS, ou un outil d'inventaire que vous utilisez.".into(),
                todo: vec![
                    format!("Si personne n'administre ces machines en ce moment, bloquez {p} (simulation d'abord)."),
                    "Si le doute persiste : isolez l'ordinateur du réseau local puis faites une analyse complète.".into(),
                    "Vérifiez aussi les autres ordinateurs contactés.".into(),
                ],
            },
            attack("T1021", "Services à distance (déplacement latéral)"),
        ),
        Kind::FanOut { hosts, lan } => (
            if *lan { format!("{p} sonde votre réseau local") } else { format!("{p} contacte un très grand nombre d'adresses") },
            Explanation {
                what: format!("En une minute, {p} a tenté de joindre {hosts} machines différentes{}.", if port.is_empty() { String::new() } else { format!(" sur le port {port}") }),
                why: if *lan {
                    "Un programme qui fait le tour des machines du réseau cherche souvent des cibles : c'est le comportement d'un ver ou d'un attaquant qui se déplace d'un ordinateur à l'autre.".into()
                } else {
                    "Contacter des dizaines d'adresses inconnues sur un même port (hors navigation web) évoque un ver, un robot qui scanne Internet ou un envoi massif.".into()
                },
                benign: "Un outil d'inventaire réseau, une imprimante en cours de recherche, un logiciel de partage (pair à pair) ou un scan que vous avez lancé vous-même.".into(),
                todo: vec![
                    format!("Si ce n'est pas vous, bloquez {p} immédiatement."),
                    "Analysez l'ordinateur avec une analyse complète.".into(),
                ],
            },
            if *lan { attack("T1046", "Découverte des services réseau") } else { attack("T1595", "Balayage actif") },
        ),
        Kind::NewCountry { country } => (
            format!("{p} se connecte pour la première fois vers {country}"),
            Explanation {
                what: format!("{p} est connecté à {r}. Depuis le début de la surveillance, ce programme n'avait jamais contacté ce pays."),
                why: format!("Un changement brusque de destination peut signaler un programme détourné ou une mise à jour malveillante.{}", sig_note(c.signed)),
                benign: "Les services en ligne déplacent souvent leurs serveurs (hébergeurs, réseaux de diffusion) : c'est la cause la plus fréquente.".into(),
                todo: vec!["Simple information : ne faites rien si le programme fonctionne normalement.".into(), "En cas de doute, bloquez cette adresse.".into()],
            },
            attack("T1071", "Protocole de la couche application"),
        ),
        Kind::NewPort => (
            format!("{p} utilise un port inhabituel ({port})"),
            Explanation {
                what: format!("{p} est connecté à {r} sur le port {port}, jamais utilisé par ce programme jusqu'ici."),
                why: "Un programme qui change de façon de communiquer peut avoir été modifié.".into(),
                benign: "Nouvelle fonction ou mise à jour du programme.".into(),
                todo: vec!["Simple information, à surveiller.".into()],
            },
            attack("T1571", "Port non standard"),
        ),
        Kind::NewListener => (
            format!("{p} ouvre une porte d'entrée (port {port})"),
            Explanation {
                what: format!("{p} attend désormais des connexions venant des autres machines sur le port {port}."),
                why: format!("Un programme qui « écoute » peut être contacté depuis le réseau : c'est ainsi que fonctionnent les portes dérobées.{}", sig_note(c.signed)),
                benign: "Partage de fichiers, jeu en réseau, serveur de développement, logiciel de synchronisation ou de bureau à distance.".into(),
                todo: vec![
                    format!("Si vous n'avez rien installé de ce genre, bloquez {p}."),
                    "Vérifiez dans Confidentialité > Pare-feu que le pare-feu Windows est actif.".into(),
                ],
            },
            attack("T1205", "Porte d'entrée réseau (écoute)"),
        ),
        Kind::UntrustedLocation { place } => (
            format!("{p}, non signé et lancé depuis {place}, accède à Internet"),
            Explanation {
                what: format!("{p} s'exécute depuis {place} et se connecte à {r}."),
                why: format!("Les logiciels sérieux s'installent dans Program Files et sont signés. Un exécutable sans signature qui tourne depuis {place} est typique d'un téléchargement piégé ou d'une pièce jointe ouverte."),
                benign: "Un petit utilitaire portable que vous avez téléchargé vous-même.".into(),
                todo: vec![
                    "Analysez ce fichier avec l'antivirus.".into(),
                    format!("Si vous ne savez pas d'où vient {p}, bloquez-le puis supprimez-le."),
                ],
            },
            attack("T1204", "Exécution par l'utilisateur (fichier piégé)"),
        ),
        Kind::DgaDomain { score } => (
            format!("Nom de domaine qui semble fabriqué par un programme : {}", c.domain.unwrap_or("?")),
            Explanation {
                what: format!("L'ordinateur a demandé l'adresse de « {} ». Ce nom ressemble à une suite de caractères tirée au hasard (indice {score}/100).", c.domain.unwrap_or("?")),
                why: "Certains logiciels malveillants fabriquent chaque jour des centaines de noms au hasard pour retrouver leur serveur de commande sans qu'on puisse le bloquer à l'avance (algorithme de génération de domaines).".into(),
                benign: "Certains services (publicité, mesure d'audience, réseaux de diffusion) utilisent aussi des noms aléatoires.".into(),
                todo: vec![
                    "Si d'autres noms de ce type apparaissent, lancez une analyse complète.".into(),
                    "Une capture réseau (Réseau > Capture) permet de savoir quel programme les demande.".into(),
                ],
            },
            attack("T1568.002", "Résolution dynamique : algorithmes de génération de domaines"),
        ),
        Kind::DnsTunnel { subdomains } => (
            format!("Données cachées possibles dans des requêtes DNS vers {}", c.domain.unwrap_or("?")),
            Explanation {
                what: format!("En moins de 10 minutes, l'ordinateur a demandé {subdomains} sous-domaines longs et tous différents de « {} ».", c.domain.unwrap_or("?")),
                why: "Faire passer des données dans des noms de domaine (tunnel DNS) permet de sortir des informations même quand le reste est bloqué.".into(),
                benign: "Quelques antivirus et services de réputation interrogent leurs serveurs de cette façon.".into(),
                todo: vec![
                    "Lancez une capture réseau pour identifier le programme.".into(),
                    "En cas de doute, coupez Internet le temps d'analyser l'ordinateur.".into(),
                ],
            },
            attack("T1071.004", "Protocole de la couche application : DNS"),
        ),
        Kind::AiApi { provider, reseller } => (
            if *reseller { format!("{p} passe par un revendeur d'accès IA douteux") } else { format!("{p} utilise un service d'IA ({provider})") },
            Explanation {
                what: format!("{p} échange avec l'API de {provider}{}. C'est ainsi qu'un programme fait travailler un modèle d'IA.", if r.is_empty() { String::new() } else { format!(" ({r})") }),
                why: if *reseller {
                    "Le FBI (alerte FLASH-20261113-001) cite ce revendeur comme utilisé par les agents d'attaque ARTEX pour obtenir des accès IA bon marché et anonymes.".into()
                } else {
                    format!("Les agents d'attaque automatisés comme ARTEX n'ont pas d'IA propre : ils appellent ces API pour décider de leurs prochaines actions. Un programme inconnu, non signé ou installé dans un dossier temporaire qui parle à une IA peut être un tel agent.{}", sig_note(c.signed))
                },
                benign: "Très souvent normal : assistants de programmation, extensions, outils d'écriture, scripts que vous avez lancés vous-même.".into(),
                todo: vec![
                    format!("Vérifiez que vous connaissez « {p} » et que vous l'utilisez avec une IA."),
                    "Si ce n'est pas le cas : bloquez le programme (bouton ci-dessous) puis lancez une analyse complète.".into(),
                    "Si c'est normal, cliquez « C'est normal » : l'alerte ne reviendra plus.".into(),
                ],
            },
            attack("T1588.007", "Obtention de capacités : intelligence artificielle"),
        ),
        Kind::ExfilService { service } => (
            format!("{p} contacte un service de collecte ({service})"),
            Explanation {
                what: format!("{p} communique avec {service}{}.", c.domain.map(|d| format!(" ({d})")).unwrap_or_default()),
                why: format!("Ces services publics (collecteurs de requêtes, tunnels, partage de fichiers anonyme, robots Telegram) servent aux agents d'attaque et aux voleurs d'identifiants pour récupérer les données volées ou tester leurs failles sans exposer leurs propres serveurs.{}", sig_note(c.signed)),
                benign: "Développeurs qui testent des webhooks, partage de fichiers volontaire, robot Telegram que vous avez installé.".into(),
                todo: vec![
                    format!("Si vous ne savez pas pourquoi « {p} » utilise ce service, bloquez-le."),
                    "Changez les mots de passe enregistrés sur cet ordinateur si le programme est inconnu.".into(),
                ],
            },
            attack("T1567", "Exfiltration vers un service Web"),
        ),
        Kind::DynDns => (
            format!("Nom en DNS dynamique : {}", c.domain.unwrap_or("?")),
            Explanation {
                what: format!("L'ordinateur a demandé « {} », hébergé chez un fournisseur de DNS dynamique.", c.domain.unwrap_or("?")),
                why: "Ces services gratuits permettent de changer d'adresse à tout moment : ils sont appréciés des pirates pour leurs serveurs de commande.".into(),
                benign: "Très utilisés aussi pour accéder à une caméra, un NAS ou un serveur personnel depuis l'extérieur.".into(),
                todo: vec!["Simple information. Si vous ne reconnaissez pas ce nom, surveillez les autres alertes.".into()],
            },
            attack("T1568", "Résolution dynamique"),
        ),
    }
}

pub fn human_secs(s: u64) -> String {
    match s {
        0..=89 => format!("{s} s"),
        90..=5399 => format!("{} min", (s + 30) / 60),
        _ => format!("{} h", (s + 1800) / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_text() {
        let c = Ctx { program: "x.exe", remote: "203.0.113.7", port: Some(4444), domain: Some("abc.example"), signed: Some(false) };
        for k in [
            Kind::Blocklisted { list: "L".into(), meaning: "m".into() },
            Kind::SuspiciousPort { reason: "r".into() },
            Kind::Beaconing { interval: 60, count: 8, jitter_pct: 3 },
            Kind::FanOut { hosts: 30, lan: true },
            Kind::LateralMovement { hosts: 3, ports: vec![445, 5985] },
            Kind::NewCountry { country: "NL".into() },
            Kind::NewPort,
            Kind::NewListener,
            Kind::UntrustedLocation { place: "Téléchargements".into() },
            Kind::DgaDomain { score: 80 },
            Kind::DnsTunnel { subdomains: 30 },
            Kind::DynDns,
            Kind::AiApi { provider: "DeepSeek".into(), reseller: false },
            Kind::ExfilService { service: "webhook.site".into() },
        ] {
            let (t, e, _) = explain(&k, &c);
            assert!(!t.is_empty() && !e.what.is_empty() && !e.why.is_empty() && !e.benign.is_empty() && !e.todo.is_empty());
        }
        assert_eq!(human_secs(60), "60 s");
        assert_eq!(human_secs(300), "5 min");
    }
}

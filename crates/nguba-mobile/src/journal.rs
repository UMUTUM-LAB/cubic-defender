//! Journal exportable : les titres sont reconstruits à partir de phrases connues.
//! Un nom d'application, de fichier, de site ou de personne n'est jamais recopié,
//! et un titre inconnu est remplacé en entier.

/// `*` : partie cachée. `#` : nombre recopié. `{a|b}` : mots connus.
/// Le premier modèle qui convient est pris : du plus précis au plus large.
const TITLES: &[&str] = &[
    // Analyses et fichiers
    "Analyse {complète|rapide} {terminée|arrêtée}", "Analyse interrompue", "Clé USB ou carte {branchée|vérifiée|non analysée}", "Clé USB ou carte : # fichier(s) à vérifier",
    "Fichier téléchargé : *", "Fichier vérifié : *", "APK vérifiée : *", "Mis en quarantaine : *", "Sorti de quarantaine", "Fichier en quarantaine supprimé définitivement",
    "* : application {malveillante|suspecte|à surveiller}", "* {installée|mise à jour}", "* n'a pas pu être {analysée|analysé}", "Vous faites confiance à *",
    "Listes de menaces mises à jour", "Mise à jour des listes de menaces reportée",
    // Avant la version 1.0.
    "Signatures mises à jour", "Mise à jour des signatures reportée", "Surveillance {activée|désactivée}",
    // Alarme et téléphone perdu
    "Alarme antivol {armée|déclenchée|arrêtée|impossible|arrêtée après 12 heures}", "Simulation de l'alarme antivol", "Simulation réussie", "# photos prises pendant l'alarme",
    "{Une photo prise|Aucune photo prise} pendant l'alarme", "Sirène déclenchée par SMS", "Sirène à distance arrêtée", "Demande de position ignorée", "Position {envoyée par SMS|non envoyée}",
    "Ordres par SMS désactivés", "Mot secret enregistré", "SMS suspect de *", "SMS non vérifié", "Appel refusé : *", "SOS {envoyé|non envoyé} à *",
    // Coffre et mots de passe
    "Coffre {créé|ouvert|sauvegardé}", "# ajouté(s) au coffre", "# original(aux) supprimé(s) après leur mise au coffre", "Élément supprimé du coffre",
    "Sauvegarde {chiffrée faite|reprise}", "Mot de passe principal changé", "Gestionnaire de mots de passe créé",
    // Réseau et urgence
    "Protection réseau {activée|désactivée|arrêtée|interrompue|non démarrée}", "Internet {rétabli|n'a pas pu être coupé}", "Internet coupé pour *", "Urgence : Internet coupé",
    "Sécurité maximale {activée|arrêtée}", "Réseau de * remis à la normale", "* laissée hors de la protection réseau", "* {autorisé par vous|bloqué de nouveau}", "Connexion non vérifiée",
    "Faux site bloqué : *", "Site d'arnaque bloqué : *", "Un serveur * a été contacté", "* : site *", "* utilise un serveur *", "* a voulu joindre un serveur *",
    "Ce réseau {attend une inscription|ouvre vos connexions chiffrées|envoie de fausses adresses|modifie des pages}", "Un relais (proxy) voit passer vos connexions", "Wi-Fi mal protégé (WEP)", "Wi-Fi ouvert, sans mot de passe",
    // Comportements
    "* utilise {la caméra|le micro} {en cachette|en arrière-plan}", "* utilise {la caméra|le micro}", "* utilise {la caméra|le micro} en arrière-plan*",
    "{Caméra utilisée|Micro utilisé} {pendant un appel|par un assistant vocal|écran éteint}", "{Caméra utilisée|Micro utilisé}, téléphone verrouillé", "{Caméra utilisée|Micro utilisé}",
    "* peut maintenant *", "* a envoyé # Mo en arrière-plan", "Attention avant d'utiliser *", "Utilisation {de la caméra|du micro} non vérifiée", "Relevé des comportements reporté", "Ouverture des banques non surveillée",
    "Cette Nguba n'est pas l'originale",
];

const HIDDEN: &str = "[masqué]";
pub const UNKNOWN: &str = "Évènement non détaillé";

/// Titre sans aucune donnée venue du téléphone.
pub fn anonymize(title: &str) -> String {
    TITLES.iter().find_map(|t| fit(t, title)).unwrap_or_else(|| UNKNOWN.into())
}

/// Reconstruit `text` d'après `model`, ou `None` s'il ne convient pas.
fn fit(model: &str, text: &str) -> Option<String> {
    let Some(c) = model.chars().next() else { return text.is_empty().then(String::new) };
    let rest = &model[c.len_utf8()..];
    match c {
        // Au moins un caractère caché.
        '*' => text.char_indices().skip(1).map(|(i, _)| i).chain([text.len()]).filter(|i| *i > 0).find_map(|i| fit(rest, &text[i..])).map(|r| format!("{HIDDEN}{r}")),
        '#' => {
            let n = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
            // Un nombre long pourrait être un numéro de téléphone.
            if n == 0 || n > 6 { None } else { fit(rest, &text[n..]).map(|r| format!("{}{r}", &text[..n])) }
        }
        '{' => {
            let (words, after) = rest.split_once('}')?;
            words.split('|').find_map(|w| fit(after, text.strip_prefix(w)?).map(|r| format!("{w}{r}")))
        }
        _ => fit(rest, text.strip_prefix(c)?).map(|r| format!("{c}{r}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_never_leave_the_phone() {
        for (from, to) in [
            ("SOS envoyé à Maman", "SOS envoyé à [masqué]"),
            ("Appel refusé : +237 677 00 00 00", "Appel refusé : [masqué]"),
            ("Fichier téléchargé : bulletin de Paul.pdf", "Fichier téléchargé : [masqué]"),
            ("Ma Banque installée", "[masqué] installée"),
            ("Radio utilise le micro en cachette", "[masqué] utilise le micro en cachette"),
            ("Radio peut maintenant lire vos SMS, utiliser le micro", "[masqué] peut maintenant [masqué]"),
            ("Radio a envoyé 120 Mo en arrière-plan", "[masqué] a envoyé 120 Mo en arrière-plan"),
            ("Micro utilisé écran éteint", "Micro utilisé écran éteint"),
            ("Analyse complète terminée", "Analyse complète terminée"),
            ("Un serveur du logiciel espion X a été contacté", "Un serveur [masqué] a été contacté"),
            ("237677000000 ajouté(s) au coffre", UNKNOWN),
            ("Texte jamais vu avec Maman", UNKNOWN),
            ("", UNKNOWN),
        ] {
            assert_eq!(anonymize(from), to, "{from}");
        }
    }

    /// Un nom choisi pour ressembler à une phrase connue reste caché.
    #[test]
    fn a_tricky_name_stays_hidden() {
        for name in ["Paul", "Paul installée", "Coffre ouvert Paul", "Paul : site Paul", "l'été à Paul"] {
            for t in ["{} installée", "{} utilise la caméra", "SOS non envoyé à {}", "{} : application suspecte", "Internet coupé pour {}"] {
                assert!(!anonymize(&t.replace("{}", name)).contains("Paul"), "{t} {name}");
            }
        }
    }
}

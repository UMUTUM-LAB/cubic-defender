//! Comportements relevés pendant que le téléphone fonctionne : caméra, micro,
//! nouveaux droits, envois de données et serveurs contactés. L'application Android observe, ce
//! module décide de ce qui est normal, douteux ou dangereux.

use crate::network::KnownServer;
use serde::{Deserialize, Serialize};

/// Application mise en cause.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Actor {
    pub package: String,
    pub label: String,
    pub system: bool,
    /// Installée hors d'un magasin reconnu.
    pub external: bool,
    /// Verdict de sa dernière analyse.
    pub level: String,
    /// L'utilisateur lui fait confiance.
    pub trusted: bool,
}

impl Actor {
    pub(crate) fn bad(&self) -> bool {
        !self.trusted && matches!(self.level.as_str(), "suspect" | "malveillant")
    }
}

/// Ouverture de la caméra ou du micro.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Access {
    pub camera: bool,
    pub screen_on: bool,
    pub locked: bool,
    /// Appel en cours (téléphone ou Internet).
    pub call: bool,
    /// Écoute d'un assistant vocal (« Ok Google »).
    pub assistant: bool,
    /// Application à l'écran, si elle a l'autorisation.
    pub foreground: Option<Actor>,
    /// Applications actives hors de l'écran qui ont l'autorisation.
    pub background: Vec<Actor>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Verdict {
    /// `info`, `attention` ou `danger`.
    pub level: &'static str,
    /// Prévenir tout de suite l'utilisateur.
    pub notify: bool,
    pub title: String,
    pub detail: String,
    /// Paquets concernés.
    pub packages: Vec<String>,
}

fn verdict(level: &'static str, title: String, detail: &str, who: &[&Actor]) -> Verdict {
    Verdict { level, notify: level != "info", title, detail: detail.into(), packages: who.iter().map(|a| a.package.clone()).collect() }
}

/// « A, B ou C ».
fn names(l: &[&Actor]) -> String {
    let n: Vec<&str> = l.iter().map(|a| a.label.as_str()).collect();
    match n.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} ou {last}", rest.join(", ")),
        _ => n.concat(),
    }
}

pub fn access(a: &Access) -> Verdict {
    let what = if a.camera { "la caméra" } else { "le micro" };
    let used = if a.camera { "Caméra utilisée" } else { "Micro utilisé" };
    if let Some(f) = a.foreground.as_ref().filter(|_| a.screen_on && !a.locked) {
        return if f.bad() {
            verdict("danger", format!("{} utilise {what}", f.label), "Cette application a été jugée dangereuse ou suspecte par Nguba.", &[f])
        } else {
            verdict("info", format!("{} utilise {what}", f.label), "L'application est ouverte à l'écran.", &[f])
        };
    }
    let who: Vec<&Actor> = a.background.iter().filter(|x| !x.system).collect();
    let bad: Vec<&Actor> = who.iter().copied().filter(|x| x.bad()).collect();
    if !bad.is_empty() {
        let d = "Application jugée dangereuse ou suspecte par Nguba, active sans être à l'écran.";
        return verdict("danger", format!("{} utilise {what} en cachette", names(&bad)), d, &bad);
    }
    if !who.is_empty() {
        let normal = who.iter().all(|x| x.trusted) || (a.call && !a.camera);
        let maybe = if who.len() > 1 { " (l'une d'elles)" } else { "" };
        let d = if a.call && !a.camera { "Un appel est en cours." } else { "L'application n'est pas à l'écran. Normal pour un enregistreur ou un appel, anormal sinon." };
        return verdict(if normal { "info" } else { "attention" }, format!("{} utilise {what} en arrière-plan{maybe}", names(&who)), d, &who);
    }
    if a.call && !a.camera {
        return verdict("info", format!("{used} pendant un appel"), "", &[]);
    }
    if a.assistant {
        return verdict("info", format!("{used} par un assistant vocal"), "Écoute d'un mot-clé ou dictée.", &[]);
    }
    if !a.screen_on {
        return verdict("attention", format!("{used} écran éteint"), "Aucune application connue de vous ne l'explique. Regardez les applications qui ont cette autorisation.", &[]);
    }
    if a.camera && a.locked {
        return verdict("info", format!("{used}, téléphone verrouillé"), "Sans doute le déverrouillage par le visage.", &[]);
    }
    verdict("info", used.into(), "Application non identifiée : le système, ou une application que Nguba ne peut pas nommer.", &[])
}

/// Droits suivis : clé, phrase, et `true` s'il donne un contrôle étendu du téléphone.
const RIGHTS: &[(&str, &str, bool)] = &[
    ("accessibilite", "lire l'écran et agir à votre place", true),
    ("admin", "administrer le téléphone et gêner sa désinstallation", true),
    ("notifications", "lire toutes vos notifications, codes reçus compris", true),
    ("superposition", "s'afficher par-dessus les autres applications", true),
    ("sms_defaut", "gérer tous vos SMS", true),
    ("clavier", "voir tout ce que vous tapez au clavier", true),
    ("camera", "utiliser la caméra", false),
    ("micro", "utiliser le micro", false),
    ("position", "connaître votre position", false),
    ("position_fond", "suivre votre position en permanence", false),
    ("sms", "lire vos SMS", false),
    ("appels", "lire votre journal d'appels", false),
    ("contacts", "lire vos contacts", false),
];

/// Droits obtenus depuis le dernier relevé.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RightsChange {
    pub app: Actor,
    pub before: Vec<String>,
    pub now: Vec<String>,
}

pub fn rights(c: &RightsChange) -> Option<Verdict> {
    let new: Vec<_> = RIGHTS.iter().filter(|r| c.now.iter().any(|n| n == r.0) && !c.before.iter().any(|b| b == r.0)).collect();
    if new.is_empty() || c.app.system {
        return None;
    }
    let level = if c.app.bad() { "danger" } else if new.iter().any(|r| r.2) && !c.app.trusted { "attention" } else { "info" };
    let what = new.iter().map(|r| r.1).collect::<Vec<_>>().join(", ");
    let detail = if level == "info" { "" } else { "Si ce n'est pas vous qui l'avez accordé, retirez ce droit ou désinstallez l'application." };
    Some(verdict(level, format!("{} peut maintenant {what}", c.app.label), detail, &[&c.app]))
}

/// Données envoyées sans que l'application soit à l'écran, sur 24 heures.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Upload {
    pub app: Actor,
    pub bytes: u64,
}

pub fn upload(u: &Upload) -> Option<Verdict> {
    const MB: u64 = 1_000_000;
    let level = match u {
        u if u.app.system || u.app.trusted => return None,
        u if u.app.bad() && u.bytes >= 5 * MB => "danger",
        // Une sauvegarde de photos envoie beaucoup : on ne s'inquiète que des applications hors magasin.
        u if u.app.external && u.bytes >= 50 * MB => "attention",
        _ => return None,
    };
    let title = format!("{} a envoyé {} Mo en arrière-plan", u.app.label, u.bytes / MB);
    Some(verdict(level, title, "En 24 heures, sans être à l'écran.", &[&u.app]))
}

/// Serveur connu (espion, virus ou outil de suivi) contacté par une application.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Contact {
    /// `None` : Android n'a pas dit qui.
    pub app: Option<Actor>,
    /// L'application est un navigateur : c'est un site ouvert, pas elle qui espionne.
    pub browser: bool,
    pub domain: String,
    pub blocked: bool,
    pub known: Option<KnownServer>,
}

pub fn contact(c: &Contact) -> Option<Verdict> {
    let k = c.known.as_ref()?;
    let what = &k.du;
    let end = if c.blocked { "Connexion bloquée." } else { "Connexion laissée passer : cet outil peut avoir été installé volontairement." };
    let detail = |more: &str| format!("Serveur {}. {end}{more}", c.domain);
    if let Some(brand) = k.family.strip_prefix(crate::network::FAKE) {
        let by = c.app.as_ref().map(|a| format!(" Demandé par {}.", a.label)).unwrap_or_default();
        let apps: Vec<&Actor> = c.app.iter().collect();
        return Some(verdict("attention", format!("Faux site bloqué : {}", c.domain), &format!("Son nom imite {brand}, mais ce n'est pas une adresse connue de {brand}.{by} S'il s'agit d'une erreur, vous pouvez le rouvrir."), &apps));
    }
    if k.kind == "arnaque" && c.app.is_none() {
        return Some(verdict("attention", format!("Site d'arnaque bloqué : {}", c.domain), "N'y donnez ni code, ni mot de passe, ni numéro de carte.", &[]));
    }
    let Some(a) = &c.app else {
        return Some(verdict("attention", format!("Un serveur {what} a été contacté"), &detail(" Android n'a pas dit par quelle application."), &[]));
    };
    if k.kind == "arnaque" {
        // Le plus souvent un lien touché ou une publicité : l'application n'y est pour rien.
        return Some(verdict("attention", format!("Site d'arnaque bloqué : {}", c.domain), &format!("Demandé par {}. N'y donnez ni code, ni mot de passe, ni numéro de carte.", a.label), &[a]));
    }
    if c.browser {
        return Some(verdict("attention", format!("{} : site {what}", a.label), &detail(" Fermez cette page et n'installez rien qu'elle propose."), &[a]));
    }
    if k.kind == "suivi" {
        let level = if a.trusted { "info" } else { "attention" };
        return Some(verdict(level, format!("{} utilise un serveur {what}", a.label), &detail(" Si ce n'est pas vous qui l'avez installé, quelqu'un suit peut-être ce téléphone."), &[a]));
    }
    // Une messagerie connue peut contacter un serveur dangereux à cause d'un simple lien reçu.
    let level = if a.bad() || a.external && !a.trusted { "danger" } else { "attention" };
    let more = if level == "danger" { " Vérifiez cette application." } else { " Un lien reçu ou une publicité peut suffire à l'expliquer." };
    Some(verdict(level, format!("{} a voulu joindre un serveur {what}", a.label), &detail(more), &[a]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(label: &str, level: &str) -> Actor {
        Actor { package: format!("x.{label}"), label: label.into(), level: level.into(), ..Default::default() }
    }

    #[test]
    fn foreground_use_is_normal() {
        let v = access(&Access { camera: true, screen_on: true, foreground: Some(app("Photo", "sain")), background: vec![app("Radio", "sain")], ..Default::default() });
        assert_eq!((v.level, v.title.as_str(), v.notify), ("info", "Photo utilise la caméra", false));
        assert_eq!(access(&Access { screen_on: true, foreground: Some(app("X", "suspect")), ..Default::default() }).level, "danger");
    }

    #[test]
    fn hidden_use_is_reported() {
        let hidden = |l: &str, call, screen_on| access(&Access { call, screen_on, background: vec![app("Sync", l)], ..Default::default() });
        assert_eq!(hidden("sain", false, true).level, "attention");
        assert_eq!(hidden("sain", true, true).level, "info");
        // Un appel n'excuse pas une application suspecte.
        assert_eq!(hidden("suspect", true, false).level, "danger");
        // Écran verrouillé : l'application restée au premier plan n'explique rien.
        let v = access(&Access { screen_on: true, locked: true, foreground: Some(app("Photo", "sain")), background: vec![app("A", "sain"), app("B", "sain")], ..Default::default() });
        assert_eq!(v.title, "A ou B utilise le micro en arrière-plan (l'une d'elles)");
    }

    #[test]
    fn unexplained_use() {
        assert_eq!(access(&Access { camera: true, ..Default::default() }).level, "attention");
        assert_eq!(access(&Access { camera: true, screen_on: true, locked: true, ..Default::default() }).level, "info");
        assert_eq!(access(&Access { assistant: true, ..Default::default() }).level, "info");
        assert_eq!(access(&Access { call: true, ..Default::default() }).level, "info");
        let trusted = Actor { trusted: true, ..app("Dictaphone", "suspect") };
        assert_eq!(access(&Access { background: vec![trusted], ..Default::default() }).level, "info");
    }

    #[test]
    fn new_rights() {
        let change = |before: &[&str], now: &[&str], a: Actor| {
            let l = |x: &[&str]| x.iter().map(|s| s.to_string()).collect();
            rights(&RightsChange { app: a, before: l(before), now: l(now) })
        };
        assert!(change(&["camera"], &["camera"], app("A", "sain")).is_none());
        assert!(change(&["camera"], &[], app("A", "sain")).is_none());
        assert_eq!(change(&[], &["camera", "micro"], app("A", "sain")).unwrap().title, "A peut maintenant utiliser la caméra, utiliser le micro");
        assert_eq!(change(&[], &["camera"], app("A", "sain")).unwrap().level, "info");
        assert_eq!(change(&[], &["accessibilite"], app("A", "sain")).unwrap().level, "attention");
        assert_eq!(change(&[], &["sms"], app("A", "suspect")).unwrap().level, "danger");
    }

    #[test]
    fn uploads() {
        let up = |external, level: &str, mb: u64| upload(&Upload { app: Actor { external, ..app("A", level) }, bytes: mb * 1_000_000 }).map(|v| v.level);
        assert_eq!(up(false, "sain", 900), None);
        assert_eq!(up(true, "sain", 60), Some("attention"));
        assert_eq!(up(true, "suspect", 6), Some("danger"));
        assert_eq!(up(true, "sain", 6), None);
    }

    #[test]
    fn known_servers() {
        let k = |kind: &str| Some(KnownServer { family: "X".into(), kind: kind.into(), du: "du logiciel espion X".into() });
        let c = |a: Option<Actor>, browser, kind| contact(&Contact { app: a, browser, domain: "x.example".into(), blocked: kind != "suivi", known: k(kind) }).unwrap();
        assert_eq!(c(Some(app("A", "sain")), false, "espion").level, "attention");
        assert_eq!(c(Some(Actor { external: true, ..app("A", "sain") }), false, "espion").level, "danger");
        assert_eq!(c(Some(app("A", "suspect")), false, "maliciel").level, "danger");
        assert_eq!(c(Some(Actor { external: true, ..app("Navigateur", "sain") }), true, "espion").level, "attention");
        assert_eq!(c(Some(Actor { trusted: true, ..app("Traccar", "sain") }), false, "suivi").level, "info");
        assert_eq!(c(Some(app("Chrome", "sain")), true, "arnaque").title, "Site d'arnaque bloqué : x.example");
        assert_eq!(c(None, false, "arnaque").level, "attention");
        let known = crate::network::KnownServer { family: format!("{}Orange", crate::network::FAKE), kind: "arnaque".into(), du: String::new() };
        assert_eq!(contact(&Contact { domain: "orange-promo.example".into(), blocked: true, known: Some(known), ..Default::default() }).unwrap().title, "Faux site bloqué : orange-promo.example");
        let v = c(None, false, "espion");
        assert_eq!(v.title, "Un serveur du logiciel espion X a été contacté");
        assert!(v.detail.contains("Connexion bloquée"));
        assert!(contact(&Contact::default()).is_none());
    }
}

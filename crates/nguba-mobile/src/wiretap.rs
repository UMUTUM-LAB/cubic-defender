//! « Suis-je sur écoute ? » : réunit ce que Nguba sait déjà et le dit simplement,
//! sans jamais promettre plus que ce qu'Android permet de voir.

use crate::network::KnownServer;
use serde::{Deserialize, Serialize};

/// Application reconnue ou douteuse d'après sa dernière analyse.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct App {
    pub label: String,
    pub level: String,
    /// `espion`, `maliciel`, `suivi` ou vide si elle est seulement suspecte.
    pub kind: String,
}

/// Application qui a un droit permettant de tout lire.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Control {
    pub label: String,
    /// Installée hors d'un magasin reconnu.
    pub external: bool,
    pub trusted: bool,
}

/// Utilisation de la caméra ou du micro relevée ces sept derniers jours.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Use {
    pub level: String,
    pub title: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Contact {
    pub label: String,
    pub domain: String,
    pub known: KnownServer,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// Heures depuis la dernière analyse des applications ; `None` : jamais.
    pub scan_hours: Option<i64>,
    /// Applications qui ne sont ni saines ni reconnues sûres par l'utilisateur.
    pub apps: Vec<App>,
    /// Surveillance de la caméra et du micro active, et capable de nommer l'application.
    pub watch: bool,
    pub names: bool,
    pub uses: Vec<Use>,
    /// Lisent l'écran, les notifications, ou administrent le téléphone.
    pub controls: Vec<Control>,
    /// Sans icône, avec le droit d'utiliser le micro.
    pub hidden_mic: Vec<Control>,
    /// Protection réseau active.
    pub network: bool,
    pub contacts: Vec<Contact>,
    pub rooted: Option<bool>,
    pub adb_wifi: Option<bool>,
    pub user_cas: Option<u32>,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Check {
    pub id: &'static str,
    /// `ok`, `info`, `attention`, `danger` ou `inconnu`.
    pub state: &'static str,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    /// `ok`, `attention`, `danger` ou `inconnu`.
    pub level: &'static str,
    pub title: &'static str,
    pub summary: String,
    pub checks: Vec<Check>,
}

fn list<'a>(l: impl IntoIterator<Item = &'a str>) -> String {
    let mut v: Vec<&str> = Vec::new();
    for x in l {
        if !v.contains(&x) {
            v.push(x);
        }
    }
    let more = v.len().saturating_sub(4);
    v.truncate(4);
    let s = v.join(", ");
    if more > 0 { format!("{s} et {more} autre{}", if more > 1 { "s" } else { "" }) } else { s }
}

pub fn assess(f: &Facts) -> Report {
    let checks = vec![apps(f), uses(f), contacts(f), controls(f), hidden(f), system(f)];
    let has = |s: &str| checks.iter().any(|c| c.state == s);
    let unknown = checks.iter().filter(|c| c.state == "inconnu").count();
    let (level, title, mut summary) = if has("danger") {
        ("danger", "Ce téléphone est peut-être surveillé", "Regardez les points en rouge. Avant de supprimer quoi que ce soit, pensez à votre sécurité : la personne qui surveille peut s'en rendre compte.".to_string())
    } else if has("attention") {
        ("attention", "Des points à vérifier", "Rien ne prouve une écoute, mais ces points méritent votre attention.".into())
    } else if f.scan_hours.is_none() {
        ("inconnu", "Vérification incomplète", "Les applications n'ont pas encore été analysées.".into())
    } else {
        ("ok", "Aucun signe d'écoute sur ce téléphone", "Nguba n'a trouvé ni logiciel espion connu, ni utilisation cachée du micro.".into())
    };
    if unknown > 0 && level != "inconnu" {
        if level == "ok" {
            summary = "Aucun logiciel espion connu dans vos applications.".into();
        }
        summary += &if unknown == 1 { " Un point n'a pas pu être vérifié.".to_string() } else { format!(" {unknown} points n'ont pas pu être vérifiés.") };
    }
    Report { level, title, summary, checks }
}

fn check(id: &'static str, state: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Check {
    Check { id, state, title: title.into(), detail: detail.into() }
}

fn apps(f: &Facts) -> Check {
    let c = |s, t: String, d: &str| check("applications", s, t, d);
    let of = |k: &str| f.apps.iter().filter(|a| a.kind == k).map(|a| a.label.as_str()).collect::<Vec<_>>();
    if !of("espion").is_empty() {
        return c("danger", format!("Logiciel espion reconnu : {}", list(of("espion"))), "Il peut lire vos messages, écouter le micro ou suivre votre position.");
    }
    if !of("maliciel").is_empty() {
        return c("danger", format!("Application dangereuse : {}", list(of("maliciel"))), "Certains virus lisent les messages et l'écran. Désinstallez-la.");
    }
    if !of("suivi").is_empty() {
        return c("attention", format!("Outil de suivi à distance : {}", list(of("suivi"))), "Utile s'il est voulu (enfant, antivol). Si ce n'est pas vous qui l'avez installé, quelqu'un peut suivre ce téléphone.");
    }
    let odd: Vec<&str> = f.apps.iter().filter(|a| a.level != "attention").map(|a| a.label.as_str()).collect();
    if !odd.is_empty() {
        return c("attention", format!("Application suspecte : {}", list(odd)), "Aucun espion reconnu, mais des droits ou une origine inquiétants.");
    }
    match f.scan_hours {
        None => c("inconnu", "Applications pas encore analysées".into(), "Lancez une analyse rapide."),
        Some(_) => c("ok", "Aucun logiciel espion connu".into(), "Toutes vos applications ont été comparées aux familles connues."),
    }
}

fn uses(f: &Facts) -> Check {
    let c = |s, t: &str, d: String| check("micro", s, t, d);
    let of = |l: &str| f.uses.iter().filter(|u| u.level == l).map(|u| u.title.as_str()).collect::<Vec<_>>();
    if !of("danger").is_empty() {
        return c("danger", "Micro ou caméra utilisés en cachette", list(of("danger")));
    }
    if !of("attention").is_empty() {
        return c("attention", "Micro ou caméra utilisés hors de l'écran", format!("Sur 7 jours : {}.", list(of("attention"))));
    }
    if !f.watch {
        return c("inconnu", "Micro et caméra non surveillés", "Activez la surveillance des comportements dans les réglages.".into());
    }
    if !f.names {
        return c("info", "Aucune utilisation cachée relevée", "Autorisez l'accès aux données d'utilisation pour que Nguba puisse nommer les applications.".into());
    }
    c("ok", "Aucune utilisation cachée du micro ni de la caméra", "Sur les 7 derniers jours, tant que la surveillance était active.".into())
}

fn contacts(f: &Facts) -> Check {
    let c = |s, t: String, d: String| check("reseau", s, t, d);
    // Un site d'arnaque vole de l'argent, il n'écoute pas.
    let of = |spy: bool| f.contacts.iter().filter(|x| x.known.kind != "arnaque").filter(|x| (x.known.kind != "suivi") == spy).collect::<Vec<_>>();
    let (bad, tools) = (of(true), of(false));
    let say = |l: &[&Contact]| (list(l.iter().map(|x| x.label.as_str())), list(l.iter().map(|x| x.domain.as_str())));
    if !bad.is_empty() {
        let (who, hosts) = say(&bad);
        // Un lien reçu ou un site ouvert peut suffire : ce n'est pas une preuve à soi seul.
        return c("attention", "Un serveur d'espion ou de virus a été contacté".into(), format!("Par : {who}. Serveur : {hosts}. Connexion bloquée. Un lien ouvert par erreur peut l'expliquer."));
    }
    if !tools.is_empty() {
        let (who, hosts) = say(&tools);
        return c("attention", "Un outil de suivi envoie des données".into(), format!("Par : {who}. Serveur : {hosts}."));
    }
    if !f.network {
        return c("inconnu", "Connexions non vérifiées".into(), "Activez la protection réseau pour voir qui contacte quel serveur.".into());
    }
    c("ok", "Aucun serveur d'espion connu contacté".into(), "Depuis que la protection réseau est active, sur 7 jours au plus.".into())
}

fn controls(f: &Facts) -> Check {
    let c = |s, t: &str, d: String| check("controle", s, t, d);
    let of = |odd: bool| f.controls.iter().filter(|a| (a.external && !a.trusted) == odd).map(|a| a.label.as_str()).collect::<Vec<_>>();
    if !of(true).is_empty() {
        return c("attention", "Une application hors magasin peut lire votre écran ou vos notifications", format!("{}. Retirez-lui ce droit si vous ne l'avez pas donné vous-même.", list(of(true))));
    }
    if !of(false).is_empty() {
        return c("info", "Applications qui peuvent lire l'écran ou les notifications", format!("{}. Normal pour une montre connectée, un lanceur ou un gestionnaire de mots de passe que vous avez choisi.", list(of(false))));
    }
    c("ok", "Aucune application ne lit votre écran ni vos notifications", String::new())
}

fn hidden(f: &Facts) -> Check {
    let c = |s, t: &str, d: String| check("invisibles", s, t, d);
    let of = |odd: bool| f.hidden_mic.iter().filter(|a| (a.external && !a.trusted) == odd).map(|a| a.label.as_str()).collect::<Vec<_>>();
    if !of(true).is_empty() {
        return c("attention", "Application invisible qui a droit au micro", format!("{}. Elle n'a pas d'icône et ne vient pas d'un magasin.", list(of(true))));
    }
    if !of(false).is_empty() {
        return c("info", "Applications sans icône qui ont droit au micro", format!("{}. Souvent un clavier ou un module d'une autre application.", list(of(false))));
    }
    c("ok", "Aucune application invisible n'a droit au micro", String::new())
}

fn system(f: &Facts) -> Check {
    let mut l = Vec::new();
    let proxy = f.proxy.as_deref().is_some_and(|p| !p.is_empty());
    if f.rooted == Some(true) {
        l.push("téléphone débridé (root)");
    }
    if f.adb_wifi == Some(true) {
        l.push("débogage sans fil activé");
    }
    if f.user_cas.unwrap_or(0) > 0 {
        l.push("certificat ajouté, qui peut permettre de lire vos connexions");
    }
    if proxy {
        l.push("relais (proxy) qui voit passer vos connexions");
    }
    if l.is_empty() {
        return check("systeme", "ok", "Aucune porte ouverte dans les réglages", "Ni root, ni pilotage à distance, ni certificat ajouté.");
    }
    // Un relais et un certificat ensemble : de quoi lire les connexions chiffrées.
    let state = if proxy && f.user_cas.unwrap_or(0) > 0 { "danger" } else { "attention" };
    check("systeme", state, "Des réglages facilitent une écoute", format!("Relevé : {}.", l.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> Facts {
        Facts { scan_hours: Some(1), watch: true, names: true, network: true, rooted: Some(false), ..Default::default() }
    }
    fn state(r: &Report, id: &str) -> &'static str {
        r.checks.iter().find(|c| c.id == id).unwrap().state
    }

    #[test]
    fn clean_phone_never_gets_a_promise() {
        let r = assess(&clean());
        assert_eq!((r.level, r.title), ("ok", "Aucun signe d'écoute sur ce téléphone"));
        assert!(r.checks.iter().all(|c| c.state == "ok"));
        // Ce qui n'a pas été regardé est dit.
        let r = assess(&Facts { network: false, watch: false, ..clean() });
        assert_eq!((r.level, state(&r, "reseau"), state(&r, "micro")), ("ok", "inconnu", "inconnu"));
        assert!(r.summary.contains("2 points") && !r.summary.contains("micro"));
        assert_eq!(assess(&Facts { scan_hours: None, ..clean() }).level, "inconnu");
    }

    #[test]
    fn spyware_is_said_first() {
        let app = |level: &str, kind: &str| App { label: "Sync".into(), level: level.into(), kind: kind.into() };
        let r = |a| assess(&Facts { apps: vec![a], ..clean() }).level;
        assert_eq!(r(app("malveillant", "espion")), "danger");
        assert_eq!(r(app("malveillant", "maliciel")), "danger");
        assert_eq!(r(app("suspect", "suivi")), "attention");
        assert_eq!(r(app("suspect", "")), "attention");
        // « À surveiller » ne suffit pas pour inquiéter quelqu'un.
        assert_eq!(r(app("attention", "")), "ok");
    }

    #[test]
    fn ordinary_rights_do_not_alarm() {
        let a = |external| Control { label: "Montre".into(), external, trusted: false };
        let r = assess(&Facts { controls: vec![a(false)], hidden_mic: vec![a(false)], ..clean() });
        assert_eq!((r.level, state(&r, "controle"), state(&r, "invisibles")), ("ok", "info", "info"));
        assert_eq!(assess(&Facts { controls: vec![a(true)], ..clean() }).level, "attention");
        let trusted = Control { trusted: true, ..a(true) };
        assert_eq!(assess(&Facts { hidden_mic: vec![trusted], ..clean() }).level, "ok");
    }

    #[test]
    fn other_signs() {
        let u = |l: &str| Use { level: l.into(), title: "X utilise le micro".into() };
        assert_eq!(assess(&Facts { uses: vec![u("info"), u("danger")], ..clean() }).level, "danger");
        let k = Contact { label: "X".into(), domain: "x.example".into(), known: KnownServer { kind: "espion".into(), ..Default::default() } };
        assert_eq!(state(&assess(&Facts { contacts: vec![k], ..clean() }), "reseau"), "attention");
        assert_eq!(assess(&Facts { user_cas: Some(1), ..clean() }).level, "attention");
        assert_eq!(assess(&Facts { user_cas: Some(1), proxy: Some("p:1".into()), ..clean() }).level, "danger");
    }

    #[test]
    fn long_lists_are_cut() {
        assert_eq!(list(["a", "b", "a", "c", "d", "e", "f"]), "a, b, c, d et 2 autres");
    }
}

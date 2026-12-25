//! Verdict sur une application Android : signatures, familles malveillantes connues,
//! puis indices de comportement expliqués et additionnés.
//!
//! Seule une correspondance exacte (règle YARA, empreinte ou certificat connu) donne
//! « malveillant ». Les indices seuls ne vont jamais plus loin que « suspect ».

use crate::apk::{dex_strings, hash_reader, Apk};
use crate::indicators::{Indicators, Kind};
use crate::manifest::{self, Manifest};
use nguba_engine::risk::Reason;
use nguba_engine::Engine;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

pub const SUSPECT: i32 = 60;
pub const ATTENTION: i32 = 35;

/// Taille maximale lue par élément de l'archive, et au total par application.
#[cfg(target_pointer_width = "64")]
const MAX_ENTRY: u64 = 64 << 20;
#[cfg(not(target_pointer_width = "64"))]
const MAX_ENTRY: u64 = 24 << 20;
const MAX_TOTAL: u64 = 1 << 30;
/// APK analysé aussi d'un seul bloc jusqu'à cette taille.
const MAX_WHOLE: u64 = MAX_ENTRY;

/// Ce que seul Android sait de l'application (vide pour un simple fichier).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Context {
    pub label: String,
    /// Application qui a fait l'installation (`com.android.vending` = Play Store).
    pub installer: String,
    /// Fait partie du système du téléphone.
    pub system: bool,
    /// Installée (sinon : fichier APK pas encore installé).
    pub installed: bool,
    /// Possède une icône dans le lanceur.
    pub launcher: bool,
    /// Service d'accessibilité réellement activé par l'utilisateur.
    pub accessibility_on: bool,
    /// Administrateur de l'appareil activé.
    pub admin_on: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Threat {
    pub name: String,
    /// `signature`, `espion`, `maliciel` ou `test`.
    pub kind: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Permission {
    pub label: &'static str,
    pub group: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppReport {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub package: String,
    pub label: String,
    pub version: String,
    pub target_sdk: u32,
    pub signers: Vec<String>,
    /// `sain`, `attention`, `suspect` ou `malveillant`.
    pub level: &'static str,
    pub score: i32,
    pub threats: Vec<Threat>,
    pub reasons: Vec<Reason>,
    pub permissions: Vec<Permission>,
    pub origin: &'static str,
    /// Éléments de l'archive passés au moteur.
    pub scanned: usize,
}

const STORES: &[&str] = &[
    "com.android.vending",
    "com.google.android.feedback",
    "com.sec.android.app.samsungapps",
    "com.huawei.appmarket",
    "com.xiaomi.mipicks",
    "com.xiaomi.market",
    "com.heytap.market",
    "com.oppo.market",
    "com.bbk.appstore",
    "com.vivo.appstore",
    "com.transsnet.store",
    "com.amazon.venezia",
    "org.fdroid.fdroid",
    "org.fdroid.basic",
];

/// Nos APK 0.25.0 : elles contenaient les règles en clair, donc s'accusaient elles-mêmes.
const OLD_NGUBA: [&str; 2] = [
    "d8829077e2b01fa3e510ee01012ac9f4d05b791f12d2f737271f207a8fc792a5",
    "688cc51e1ad3c36ab34c895d2b433eb56423bf68049defdc236e4df81ac0f6b6",
];

/// Marques souvent imitées : (mot du nom affiché, préfixes officiels).
const BRANDS: &[(&str, &[&str])] = &[
    ("whatsapp", &["com.whatsapp"]),
    ("facebook", &["com.facebook."]),
    ("messenger", &["com.facebook.orca", "com.facebook.mlite", "com.google.", "org.telegram."]),
    ("instagram", &["com.instagram."]),
    ("telegram", &["org.telegram.", "org.thunderdog."]),
    ("tiktok", &["com.zhiliaoapp.", "com.ss.android."]),
    ("google chrome", &["com.android.chrome", "com.chrome."]),
    ("chrome", &["com.android.chrome", "com.chrome."]),
    ("youtube", &["com.google."]),
    ("google play", &["com.google.", "com.android.vending"]),
    ("play store", &["com.android.vending", "com.google."]),
    ("play protect", &["com.google."]),
    ("paypal", &["com.paypal."]),
    ("netflix", &["com.netflix."]),
];

/// Bibliothèques des outils qui chiffrent le code d'une application.
const PACKERS: &[&str] = &[
    "libjiagu", "libDexHelper", "libsecexe", "libsecmain", "libSecShell", "libexec.so", "libexecmain", "libshella", "libshellx",
    "libmobisec", "libnesec", "libbaiduprotect", "libtup.so", "libkwscmm", "libapkprotect",
];

const LABELS: &[(&str, &str, &str)] = &[
    ("READ_SMS", "lire vos SMS", "messages"),
    ("RECEIVE_SMS", "recevoir vos SMS à leur arrivée", "messages"),
    ("SEND_SMS", "envoyer des SMS (peut coûter de l'argent)", "messages"),
    ("RECORD_AUDIO", "utiliser le micro", "surveillance"),
    ("CAMERA", "utiliser la caméra", "surveillance"),
    ("ACCESS_FINE_LOCATION", "connaître votre position précise", "surveillance"),
    ("ACCESS_BACKGROUND_LOCATION", "suivre votre position en permanence", "surveillance"),
    ("READ_CONTACTS", "lire vos contacts", "donnees"),
    ("READ_CALL_LOG", "lire votre journal d'appels", "donnees"),
    ("READ_CALENDAR", "lire votre agenda", "donnees"),
    ("GET_ACCOUNTS", "voir les comptes du téléphone", "donnees"),
    ("MANAGE_EXTERNAL_STORAGE", "lire et modifier tous vos fichiers", "donnees"),
    ("CALL_PHONE", "passer des appels", "messages"),
    ("PROCESS_OUTGOING_CALLS", "voir ou détourner vos appels", "messages"),
    ("SYSTEM_ALERT_WINDOW", "s'afficher par-dessus les autres applications", "controle"),
    ("REQUEST_INSTALL_PACKAGES", "installer d'autres applications", "controle"),
    ("QUERY_ALL_PACKAGES", "voir la liste de vos applications", "donnees"),
    ("PACKAGE_USAGE_STATS", "voir les applications que vous utilisez", "donnees"),
    ("BIND_ACCESSIBILITY_SERVICE", "lire l'écran et agir à votre place (accessibilité)", "controle"),
    ("BIND_NOTIFICATION_LISTENER_SERVICE", "lire toutes vos notifications", "messages"),
    ("BIND_DEVICE_ADMIN", "administrer l'appareil", "controle"),
    ("BIND_VPN_SERVICE", "voir passer votre trafic Internet (VPN)", "controle"),
];

/// Règles YARA pour Android : (partie de leur nom, menace en clair).
const RULE_NAMES: &[(&str, &str)] = &[
    ("Teabot", "cheval de Troie bancaire TeaBot"),
    ("Badsolar", "logiciel espion BadSolar"),
    ("Badsignal", "logiciel espion BadSignal"),
    ("Badbazaar", "logiciel espion BadBazaar"),
    ("Fallspy", "logiciel espion FallSpy"),
    ("Cerberus", "cheval de Troie bancaire Cerberus"),
    ("Xenomorph", "cheval de Troie bancaire Xenomorph"),
    ("Bahamut", "logiciel espion Bahamut"),
    ("Fastfire", "logiciel espion FastFire"),
    ("Strongpity", "logiciel espion StrongPity"),
    ("Spynote", "logiciel espion SpyNote"),
    ("Guardzoo", "logiciel espion GuardZoo"),
    ("Xploitspy", "logiciel espion XploitSPY"),
    ("Guerrilla", "logiciel malveillant Guerrilla"),
];

/// Indices relevés dans le contenu de l'archive.
#[derive(Default)]
struct Content {
    scanned: usize,
    dynamic_code: bool,
    hides_icon: bool,
    telegram_bot: bool,
    nested_app: bool,
    packer: Option<String>,
    /// Serveur connu : (adresse, famille).
    bad_domain: Option<(String, String)>,
    threats: Vec<Threat>,
}

/// L'archive est-elle une application Android ?
pub fn is_apk(path: &Path) -> bool {
    let open = || {
        let mut f = File::open(path).ok()?;
        let mut b = [0; 2];
        f.read_exact(&mut b).ok()?;
        (&b == b"PK").then(|| Apk::open(f).ok())?
    };
    open().is_some_and(|a| a.find("AndroidManifest.xml").is_some())
}

fn worth_scanning(name: &str, head: &[u8], size: usize) -> bool {
    let n = name.to_ascii_lowercase();
    [&b"dex\n"[..], b"\x7fELF", b"MZ", b"PK\x03\x04", b"#!"].iter().any(|m| head.starts_with(m))
        || [".js", ".sh", ".jar", ".bin", ".dat"].iter().any(|x| n.ends_with(x))
        || (size <= 4096 && !n.starts_with("res/") && !n.starts_with("meta-inf/"))
}

/// Évite de décompresser images et sons, qui n'ont aucun intérêt ici.
fn is_media(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".png", ".webp", ".jpg", ".jpeg", ".gif", ".ogg", ".mp3", ".wav", ".mp4", ".ttf", ".otf", ".arsc", ".kotlin_builtins", ".kotlin_module", ".version"]
        .iter()
        .any(|x| n.ends_with(x))
        || (n.starts_with("res/") && n.ends_with(".xml"))
}

impl Content {
    fn threat(&mut self, name: &str, kind: &'static str, detail: String) {
        if !self.threats.iter().any(|t| t.name == name) {
            self.threats.push(Threat { name: name.into(), kind, detail });
        }
    }

    /// Règles YARA et empreintes connues sur un contenu ; `place` complète le détail.
    fn check(&mut self, data: &[u8], engine: &Engine, ind: &Indicators, place: &str) {
        for d in engine.scan_bytes(data).unwrap_or_default() {
            let kind = if d.namespace == "nguba/eicar" { "test" } else { "signature" };
            if let Some((_, what)) = RULE_NAMES.iter().find(|(part, _)| d.namespace.contains("android") && d.rule.contains(part)) {
                let name = what.rsplit(' ').next().unwrap_or(what);
                self.threat(name, kind, format!("contient du code du {what}{place}, règle {}", d.rule));
                continue;
            }
            let author = d.author.map(|a| format!(", règle de {a}")).unwrap_or_default();
            self.threat(&d.rule, kind, format!("{}{place}{author}", d.description.unwrap_or_else(|| "signature connue".into())));
        }
        if let Some(k) = ind.content(data) {
            self.threat(&k.name, k.kind(), format!("contenu identique à un échantillon connu {}{place}", k.du()));
        }
    }
}

fn scan_archive<R: Read + Seek>(a: &mut Apk<R>, engine: &Engine, ind: &Indicators, depth: u8, budget: &mut u64, c: &mut Content) {
    for e in a.entries.clone() {
        let base = e.name.rsplit('/').next().unwrap_or("");
        if c.packer.is_none() {
            c.packer = PACKERS.iter().find(|p| base.starts_with(**p)).map(|p| p.to_string());
        }
        if is_media(&e.name) || *budget == 0 {
            continue;
        }
        let Ok(data) = a.read(&e, MAX_ENTRY.min(*budget)) else { continue };
        *budget -= data.len() as u64;
        if !worth_scanning(&e.name, &data, data.len()) {
            continue;
        }
        c.scanned += 1;
        c.check(&data, engine, ind, &format!(" (dans {})", e.name));
        if data.starts_with(b"dex\n") {
            if e.name.contains('/') {
                c.nested_app = true;
            }
            dex_strings(&data, |s| match s {
                b"Ldalvik/system/DexClassLoader;" | b"Ldalvik/system/InMemoryDexClassLoader;" => c.dynamic_code = true,
                b"setComponentEnabledSetting" => c.hides_icon = true,
                _ if s.contains(&b'.') && s.len() >= 5 => {
                    let t = String::from_utf8_lossy(s);
                    c.telegram_bot |= t.contains("api.telegram.org/bot");
                    if c.bad_domain.is_none() {
                        c.bad_domain = ind.domain_in(&t).map(|(d, f)| (d.into(), f.du()));
                    }
                }
                _ => {}
            });
        } else if depth == 0 && data.starts_with(b"PK\x03\x04") {
            if let Ok(mut inner) = Apk::open(io::Cursor::new(data)) {
                c.nested_app |= inner.entries.iter().any(|x| x.name.ends_with(".dex"));
                scan_archive(&mut inner, engine, ind, 1, budget, c);
            }
        }
    }
}

/// Analyse une application (`paths` : APK principal puis ses morceaux).
pub fn analyze(paths: &[impl AsRef<Path>], ctx: &Context, engine: &Engine, ind: &Indicators) -> io::Result<AppReport> {
    let main = paths.first().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "aucun fichier"))?.as_ref();
    let mut content = Content::default();
    let mut budget = MAX_TOTAL;
    let mut man = Manifest::default();
    let mut signers = Vec::new();
    let mut sha256 = String::new();
    let mut total = 0;
    for (i, p) in paths.iter().enumerate() {
        let mut a = Apk::open(File::open(p.as_ref())?)?;
        if i == 0 {
            if let Some(e) = a.find("AndroidManifest.xml") {
                man = a.read(&e, 16 << 20).ok().and_then(|d| manifest::parse(&d)).unwrap_or_default();
            }
            signers = a.certificates();
        }
        scan_archive(&mut a, engine, ind, 0, &mut budget, &mut content);
        let mut f = a.into_inner();
        f.rewind()?;
        // Certaines règles visent l'APK entier (noms des fichiers, taille).
        if !ctx.system && f.metadata()?.len() <= MAX_WHOLE {
            let mut whole = Vec::new();
            f.read_to_end(&mut whole)?;
            content.check(&whole, engine, ind, "");
            drop(whole);
            f.rewind()?;
        }
        let h = hash_reader(f)?;
        if let Some(k) = ind.hash(&h.sha256).or_else(|| ind.hash(&h.sha1)) {
            content.threat(&k.name, k.kind(), format!("application identique à un échantillon connu {}", k.du()));
        }
        if OLD_NGUBA.contains(&h.sha256.as_str()) {
            content.threats.clear();
        }
        total += h.size;
        if i == 0 {
            sha256 = h.sha256;
        }
    }
    let mut r = judge(&man, ctx, &signers, content, ind);
    r.path = main.display().to_string();
    r.sha256 = sha256;
    r.size = total;
    Ok(r)
}

fn judge(m: &Manifest, ctx: &Context, certs: &[Vec<u8>], c: Content, ind: &Indicators) -> AppReport {
    let has = |p: &str| m.permissions.contains(&format!("android.permission.{p}"));
    let guard = |p: &str| m.guards.contains(&format!("android.permission.{p}"));
    // Une application installée est toujours jugée en entier.
    let split = m.split && !ctx.installed;
    let store = STORES.contains(&ctx.installer.as_str());
    let mut threats = c.threats;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |points: i32, text: String| reasons.push(Reason { points, text });

    // 1. Familles connues.
    let signers: Vec<String> = certs.iter().map(|c| hex::encode_upper(Sha1::digest(c))).collect();
    let by_cert = certs.iter().zip(&signers).find_map(|(c, s1)| ind.cert(s1).or_else(|| ind.cert(&hex::encode_upper(Sha256::digest(c)))));
    if let Some(f) = by_cert.filter(|f| f.kind != Kind::Tracker) {
        threats.push(Threat { name: f.name.clone(), kind: f.kind(), detail: format!("signée avec le certificat {}", f.du()) });
    } else if let Some(f) = by_cert {
        add(70, format!("application {} : la personne qui l'a installée peut suivre ce téléphone", f.name));
    } else if let Some(f) = ind.package(&m.package).filter(|_| !split) {
        if f.has_certs && !ctx.system {
            // Les espions copient volontiers l'identifiant d'une vraie application.
            add(40, format!("porte l'identifiant {}, mais pas sa signature : c'est peut-être l'application d'origine", f.du()));
        } else if ctx.system {
            add(20, format!("porte le même identifiant qu'une application {}, mais fait partie du système", f.du()));
        } else {
            add(70, format!("porte l'identifiant {}", f.du()));
        }
    }

    // 2. Indices. Les applications du système ont toutes des droits étendus :
    // les juger là-dessus ne donnerait que de fausses alertes.
    if !ctx.system && !split {
        if let Some((d, f)) = &c.bad_domain {
            add(40, format!("contient l'adresse d'un serveur {f} ({d})"));
        }
        let accessibility = guard("BIND_ACCESSIBILITY_SERVICE");
        if accessibility {
            let on = if ctx.accessibility_on { 10 } else { 0 };
            add(20 + on, "peut lire l'écran et appuyer à votre place (service d'accessibilité), la méthode des chevaux de Troie bancaires".into());
        }
        if accessibility && has("SYSTEM_ALERT_WINDOW") {
            add(20, "peut en plus afficher de faux écrans par-dessus vos applications (vol de mots de passe)".into());
        }
        if (has("READ_SMS") || has("RECEIVE_SMS")) && has("INTERNET") {
            add(20, "peut lire vos SMS et les envoyer sur Internet (codes de banque et de mobile money)".into());
        }
        if has("SEND_SMS") {
            add(10, "peut envoyer des SMS, éventuellement surtaxés".into());
        }
        if guard("BIND_DEVICE_ADMIN") {
            add(if ctx.admin_on { 20 } else { 10 }, "peut devenir administrateur de l'appareil et empêcher sa désinstallation".into());
        }
        if guard("BIND_NOTIFICATION_LISTENER_SERVICE") {
            add(10, "peut lire toutes vos notifications".into());
        }
        let spying = ["RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "READ_CONTACTS", "READ_CALL_LOG", "READ_SMS"].iter().filter(|p| has(p)).count();
        if spying >= 5 && has("INTERNET") {
            add(20, "réunit les droits d'un logiciel espion (micro, caméra, position, contacts, appels, SMS)".into());
        }
        if ctx.installed && !ctx.launcher {
            add(20, "n'a pas d'icône : elle reste invisible parmi vos applications".into());
        } else if c.hides_icon && m.intents.contains("android.intent.action.BOOT_COMPLETED") && spying >= 4 {
            add(10, "sait cacher son icône et redémarre toute seule avec le téléphone".into());
        }
        if has("REQUEST_INSTALL_PACKAGES") && (c.nested_app || c.dynamic_code) {
            add(15, "peut installer d'autres applications et contient du code caché".into());
        } else if c.nested_app && c.dynamic_code {
            add(10, "charge du code caché dans ses fichiers".into());
        }
        // Courant aussi dans des jeux et des applications bancaires honnêtes.
        if let Some(p) = &c.packer {
            add(10, format!("son code est chiffré par un outil de dissimulation ({p})"));
        }
        if c.telegram_bot {
            add(15, "communique avec un robot Telegram, souvent utilisé pour récupérer des données volées".into());
        }
        if (1..23).contains(&m.target_sdk) {
            add(20, "vise une version d'Android de 2015 ou avant, ce qui évite les demandes d'autorisation".into());
        }
        if m.debuggable {
            add(10, "version de développement (débogage activé)".into());
        }
        let shown = ctx.label.to_lowercase();
        // Une fausse Nguba aurait déjà la confiance de l'utilisateur.
        if crate::own::claims(&m.package, &shown) && !certs.iter().any(|c| crate::own::ours(c)) {
            add(65, "se présente comme Nguba, mais n'est pas signée par Nguba".into());
        }
        if let Some((b, _)) = BRANDS.iter().find(|(b, _)| shown.trim() == *b || shown.starts_with(&format!("{b} "))) {
            // Une marque peut figurer deux fois : tous ses préfixes comptent.
            let official = BRANDS.iter().filter(|(x, _)| shown.starts_with(x)).any(|(_, ok)| ok.iter().any(|p| m.package.starts_with(p)));
            if !official {
                add(if store { 20 } else { 45 }, format!("se présente comme « {} » mais n'est pas l'application officielle de {b}", ctx.label));
            }
        }
    }
    let raw: i32 = reasons.iter().map(|r| r.points).sum();
    if !ctx.system && raw > 0 {
        if store {
            reasons.push(Reason { points: -(raw / 2), text: "installée depuis un magasin d'applications reconnu".into() });
        } else if ctx.installed {
            reasons.push(Reason { points: 10, text: "ne vient pas d'un magasin d'applications reconnu".into() });
        }
    }
    let mut score = reasons.iter().map(|r| r.points).sum::<i32>().clamp(0, 95);
    if !threats.is_empty() {
        score = 100;
    }
    let level = if !threats.is_empty() {
        "malveillant"
    } else if score >= SUSPECT {
        "suspect"
    } else if score >= ATTENTION {
        "attention"
    } else {
        "sain"
    };
    reasons.sort_by_key(|r| std::cmp::Reverse(r.points));
    let all: BTreeSet<&str> = m.permissions.iter().chain(&m.guards).filter_map(|p| p.strip_prefix("android.permission.")).collect();
    AppReport {
        path: String::new(),
        sha256: String::new(),
        size: 0,
        package: m.package.clone(),
        label: if ctx.label.is_empty() { m.package.clone() } else { ctx.label.clone() },
        version: m.version_name.clone(),
        target_sdk: m.target_sdk,
        signers,
        level,
        score,
        threats,
        reasons,
        permissions: LABELS.iter().filter(|l| all.contains(l.0)).map(|l| Permission { label: l.1, group: l.2 }).collect(),
        origin: match () {
            _ if ctx.system => "systeme",
            _ if !ctx.installed => "fichier",
            _ if store => "magasin",
            _ => "externe",
        },
        scanned: c.scanned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::test_support::{dex, v2_block, zip};
    use crate::manifest::test_support::{axml, Val::*, SPLIT};
    use std::sync::OnceLock;

    fn engine() -> &'static Engine {
        static E: OnceLock<Engine> = OnceLock::new();
        E.get_or_init(|| Engine::new().unwrap())
    }

    fn eicar() -> Vec<u8> {
        [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-"[..], b"ANTIVIRUS-TEST-FILE!$H+H*"].concat()
    }

    /// APK de test : permissions, permissions exigées, fichiers en plus.
    fn build(package: &str, perms: &[&str], guards: &[&str], strings: &[&str], extra: &[(&str, &[u8])], cert: &[u8]) -> tempfile::NamedTempFile {
        let full = |p: &&str| format!("android.permission.{p}");
        let (perms, guards): (Vec<_>, Vec<_>) = (perms.iter().map(full).collect(), guards.iter().map(full).collect());
        let mut tags = vec![("manifest", vec![(0, S(package))]), ("uses-sdk", vec![(0x0101_0270, I(35))])];
        tags.extend(perms.iter().map(|p| ("uses-permission", vec![(0x0101_0003, S(p))])));
        tags.extend(guards.iter().map(|p| ("service", vec![(0x0101_0006, S(p))])));
        let (m, d) = (axml(&tags), dex(strings));
        let mut files: Vec<(&str, &[u8])> = vec![("AndroidManifest.xml", &m), ("classes.dex", &d)];
        files.extend(extra);
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), zip(&files, 0, &v2_block(cert))).unwrap();
        f
    }

    fn run(f: &tempfile::NamedTempFile, ctx: Context) -> AppReport {
        analyze(&[f.path()], &ctx, engine(), &Indicators::embedded()).unwrap()
    }

    fn installed(label: &str, installer: &str) -> Context {
        Context { label: label.into(), installer: installer.into(), installed: true, launcher: true, ..Default::default() }
    }

    const TROJAN: &[&str] = &["INTERNET", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "SEND_SMS"];

    #[test]
    fn ordinary_app_is_clean() {
        let f = build("com.exemple.meteo", &["INTERNET", "ACCESS_FINE_LOCATION"], &[], &["Ljava/lang/String;"], &[], b"C");
        assert!(is_apk(f.path()));
        let r = run(&f, installed("Météo", "com.android.vending"));
        assert_eq!((r.level, r.score, r.origin), ("sain", 0, "magasin"), "{r:?}");
        assert_eq!((r.package.as_str(), r.permissions.len()), ("com.exemple.meteo", 1));
    }

    #[test]
    fn eicar_hidden_in_assets_is_found() {
        let e = eicar();
        for asset in ["assets/eicar.com", "assets/x"] {
            let r = run(&build("a.b", &[], &[], &[], &[(asset, &e)], b"C"), Context::default());
            assert_eq!((r.level, r.threats[0].kind), ("malveillant", "test"));
        }
        // Même caché dans une application placée dans l'application.
        let inner = zip(&[("assets/e", &e)], 0, b"");
        assert_eq!(run(&build("a.b", &[], &[], &[], &[("assets/p.apk", &inner)], b"C"), Context::default()).level, "malveillant");
    }

    #[test]
    fn banking_trojan_profile_is_suspect_not_malicious() {
        let f = build("a.b", TROJAN, &["BIND_ACCESSIBILITY_SERVICE"], &[], &[], b"C");
        let r = run(&f, installed("Mise à jour", "com.android.chrome"));
        assert_eq!(r.level, "suspect", "{r:?}");
        // La même, depuis un magasin reconnu : signalée moins fort.
        assert_eq!(run(&f, installed("X", "com.android.vending")).level, "attention");
        // Dans le système : pas d'alerte sur les seuls droits.
        assert_eq!(run(&f, Context { system: true, ..installed("X", "") }).level, "sain");
    }

    #[test]
    fn known_spyware() {
        // Identifiant d'un espion, autre signature : pas une preuve.
        let r = run(&build("com.mxspy", &[], &[], &[], &[], b"C"), installed("Service", ""));
        assert_eq!(r.level, "attention");
        // Aucun certificat connu pour cette famille : l'identifiant pèse davantage.
        assert_eq!(run(&build("com.droidwatcher", &[], &[], &[], &[], b"C"), installed("Service", "")).level, "suspect");
        let ind = Indicators::for_test("Essai", &hex::encode_upper(Sha1::digest(b"CERT-ESPION")), &hex::encode(Sha1::digest(dex(&["unique"]))));
        let by = |cert: &[u8], strings: &[&str]| analyze(&[build("a.b", &[], &[], strings, &[], cert).path()], &Context::default(), engine(), &ind).unwrap();
        for r in [by(b"CERT-ESPION", &[]), by(b"C", &["unique"])] {
            assert_eq!((r.level, r.threats[0].name.as_str(), r.threats[0].kind), ("malveillant", "Essai", "espion"), "{r:?}");
        }
        assert_eq!(by(b"C", &["autre"]).level, "sain");
        let r = run(&build("a.b", &[], &[], &["https://cp.spystealth.com/x"], &[], b"C"), installed("A", ""));
        assert!(r.reasons.iter().any(|x| x.text.contains("SpyStealth")), "{r:?}");
    }

    #[test]
    fn fake_brand_is_flagged_and_real_one_is_not() {
        let r = run(&build("com.x.wa", &[], &[], &[], &[], b"C"), installed("WhatsApp", ""));
        assert_eq!(r.level, "attention", "{r:?}");
        for (label, p) in [("WhatsApp Business", "com.whatsapp.w4b"), ("Messenger", "com.facebook.orca"), ("Chrome", "com.android.chrome"), ("Messenger Lite", "com.facebook.mlite")] {
            assert_eq!(run(&build(p, &[], &[], &[], &[], b"C"), installed(label, "")).score, 0, "{label}");
        }
    }

    #[test]
    fn fake_nguba_is_suspect() {
        for (package, label) in [("com.umutumlab.nguba", "Nguba"), ("a.b", "Nguba Pro"), ("com.umutumlab.nguba.sms", "SMS")] {
            assert_eq!(run(&build(package, &[], &[], &[], &[], b"C"), installed(label, "")).level, "suspect", "{package}");
        }
    }

    #[test]
    fn android_yara_rules_match_code() {
        let bot = ["ERR 404: Unsupported device", "Opening inject", "Prevented samsung power off", "com.huawei.appmarket", "kill_bot", "kloger:", "logged_sms"];
        let r = run(&build("a.b", &[], &[], &bot, &[], b"C"), Context::default());
        assert_eq!((r.level, r.threats[0].name.as_str()), ("malveillant", "TeaBot"), "{r:?}");
        // Règle qui vise l'APK entier.
        let r = run(&build("a.b", &[], &[], &["FbDao", "SignalDao", "conionDao"], &[], b"C"), Context::default());
        assert!(r.threats.iter().any(|t| t.name == "Bahamut"));
    }

    /// Fausses alertes relevées sur un vrai téléphone (0.25.0).
    #[test]
    fn false_alerts_from_the_field() {
        // Un espion a copié l'identifiant de cette application de yoga.
        assert_eq!(run(&build("yogaworkouts.dailyyoga.yogafitness", &["INTERNET"], &[], &[], &[], b"C"), Context::default()).level, "sain");
        // Morceau d'un jeu, avec sa protection contre la copie et sans version d'Android visée.
        let m = axml(&[("manifest", vec![(0, S("com.block.juggle")), (SPLIT, S("config.arm64_v8a"))])]);
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), zip(&[("AndroidManifest.xml", &m), ("lib/arm64-v8a/libnesec.so", b"\x7fELF")], 0, &v2_block(b"C"))).unwrap();
        assert_eq!(run(&f, Context::default()).score, 0);
        // Un antivirus qui contient le texte des règles n'est pas un virus.
        let rules = include_str!("../../../rules/third_party/android/android.yar");
        for data in [rules.as_bytes().to_vec(), [b"MZ", rules.as_bytes()].concat()] {
            assert!(engine().scan_bytes(&data).unwrap().is_empty());
        }
    }

    #[test]
    fn not_an_apk() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), b"PK bonjour").unwrap();
        assert!(!is_apk(f.path()));
        assert!(analyze(&[f.path()], &Context::default(), engine(), &Indicators::embedded()).is_err());
    }
}

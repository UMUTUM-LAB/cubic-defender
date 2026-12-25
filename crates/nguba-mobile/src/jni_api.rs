//! Pont JNI : `com.umutumlab.nguba.Noyau`. Tout passe en JSON ; une erreur ou
//! une panique Rust devient `{"erreur": "..."}`, jamais un plantage.

use crate::passwords::{self, Book, Target};
use crate::vault::Vault;
use crate::{app::Context, bank, behavior, calls, device, guard, journal, network, own, qr, release, sms, wiretap, Core};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring};
use jni::JNIEnv;
use serde::Serialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

static CORE: OnceLock<Core> = OnceLock::new();
/// Coffre ouvert ; `None` : fermé, sa clé n'est plus en mémoire.
static VAULT: Mutex<Option<Vault>> = Mutex::new(None);
/// Mots de passe ouverts, de la même façon.
static BOOK: Mutex<Option<Book>> = Mutex::new(None);

type Res<T> = Result<T, String>;

fn core() -> Res<&'static Core> {
    CORE.get().ok_or_else(|| "noyau non démarré".into())
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn text(env: &mut JNIEnv, s: &JString) -> Res<String> {
    env.get_string(s).map(Into::into).map_err(err)
}

fn reply<T: Serialize>(mut env: JNIEnv, f: impl FnOnce(&mut JNIEnv) -> Res<T>) -> jstring {
    let r = catch_unwind(AssertUnwindSafe(|| f(&mut env).and_then(|v| serde_json::to_string(&v).map_err(err))))
        .unwrap_or_else(|_| Err("erreur interne du noyau".into()));
    let s = r.unwrap_or_else(|e| serde_json::json!({ "erreur": e }).to_string());
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

macro_rules! export {
    ($name:ident ( $env:ident $(, $arg:ident : $ty:ty)* ) $body:block) => {
        #[no_mangle]
        pub extern "system" fn $name<'l>(env: JNIEnv<'l>, _: JClass<'l> $(, $arg: $ty)*) -> jstring {
            reply(env, |$env| $body)
        }
    };
}

export!(Java_com_umutumlab_nguba_Noyau_demarrer(env, dir: JString<'l>) {
    let dir = text(env, &dir)?;
    if CORE.get().is_none() {
        let c = Core::open(Path::new(&dir)).map_err(err)?;
        let _ = CORE.set(c);
    }
    Ok(core()?.status())
});

export!(Java_com_umutumlab_nguba_Noyau_analyserApplication(env, paths: JString<'l>, ctx: JString<'l>) {
    let paths: Vec<PathBuf> = serde_json::from_str(&text(env, &paths)?).map_err(err)?;
    let ctx: Context = serde_json::from_str(&text(env, &ctx)?).map_err(err)?;
    core()?.analyze_app(&paths, &ctx).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_analyserFichier(env, path: JString<'l>) {
    let p = text(env, &path)?;
    core()?.scan_file(Path::new(&p)).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_analyserDossiers(env, roots: JString<'l>, threads: jint) {
    let roots: Vec<PathBuf> = serde_json::from_str(&text(env, &roots)?).map_err(err)?;
    Ok(core()?.scan_folders(&roots, threads.max(1) as usize))
});

export!(Java_com_umutumlab_nguba_Noyau_analyserApk(env, path: JString<'l>, label: JString<'l>) {
    let (p, l) = (text(env, &path)?, text(env, &label)?);
    core()?.check_apk(Path::new(&p), &l).map_err(err)
});

// Version plus récente de l'application, ou `null`.
export!(Java_com_umutumlab_nguba_Noyau_nouvelleVersion(env, bytes: JByteArray<'l>, sig: JString<'l>) {
    let b = env.convert_byte_array(&bytes).map_err(err)?;
    let s = text(env, &sig)?;
    release::newer(&b, &s, env!("CARGO_PKG_VERSION")).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_bilan(env, facts: JString<'l>) {
    let f: device::Facts = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    Ok(device::assess(&f))
});

export!(Java_com_umutumlab_nguba_Noyau_comportement(env, kind: JString<'l>, facts: JString<'l>) {
    let f = text(env, &facts)?;
    match text(env, &kind)?.as_str() {
        "acces" => Ok(Some(behavior::access(&serde_json::from_str(&f).map_err(err)?))),
        "droits" => Ok(behavior::rights(&serde_json::from_str(&f).map_err(err)?)),
        "envoi" => Ok(behavior::upload(&serde_json::from_str(&f).map_err(err)?)),
        "contact" => Ok(behavior::contact(&serde_json::from_str(&f).map_err(err)?)),
        k => Err(format!("comportement inconnu : {k}")),
    }
});

// Contrôle de notre propre APK.
export!(Java_com_umutumlab_nguba_Noyau_controle(env, facts: JString<'l>) {
    let f: own::Facts = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    own::check(&f).map_err(err)
});

// Parmi des applications, celles d'une banque ou d'un portefeuille.
export!(Java_com_umutumlab_nguba_Noyau_banques(env, apps: JString<'l>) {
    let l: Vec<behavior::Actor> = serde_json::from_str(&text(env, &apps)?).map_err(err)?;
    Ok(l.iter().filter(|a| bank::is_bank(&a.package, &a.label)).map(|a| a.package.clone()).collect::<Vec<_>>())
});

// Applications douteuses qui peuvent recouvrir l'écran ou le lire.
export!(Java_com_umutumlab_nguba_Noyau_guetteurs(env, holders: JString<'l>) {
    let l: Vec<guard::Holder> = serde_json::from_str(&text(env, &holders)?).map_err(err)?;
    Ok(bank::watchers(&l))
});

export!(Java_com_umutumlab_nguba_Noyau_banqueOuverte(env, bank: JString<'l>, watchers: JString<'l>) {
    let b = text(env, &bank)?;
    let l: Vec<bank::Watcher> = serde_json::from_str(&text(env, &watchers)?).map_err(err)?;
    Ok(bank::opened(&b, &l))
});

export!(Java_com_umutumlab_nguba_Noyau_ecoute(env, facts: JString<'l>) {
    let f: wiretap::Facts = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    Ok(wiretap::assess(&f))
});

export!(Java_com_umutumlab_nguba_Noyau_liaison(env, facts: JString<'l>) {
    let l: network::Link = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    Ok(network::link(&l))
});

export!(Java_com_umutumlab_nguba_Noyau_dnsLire(env, packet: JByteArray<'l>) {
    let p = env.convert_byte_array(&packet).map_err(err)?;
    Ok(core()?.dns_query(&p))
});

/// Paquet à renvoyer dans le tunnel, ou `null`.
fn packet<'l>(env: JNIEnv<'l>, p: &JByteArray<'l>, f: impl FnOnce(&JNIEnv<'l>, &[u8]) -> Option<Vec<u8>>) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| {
        let r = f(&env, &env.convert_byte_array(p).ok()?)?;
        Some(env.byte_array_from_slice(&r).ok()?.into_raw())
    }))
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

/// Question bloquée (`code` 3) ou sans réponse (2).
#[no_mangle]
pub extern "system" fn Java_com_umutumlab_nguba_Noyau_dnsRefuser<'l>(env: JNIEnv<'l>, _: JClass<'l>, p: JByteArray<'l>, code: jint) -> jbyteArray {
    packet(env, &p, |_, b| network::refuse(b, code as u8 & 15))
}

#[no_mangle]
pub extern "system" fn Java_com_umutumlab_nguba_Noyau_dnsRepondre<'l>(env: JNIEnv<'l>, _: JClass<'l>, p: JByteArray<'l>, reply: JByteArray<'l>) -> jbyteArray {
    packet(env, &p, |e, b| network::answer(b, &e.convert_byte_array(&reply).ok()?))
}

#[no_mangle]
pub extern "system" fn Java_com_umutumlab_nguba_Noyau_tcpRefuser<'l>(env: JNIEnv<'l>, _: JClass<'l>, p: JByteArray<'l>) -> jbyteArray {
    packet(env, &p, |_, b| network::reset(b))
}

export!(Java_com_umutumlab_nguba_Noyau_installerRegles(env, bytes: JByteArray<'l>, sig: JString<'l>) {
    let b = env.convert_byte_array(&bytes).map_err(err)?;
    let s = text(env, &sig)?;
    core()?.install_rules(&b, &s).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_installerIndicateurs(env, bytes: JByteArray<'l>, sig: JString<'l>) {
    let b = env.convert_byte_array(&bytes).map_err(err)?;
    let s = text(env, &sig)?;
    core()?.install_indicators(&b, &s).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_installerSites(env, bytes: JByteArray<'l>, sig: JString<'l>) {
    let b = env.convert_byte_array(&bytes).map_err(err)?;
    let s = text(env, &sig)?;
    core()?.install_sites(&b, &s).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_message(env, message: JString<'l>) {
    let t = text(env, &message)?;
    Ok(core()?.check_message(&t))
});

// Appels et ordres par SMS : ne dépendent pas des signatures, donc prêts avant elles.
export!(Java_com_umutumlab_nguba_Noyau_appel(env, call: JString<'l>) {
    let c: calls::Call = serde_json::from_str(&text(env, &call)?).map_err(err)?;
    Ok(calls::decide(&c))
});

export!(Java_com_umutumlab_nguba_Noyau_ordre(env, message: JString<'l>, secret: JString<'l>) {
    let (t, s) = (text(env, &message)?, zeroize::Zeroizing::new(text(env, &secret)?));
    Ok(sms::order(&t, &s))
});

export!(Java_com_umutumlab_nguba_Noyau_bonSecret(env, secret: JString<'l>) {
    let s = text(env, &secret)?;
    Ok(sms::good_secret(&s))
});

// Avis sur un SMS, ou `null` s'il ne mérite pas d'alerte.
export!(Java_com_umutumlab_nguba_Noyau_smsSuspect(env, message: JString<'l>) {
    let t = text(env, &message)?;
    let r = core()?.check_message(&t);
    Ok(sms::alert(&r).then_some(r))
});

export!(Java_com_umutumlab_nguba_Noyau_comptes(env, facts: JString<'l>) {
    let l: Vec<guard::Holder> = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    Ok(guard::assess(&l))
});

export!(Java_com_umutumlab_nguba_Noyau_qrLire(env, luma: JByteArray<'l>, width: jint, height: jint, stride: jint) {
    let b = env.convert_byte_array(&luma).map_err(err)?;
    let n = |v: jint| usize::try_from(v).map_err(err);
    Ok(qr::read(&b, n(width)?, n(height)?, n(stride)?))
});

export!(Java_com_umutumlab_nguba_Noyau_qrVerifier(env, content: JString<'l>) {
    let t = text(env, &content)?;
    Ok(core()?.check_qr(&t))
});

fn vault<T>(f: impl FnOnce(&Vault) -> std::io::Result<T>) -> Res<T> {
    f(VAULT.lock().map_err(err)?.as_ref().ok_or("Le coffre est fermé")?).map_err(err)
}

export!(Java_com_umutumlab_nguba_Noyau_coffreExiste(env, dir: JString<'l>) {
    Ok(crate::vault::exists(Path::new(&text(env, &dir)?)))
});

export!(Java_com_umutumlab_nguba_Noyau_coffreOuvrir(env, dir: JString<'l>, password: JString<'l>, create: jboolean) {
    let (d, p) = (text(env, &dir)?, zeroize::Zeroizing::new(text(env, &password)?));
    let v = if create != 0 { Vault::create(Path::new(&d), &p) } else { Vault::open(Path::new(&d), &p) }.map_err(err)?;
    *VAULT.lock().map_err(err)? = Some(v);
    Ok(true)
});

export!(Java_com_umutumlab_nguba_Noyau_coffreFermer(_env) {
    *VAULT.lock().map_err(err)? = None;
    Ok(true)
});

export!(Java_com_umutumlab_nguba_Noyau_coffreListe(_env) { vault(|v| v.list()) });

export!(Java_com_umutumlab_nguba_Noyau_coffreAjouter(env, path: JString<'l>, name: JString<'l>, mime: JString<'l>, date: jlong, group: JString<'l>) {
    let (p, n, m, g) = (text(env, &path)?, text(env, &name)?, text(env, &mime)?, text(env, &group)?);
    vault(|v| v.add(Path::new(&p), &n, &m, date.max(0) as u64, Some(g.as_str()).filter(|g| !g.is_empty())))
});

export!(Java_com_umutumlab_nguba_Noyau_coffreExtraire(env, id: JString<'l>, target: JString<'l>) {
    let (i, t) = (text(env, &id)?, text(env, &target)?);
    vault(|v| v.extract(&i, Path::new(&t)))
});

export!(Java_com_umutumlab_nguba_Noyau_coffreSupprimer(env, id: JString<'l>) {
    let i = text(env, &id)?;
    vault(|v| v.delete(&i))
});

fn book<T>(f: impl FnOnce(&mut Book) -> std::io::Result<T>) -> Res<T> {
    f(BOOK.lock().map_err(err)?.as_mut().ok_or("Les mots de passe sont fermés")?).map_err(err)
}

/// Texte secret : effacé de la mémoire après usage.
fn hidden(env: &mut JNIEnv, s: &JString) -> Res<zeroize::Zeroizing<String>> {
    text(env, s).map(zeroize::Zeroizing::new)
}

export!(Java_com_umutumlab_nguba_Noyau_motsExiste(env, path: JString<'l>) {
    Ok(passwords::exists(Path::new(&text(env, &path)?)))
});

export!(Java_com_umutumlab_nguba_Noyau_motsOuvrir(env, path: JString<'l>, password: JString<'l>, create: jboolean) {
    let (f, p) = (text(env, &path)?, hidden(env, &password)?);
    let b = if create != 0 { Book::create(Path::new(&f), &p) } else { Book::open(Path::new(&f), &p) }.map_err(err)?;
    *BOOK.lock().map_err(err)? = Some(b);
    Ok(true)
});

export!(Java_com_umutumlab_nguba_Noyau_motsOuvrirCle(env, path: JString<'l>, key: JString<'l>) {
    let (f, k) = (text(env, &path)?, hidden(env, &key)?);
    *BOOK.lock().map_err(err)? = Some(Book::open_key(Path::new(&f), &k).map_err(err)?);
    Ok(true)
});

export!(Java_com_umutumlab_nguba_Noyau_motsCle(_env) { book(|b| Ok(b.key().to_string())) });

export!(Java_com_umutumlab_nguba_Noyau_motsFermer(_env) {
    *BOOK.lock().map_err(err)? = None;
    Ok(true)
});

export!(Java_com_umutumlab_nguba_Noyau_motsListe(_env) { book(|b| Ok(b.list())) });

export!(Java_com_umutumlab_nguba_Noyau_motsPour(env, target: JString<'l>) {
    let t: Target = serde_json::from_str(&text(env, &target)?).map_err(err)?;
    book(|b| Ok(b.matching(&t)))
});

export!(Java_com_umutumlab_nguba_Noyau_motsLire(env, id: JString<'l>) {
    let i = text(env, &id)?;
    book(|b| b.get(&i).cloned())
});

export!(Java_com_umutumlab_nguba_Noyau_motsEcrire(env, entry: JString<'l>, date: jlong) {
    let e = serde_json::from_str(&hidden(env, &entry)?).map_err(err)?;
    book(|b| b.put(e, date.max(0) as u64))
});

export!(Java_com_umutumlab_nguba_Noyau_motsLier(env, id: JString<'l>, app: JString<'l>, date: jlong) {
    let i = text(env, &id)?;
    let a = serde_json::from_str(&text(env, &app)?).map_err(err)?;
    book(|b| b.link(&i, a, date.max(0) as u64))
});

export!(Java_com_umutumlab_nguba_Noyau_motsSupprimer(env, id: JString<'l>, date: jlong) {
    let i = text(env, &id)?;
    book(|b| b.delete(&i, date.max(0) as u64))
});

export!(Java_com_umutumlab_nguba_Noyau_motsChanger(env, old: JString<'l>, new: JString<'l>) {
    let (o, n) = (hidden(env, &old)?, hidden(env, &new)?);
    book(|b| b.change_password(&o, &n))
});

export!(Java_com_umutumlab_nguba_Noyau_motsFusionner(env, path: JString<'l>) {
    let p = text(env, &path)?;
    book(|b| b.merge(Path::new(&p)))
});

export!(Java_com_umutumlab_nguba_Noyau_motsSolidite(env, password: JString<'l>, about: JString<'l>) {
    let (p, a) = (hidden(env, &password)?, text(env, &about)?);
    Ok(passwords::strength(&p, &[&a]))
});

export!(Java_com_umutumlab_nguba_Noyau_motsGenerer(_env, length: jint, symbols: jboolean) {
    Ok(passwords::generate(length.max(0) as usize, symbols != 0))
});

export!(Java_com_umutumlab_nguba_Noyau_journalAnonyme(env, titles: JString<'l>) {
    let l: Vec<String> = serde_json::from_str(&text(env, &titles)?).map_err(err)?;
    Ok(l.iter().map(|t| journal::anonymize(t)).collect::<Vec<_>>())
});

export!(Java_com_umutumlab_nguba_Noyau_quarantaineAjouter(env, path: JString<'l>, reason: JString<'l>) {
    let (p, r) = (text(env, &path)?, text(env, &reason)?);
    core()?.quarantine_add(Path::new(&p), &r).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_quarantaineListe(_env) { core()?.quarantine_list().map_err(err) });

export!(Java_com_umutumlab_nguba_Noyau_quarantaineRestaurer(env, id: JString<'l>) {
    let id = text(env, &id)?;
    core()?.quarantine_restore(&id).map_err(err)
});

export!(Java_com_umutumlab_nguba_Noyau_quarantaineSupprimer(env, id: JString<'l>) {
    let id = text(env, &id)?;
    core()?.quarantine_delete(&id).map_err(err)
});

#[no_mangle]
pub extern "system" fn Java_com_umutumlab_nguba_Noyau_avancement(_: JNIEnv, _: JClass) -> jint {
    CORE.get().map_or(0, |c| c.progress() as jint)
}

#[no_mangle]
pub extern "system" fn Java_com_umutumlab_nguba_Noyau_annuler(_: JNIEnv, _: JClass) {
    if let Some(c) = CORE.get() {
        c.cancel();
    }
}

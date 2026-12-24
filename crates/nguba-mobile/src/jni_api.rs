//! Pont JNI : `com.umutumlab.nguba.Noyau`. Tout passe en JSON ; une erreur ou
//! une panique Rust devient `{"erreur": "..."}`, jamais un plantage.

use crate::{app::Context, behavior, device, guard, network, wiretap, Core};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint, jstring};
use jni::JNIEnv;
use serde::Serialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static CORE: OnceLock<Core> = OnceLock::new();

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

export!(Java_com_umutumlab_nguba_Noyau_analyserDossiers(env, roots: JString<'l>) {
    let roots: Vec<PathBuf> = serde_json::from_str(&text(env, &roots)?).map_err(err)?;
    Ok(core()?.scan_folders(&roots))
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

export!(Java_com_umutumlab_nguba_Noyau_comptes(env, facts: JString<'l>) {
    let l: Vec<guard::Holder> = serde_json::from_str(&text(env, &facts)?).map_err(err)?;
    Ok(guard::assess(&l))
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

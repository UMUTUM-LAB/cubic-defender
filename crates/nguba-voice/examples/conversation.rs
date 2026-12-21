//! Essai de l'assistant sans micro :
//! `cargo run -p nguba-voice --example conversation -- faits.json "question" "@proprietaire:détails" "@invite:désactive la protection" …`
//! faits.json : un objet [`nguba_voice::Facts`] (vide : faits vides). Préfixes : `@proprietaire:` voix
//! reconnue du propriétaire, `@invite:` autre voix ; sans préfixe, texte tapé. Affiche les réponses en JSON.

use nguba_voice::session::Caller;
use nguba_voice::{Facts, Session, Source};

fn main() {
    let mut args = std::env::args().skip(1);
    let facts: Facts = args.next().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut s = Session::new();
    s.owner_name = Some("Éric".into());
    let replies: Vec<_> = args
        .enumerate()
        .map(|(i, q)| {
            let now = i as u64 * 1000;
            if let Some(t) = q.strip_prefix("@proprietaire:") {
                s.handle_as(t, Source::Microphone, Caller::Owner, now, &facts)
            } else if let Some(t) = q.strip_prefix("@invite:") {
                s.handle_as(t, Source::Microphone, Caller::Guest, now, &facts)
            } else {
                s.handle(&q, Source::Typed, now, &facts)
            }
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&replies).unwrap());
}

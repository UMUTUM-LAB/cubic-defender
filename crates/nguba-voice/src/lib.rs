//! Assistant vocal de NGUBA, façon « Jarvis », entièrement hors ligne.
//!
//! - [`intent`] : mot d'éveil « Nguba » et compréhension des commandes en français ;
//! - [`session`] : conversation (écoute, confirmation des actions sensibles, réponses) ;
//! - [`explain`] : alertes racontées en langage simple ;
//! - [`vad`] : découpage du son du micro en phrases (détection de voix) ;
//! - [`model`] : modèle de transcription (téléchargé une fois, vérifié par SHA-256) ;
//! - `stt` (option `whisper`) : transcription locale avec whisper.cpp ;
//! - [`owner`] : profil vocal du propriétaire (super admin) ;
//! - `speaker` (option `speaker`) : empreinte vocale (WeSpeaker via tract) ;
//! - `listen` (Windows) : capture du micro.
//!
//! Aucune donnée audio ne quitte l'ordinateur ; le son n'est jamais enregistré
//! sur le disque.

pub mod explain;
pub mod intent;
pub mod model;
pub mod owner;
pub mod session;
pub mod vad;

#[cfg(feature = "whisper")]
pub mod stt;

#[cfg(feature = "speaker")]
pub mod speaker;

#[cfg(all(windows, feature = "whisper", feature = "speaker"))]
pub mod listen;

pub use intent::{parse, strip_wake, Intent};
pub use session::{Facts, FindingFacts, Reply, Session, Source, UiAction};

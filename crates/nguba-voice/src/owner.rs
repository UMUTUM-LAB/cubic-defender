//! Profil vocal du propriétaire (« super admin » de l'assistant) : format,
//! comparaison des empreintes, lecture et écriture du fichier protégé.
//!
//! Le fichier est dans `%ProgramData%\Nguba`, où seuls les administrateurs et
//! le système peuvent écrire : il est créé par `nguba voix-proprietaire definir`
//! lancé en administrateur (fenêtre d'autorisation de Windows). Aucune commande
//! ne le supprime ; la désinstallation le conserve. Seul un nouvel
//! enregistrement, lui aussi en administrateur, peut le remplacer.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE: &str = "voix-proprietaire.json";
/// Taille d'une empreinte WeSpeaker ResNet34.
pub const DIM: usize = 256;
/// Ressemblance minimale pour reconnaître le propriétaire.
pub const THRESHOLD: f32 = 0.55;
/// En dessous de cette durée, l'empreinte n'est pas fiable : locuteur « inconnu ».
pub const MIN_SECONDS: f32 = 1.0;
/// Phrases lues à l'enrôlement.
pub const ENROLL_PHRASES: &[&str] = &[
    "Nguba, état de la protection.",
    "Nguba, lance une analyse rapide de mon ordinateur.",
    "Nguba, explique-moi la dernière alerte en détail.",
    "Je suis le propriétaire de cet ordinateur et je parle à mon assistant.",
    "Nguba, qui est connecté à Internet en ce moment ?",
    "Le soleil se lève sur le fleuve Wouri et la ville s'éveille doucement.",
    "Nguba, mets à jour les signatures et dis-moi quand c'est fini.",
    "Un, deux, trois, quatre, cinq, six, sept, huit, neuf, dix.",
];


/// Empreinte vocale enregistrée du propriétaire (super admin de l'assistant).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerProfile {
    pub name: String,
    pub embedding: Vec<f32>,
    pub created: u64,
    /// Nombre de phrases utilisées.
    pub phrases: usize,
    /// Ressemblance moyenne des phrases d'enrôlement à l'empreinte (qualité).
    pub quality: f32,
}

/// Qui parle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Speaker {
    /// Le propriétaire (super admin).
    Owner,
    /// Une autre voix.
    Other,
    /// Phrase trop courte ou pas de profil : on ne sait pas.
    Unknown,
}

pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

impl OwnerProfile {
    /// Vérifie qu'un profil lu ou reçu est plausible.
    pub fn validate(&self) -> Result<(), String> {
        if self.embedding.len() != DIM || self.embedding.iter().any(|x| !x.is_finite()) {
            return Err("empreinte vocale invalide".into());
        }
        let n: f32 = self.embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
        if !(0.9..=1.1).contains(&n) {
            return Err("empreinte vocale non normalisée".into());
        }
        if self.name.chars().count() > 40 || self.name.chars().any(char::is_control) {
            return Err("nom invalide".into());
        }
        Ok(())
    }

    /// Forme transmissible en argument de ligne de commande (hexadécimal du JSON).
    pub fn encode(&self) -> String {
        hex::encode(serde_json::to_vec(self).unwrap_or_default())
    }

    pub fn decode(s: &str) -> Result<Self, String> {
        let b = hex::decode(s.trim()).map_err(|_| "profil vocal illisible".to_string())?;
        let p: OwnerProfile = serde_json::from_slice(&b).map_err(|_| "profil vocal illisible".to_string())?;
        p.validate()?;
        Ok(p)
    }
}

/// Profil enregistré, s'il existe et est valide.
pub fn load(data_dir: &Path) -> Option<OwnerProfile> {
    let p: OwnerProfile = serde_json::from_slice(&std::fs::read(path(data_dir)).ok()?).ok()?;
    p.validate().ok().map(|_| p)
}

pub fn normalize(mut v: Vec<f32>) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    }
    v
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na * nb)
    }
}

/// Construit le profil à partir des empreintes des phrases d'enrôlement.
pub fn enroll(name: &str, embeddings: &[Vec<f32>], now: u64) -> Result<OwnerProfile, String> {
    if embeddings.len() < 4 {
        return Err("Il faut au moins 4 phrases lues pour reconnaître votre voix.".into());
    }
    let dim = embeddings[0].len();
    let mut mean = vec![0f32; dim];
    for e in embeddings {
        if e.len() != dim {
            return Err("empreintes incohérentes".into());
        }
        mean.iter_mut().zip(e).for_each(|(m, x)| *m += x);
    }
    let mean = normalize(mean);
    let sims: Vec<f32> = embeddings.iter().map(|e| cosine(&mean, e)).collect();
    let quality = sims.iter().sum::<f32>() / sims.len() as f32;
    if quality < 0.6 {
        return Err("Les phrases ne se ressemblent pas assez (bruit, plusieurs personnes ?). Recommencez dans un endroit calme.".into());
    }
    Ok(OwnerProfile { name: name.trim().chars().take(40).collect(), embedding: mean, created: now, phrases: embeddings.len(), quality })
}

/// Qui a parlé ? `seconds` : durée de la phrase.
pub fn identify(profile: Option<&OwnerProfile>, embedding: Option<&[f32]>, seconds: f32) -> (Speaker, f32) {
    match (profile, embedding) {
        (Some(p), Some(e)) if seconds >= MIN_SECONDS => {
            let s = cosine(&p.embedding, e);
            (if s >= THRESHOLD { Speaker::Owner } else { Speaker::Other }, s)
        }
        _ => (Speaker::Unknown, 0.0),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosinus() {
        assert!((cosine(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-6);
        assert!(cosine(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);
        assert_eq!(cosine(&[1.0], &[1.0, 2.0]), 0.0);
    }

    #[test]
    fn enrolement_et_identification() {
        let base = normalize(vec![1.0, 0.2, 0.1, 0.0]);
        let near = |d: f32| normalize(vec![1.0, 0.2 + d, 0.1, d]);
        let p = enroll(" Éric ", &[near(0.0), near(0.05), near(-0.05), near(0.02)], 5).unwrap();
        assert_eq!(p.name, "Éric");
        assert!(p.quality > 0.99);
        assert_eq!(identify(Some(&p), Some(&base), 2.0).0, Speaker::Owner);
        assert_eq!(identify(Some(&p), Some(&normalize(vec![0.0, 0.0, 1.0, 0.3])), 2.0).0, Speaker::Other);
        assert_eq!(identify(Some(&p), Some(&base), 0.5).0, Speaker::Unknown, "trop court");
        assert_eq!(identify(None, Some(&base), 3.0).0, Speaker::Unknown);
        assert!(enroll("x", &vec![near(0.0); 3], 0).is_err(), "pas assez de phrases");
        let mixed = [normalize(vec![1.0, 0.0, 0.0, 0.0]), normalize(vec![0.0, 1.0, 0.0, 0.0]), normalize(vec![0.0, 0.0, 1.0, 0.0]), normalize(vec![0.0, 0.0, 0.0, 1.0])];
        assert!(enroll("x", &mixed, 0).is_err(), "voix différentes refusées");
    }

    #[test]
    fn fichier_et_transmission() {
        let mut e = vec![0f32; DIM];
        e[0] = 1.0;
        let p = OwnerProfile { name: "Éric".into(), embedding: e, created: 1, phrases: 8, quality: 0.8 };
        let back = OwnerProfile::decode(&p.encode()).unwrap();
        assert_eq!(back.name, "Éric");
        assert!(OwnerProfile::decode("zz").is_err());
        let mut bad = p.clone();
        bad.embedding[1] = f32::NAN;
        assert!(OwnerProfile::decode(&bad.encode()).is_err());
        let mut bad = p.clone();
        bad.embedding = vec![0.5; 10];
        assert!(bad.validate().is_err());
        let d = tempfile::tempdir().unwrap();
        assert!(load(d.path()).is_none());
        std::fs::write(path(d.path()), serde_json::to_vec(&p).unwrap()).unwrap();
        assert_eq!(load(d.path()).unwrap().phrases, 8);
    }
}

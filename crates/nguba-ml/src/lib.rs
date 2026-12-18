//! Détection par apprentissage automatique (« IA ») pour NGUBA.
//!
//! Un modèle d'arbres de décision boostés (LightGBM) estime la probabilité
//! qu'un exécutable Windows soit malveillant, à partir d'environ 2 500
//! caractéristiques statiques (répartition des octets, chaînes, en-têtes,
//! sections, fonctions importées...). Le modèle est entraîné hors ligne sur
//! les caractéristiques publiées du jeu de données EMBER2024 (licence
//! Apache 2.0, aucun exécutable téléchargé), puis intégré au programme :
//! l'analyse se fait entièrement sur la machine, sans connexion.
//!
//! - [`raw`] : caractéristiques brutes (format JSON d'EMBER2024) ;
//! - [`pe`] : lecture du format PE fidèle à `pefile` ;
//! - [`vector`] : vecteur de nombres commun à l'entraînement et à l'analyse ;
//! - [`gbdt`] : évaluation du modèle.

pub mod ember18;
pub mod gbdt;
mod lief_ord;
pub mod ordlookup;
pub mod pe;
pub mod raw;
pub mod vector;

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::OnceLock;

/// Seuils et mesures du modèle intégré.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelMeta {
    /// Jeu de caractéristiques attendu : `ember2024` (vecteur [`vector`],
    /// valeur par défaut) ou `ember2018` (vecteur EMBER v2 de [`ember18`],
    /// celui de SOREL-20M).
    #[serde(default = "default_features")]
    pub features: String,
    /// Nom court affiché (« EMBER2024 », « SOREL-20M »).
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub layout_version: u32,
    /// Probabilité à partir de laquelle le fichier est jugé très suspect.
    pub threshold_high: f64,
    /// Probabilité à partir de laquelle le fichier est jugé suspect.
    pub threshold_medium: f64,
    #[serde(default)]
    pub description: String,
    /// Mesures sur les données de test (taux de détection, faux positifs).
    #[serde(default)]
    pub metrics: serde_json::Value,
}

fn default_features() -> String {
    "ember2024".into()
}

pub struct Model {
    pub gbdt: gbdt::Gbdt,
    pub meta: ModelMeta,
}

static MODEL_GZ: &[u8] = include_bytes!("../model/model.txt.gz");
static META: &str = include_str!("../model/meta.json");
/// Modèle entraîné sur SOREL-20M (Sophos-ReversingLabs), utilisé avec
/// l'autorisation écrite de Sophos Limited.
static SOREL_GZ: &[u8] = include_bytes!("../model/sorel.txt.gz");
static SOREL_META: &str = include_str!("../model/sorel-meta.json");

fn load_gz(gz: &[u8], meta: &str) -> Option<Model> {
    if gz.is_empty() {
        return None;
    }
    let mut text = String::new();
    flate2::read::GzDecoder::new(gz).read_to_string(&mut text).ok()?;
    Model::load(&text, meta).ok()
}

impl Model {
    pub fn load(model_text: &str, meta_json: &str) -> Result<Model, String> {
        let meta: ModelMeta = serde_json::from_str(meta_json).map_err(|e| e.to_string())?;
        let dim = match meta.features.as_str() {
            "ember2024" => {
                if meta.layout_version != vector::LAYOUT_VERSION {
                    return Err(format!("modèle prévu pour la disposition {} (attendu {})", meta.layout_version, vector::LAYOUT_VERSION));
                }
                vector::DIM
            }
            "ember2018" => ember18::DIM,
            f => return Err(format!("jeu de caractéristiques inconnu : {f}")),
        };
        let gbdt = gbdt::Gbdt::parse(model_text)?;
        if gbdt.max_feature_idx + 1 > dim {
            return Err("modèle incompatible avec le vecteur".into());
        }
        Ok(Model { gbdt, meta })
    }

    /// Modèle intégré au programme (`None` s'il n'y en a pas ou s'il est
    /// incompatible : l'analyse continue alors sans lui).
    pub fn embedded() -> Option<&'static Model> {
        static M: OnceLock<Option<Model>> = OnceLock::new();
        M.get_or_init(|| load_gz(MODEL_GZ, META)).as_ref()
    }

    /// Second modèle intégré, entraîné sur SOREL-20M (programmes de 2017 à
    /// 2019, complète EMBER2024 qui couvre 2023-2024).
    pub fn embedded_sorel() -> Option<&'static Model> {
        static M: OnceLock<Option<Model>> = OnceLock::new();
        M.get_or_init(|| load_gz(SOREL_GZ, SOREL_META)).as_ref()
    }

    /// Tous les modèles intégrés utilisables.
    pub fn embedded_all() -> Vec<&'static Model> {
        [Model::embedded(), Model::embedded_sorel()].into_iter().flatten().collect()
    }

    /// Probabilité (0 à 1) qu'un exécutable PE soit malveillant ; `None`
    /// si le contenu n'est pas un PE lisible.
    pub fn score_bytes(&self, data: &[u8]) -> Option<f64> {
        if self.meta.features == "ember2018" {
            // Mêmes fichiers que pour EMBER2024 : seulement les PE lisibles.
            pe::Pe::parse(data).ok()?;
            return Some(self.gbdt.predict(&ember18::vector(data)));
        }
        let raw = raw::RawFeatures::from_bytes(data)?;
        if !raw.is_pe() {
            return None;
        }
        Some(self.gbdt.predict(&vector::vectorize(&raw)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Petit modèle LightGBM écrit à la main : un arbre, une séparation.
    const TINY: &str = "tree\nversion=v4\nnum_class=1\nnum_tree_per_iteration=1\nlabel_index=0\nmax_feature_idx=3\nobjective=binary sigmoid:1\n\nTree=0\nnum_leaves=2\nnum_cat=0\nsplit_feature=2\nsplit_gain=1\nthreshold=0.5\ndecision_type=2\nleft_child=-1\nright_child=-2\nleaf_value=-2 3\nleaf_weight=1 1\nleaf_count=1 1\ninternal_value=0\ninternal_weight=0\ninternal_count=2\nis_linear=0\nshrinkage=1\n\n\nend of trees\n";

    #[test]
    fn gbdt_tiny() {
        let g = gbdt::Gbdt::parse(TINY).unwrap();
        assert_eq!(g.num_trees(), 1);
        assert!((g.raw(&[0.0, 0.0, 0.4, 0.0]) + 2.0).abs() < 1e-12);
        assert!((g.raw(&[0.0, 0.0, 0.6, 0.0]) - 3.0).abs() < 1e-12);
        assert!((g.predict(&[0.0, 0.0, 0.6, 0.0]) - 1.0 / (1.0 + (-3f64).exp())).abs() < 1e-12);
    }

    #[test]
    fn gbdt_refuse_categoriel() {
        let t = TINY.replace("decision_type=2", "decision_type=1");
        assert!(gbdt::Gbdt::parse(&t).is_err());
    }

    #[test]
    fn vecteur_dimension_et_non_pe() {
        let r = raw::RawFeatures::from_bytes(b"Bonjour, ceci n'est pas un programme. http://exemple.org/").unwrap();
        assert!(!r.is_pe());
        let v = vector::vectorize(&r);
        assert_eq!(v.len(), vector::DIM);
        assert!(raw::RawFeatures::from_bytes(b"").is_none());
    }

    #[test]
    fn json_ember_et_calcul_direct_concordent() {
        // Une ligne au format EMBER2024 : seuls les champs utiles sont lus,
        // les autres (étiquettes, capacités...) sont ignorés.
        let line = r#"{"sha256":"x","label":1,"general":{"size":3,"entropy":1.584962500721156,"is_pe":0,"start_bytes":[1,2,3,0]},"histogram":[0,1,1,1],"byteentropy":[3],"strings":{"numstrings":0,"avlength":0,"printabledist":[],"printables":0,"entropy":0,"string_counts":{}},"header":{},"section":{},"imports":{},"exports":[],"datadirectories":[],"richheader":[],"authenticode":{},"pefilewarnings":[],"caps":[]}"#;
        let r: raw::RawFeatures = serde_json::from_str(line).unwrap();
        assert!(!r.is_pe());
        let direct = raw::RawFeatures::from_bytes(&[1, 2, 3]).unwrap();
        let (a, b) = (vector::vectorize(&r), vector::vectorize(&direct));
        assert_eq!(a[..6], b[..6]);
    }

    #[test]
    fn regex_comme_python() {
        // « 9+/ » : le « + » est un quantificateur, comme dans EMBER.
        let r = raw::RawFeatures::from_bytes(b"\0\0ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789999/\0\0see http://a.b/c and HKCU\\x\0").unwrap();
        assert_eq!(r.strings.string_counts.get("base64string"), Some(&1.0));
        assert_eq!(r.strings.string_counts.get("url"), Some(&1.0));
        assert_eq!(r.strings.string_counts.get("registry_key"), Some(&1.0));
    }

    #[test]
    fn modele_sorel_integre_charge() {
        let m = Model::embedded_sorel().expect("modèle SOREL intégré");
        assert_eq!(m.meta.features, "ember2018");
        assert_eq!(m.meta.name, "SOREL-20M");
        assert!(m.gbdt.num_trees() > 100);
        assert!(m.meta.threshold_high >= m.meta.threshold_medium);
        assert!(m.score_bytes(b"pas un programme").is_none());
        assert_eq!(Model::embedded_all().len(), 2);
    }

    #[test]
    fn modele_integre_charge() {
        if let Some(m) = Model::embedded() {
            assert!(m.gbdt.num_trees() > 10);
            assert!(m.meta.threshold_high >= m.meta.threshold_medium);
            assert!(m.score_bytes(b"pas un programme").is_none());
        }
    }
}

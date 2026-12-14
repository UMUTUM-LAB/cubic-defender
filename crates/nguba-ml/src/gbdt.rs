//! Évaluation d'un modèle LightGBM (arbres de décision boostés), lu depuis
//! son format texte. Aucune dépendance native : quelques centaines d'arbres
//! parcourus en Rust, de l'ordre de la dizaine de microsecondes par fichier.

#[derive(Debug, Clone)]
struct Tree {
    split_feature: Vec<u32>,
    threshold: Vec<f64>,
    decision_type: Vec<u8>,
    left: Vec<i32>,
    right: Vec<i32>,
    leaf_value: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct Gbdt {
    trees: Vec<Tree>,
    sigmoid: f64,
    pub max_feature_idx: usize,
}

fn parse_list<T: std::str::FromStr>(v: &str) -> Result<Vec<T>, String> {
    v.split_whitespace().map(|x| x.parse::<T>().map_err(|_| format!("valeur illisible : {x}"))).collect()
}

impl Gbdt {
    pub fn parse(text: &str) -> Result<Gbdt, String> {
        let mut trees = Vec::new();
        let mut sigmoid = 1.0;
        let mut max_feature_idx = 0usize;
        let mut cur: Option<std::collections::HashMap<&str, &str>> = None;
        let finish = |m: std::collections::HashMap<&str, &str>, trees: &mut Vec<Tree>| -> Result<(), String> {
            let get = |k: &str| m.get(k).copied().unwrap_or("");
            let num_leaves: usize = get("num_leaves").trim().parse().map_err(|_| "num_leaves".to_string())?;
            if get("num_cat").trim() != "0" && !get("num_cat").is_empty() {
                return Err("variables catégorielles non prises en charge".into());
            }
            let leaf_value: Vec<f64> = parse_list(get("leaf_value"))?;
            let shrink_applied = true; // les valeurs des feuilles incluent déjà le taux d'apprentissage
            let _ = shrink_applied;
            if num_leaves <= 1 {
                trees.push(Tree { split_feature: vec![], threshold: vec![], decision_type: vec![], left: vec![], right: vec![], leaf_value });
                return Ok(());
            }
            let t = Tree {
                split_feature: parse_list(get("split_feature"))?,
                threshold: parse_list(get("threshold"))?,
                decision_type: parse_list(get("decision_type"))?,
                left: parse_list(get("left_child"))?,
                right: parse_list(get("right_child"))?,
                leaf_value,
            };
            let n = num_leaves - 1;
            if t.split_feature.len() != n || t.threshold.len() != n || t.left.len() != n || t.right.len() != n || t.decision_type.len() != n || t.leaf_value.len() != num_leaves {
                return Err("arbre incohérent".into());
            }
            if t.decision_type.iter().any(|d| d & 1 != 0) {
                return Err("séparation catégorielle non prise en charge".into());
            }
            trees.push(t);
            Ok(())
        };
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("Tree=") {
                if let Some(m) = cur.take() {
                    finish(m, &mut trees)?;
                }
                cur = Some(Default::default());
                continue;
            }
            if line == "end of trees" {
                if let Some(m) = cur.take() {
                    finish(m, &mut trees)?;
                }
                break;
            }
            if let Some((k, v)) = line.split_once('=') {
                match &mut cur {
                    Some(m) => {
                        m.insert(k, v);
                    }
                    None => match k {
                        "objective" => {
                            if !v.starts_with("binary") {
                                return Err(format!("objectif non pris en charge : {v}"));
                            }
                            if let Some(s) = v.split_whitespace().find_map(|p| p.strip_prefix("sigmoid:")) {
                                sigmoid = s.parse().map_err(|_| "sigmoid".to_string())?;
                            }
                        }
                        "max_feature_idx" => max_feature_idx = v.trim().parse().map_err(|_| "max_feature_idx".to_string())?,
                        "num_class" if v.trim() != "1" => return Err("modèle multiclasse non pris en charge".into()),
                        _ => {}
                    },
                }
            }
        }
        if let Some(m) = cur.take() {
            finish(m, &mut trees)?;
        }
        if trees.is_empty() {
            return Err("aucun arbre".into());
        }
        Ok(Gbdt { trees, sigmoid, max_feature_idx })
    }

    pub fn num_trees(&self) -> usize {
        self.trees.len()
    }

    /// Score brut (somme des feuilles).
    pub fn raw(&self, x: &[f32]) -> f64 {
        let mut sum = 0.0;
        for t in &self.trees {
            if t.split_feature.is_empty() {
                sum += t.leaf_value[0];
                continue;
            }
            let mut node: i32 = 0;
            while node >= 0 {
                let i = node as usize;
                let mut f = x.get(t.split_feature[i] as usize).copied().unwrap_or(0.0) as f64;
                let dt = t.decision_type[i];
                let missing = (dt >> 2) & 3;
                let default_left = dt & 2 != 0;
                if f.is_nan() && missing != 2 {
                    f = 0.0;
                }
                let go_left = if (missing == 1 && f.abs() <= 1e-35) || (missing == 2 && f.is_nan()) { default_left } else { f <= t.threshold[i] };
                node = if go_left { t.left[i] } else { t.right[i] };
            }
            sum += t.leaf_value[(!node) as usize];
        }
        sum
    }

    /// Probabilité d'être malveillant (0 à 1).
    pub fn predict(&self, x: &[f32]) -> f64 {
        1.0 / (1.0 + (-self.sigmoid * self.raw(x)).exp())
    }
}

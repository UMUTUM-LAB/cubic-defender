//! Confidentialité et fuites de données.
//!
//! - [`usage`] : octets envoyés et reçus par chaque programme (ETW
//!   Microsoft-Windows-Kernel-Network, dans le service), alertes « premier
//!   accès à Internet » et « fuite de données probable ».
//! - [`autoruns`] : programmes lancés au démarrage (clés Run, dossiers
//!   Démarrage, tâches planifiées, services tiers) et désactivation propre
//!   (comme le Gestionnaire des tâches).
//! - [`capability`] : historique d'accès à la caméra et au micro (registre
//!   CapabilityAccessManager de Windows).
//! - [`signature`] : signature numérique Authenticode (fichier ou catalogue).
//! - [`firewall`] : blocage d'un programme par le pare-feu Windows.

pub mod autoruns;
pub mod capability;
pub mod dnsmap;
pub mod firewall;
pub mod lnk;
#[cfg(windows)]
pub(crate) mod reg;
pub mod signature;
pub mod usage;

/// Heure actuelle en secondes depuis 1970.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// FILETIME Windows (100 ns depuis 1601) -> secondes depuis 1970.
pub fn filetime_to_unix(ft: u64) -> Option<u64> {
    const EPOCH_DIFF: u64 = 11_644_473_600;
    (ft > 0).then(|| (ft / 10_000_000).saturating_sub(EPOCH_DIFF)).filter(|s| *s > 0)
}

/// Secondes depuis 1970 -> FILETIME.
pub fn unix_to_filetime(s: u64) -> u64 {
    (s + 11_644_473_600) * 10_000_000
}

/// Nom de fichier d'un chemin Windows ou Unix.
pub fn file_name(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

/// Ajoute la signature de l'exécutable `image` à un objet sérialisé
/// (champ `signature`, absent si le fichier n'existe pas).
pub fn with_signature<T: serde::Serialize>(item: &T, image: Option<&str>) -> serde_json::Value {
    let mut v = serde_json::to_value(item).unwrap_or_default();
    if let (Some(obj), Some(img)) = (v.as_object_mut(), image) {
        let p = std::path::Path::new(img);
        if p.is_absolute() && p.is_file() {
            obj.insert("signature".into(), serde_json::to_value(signature::check_cached(p)).unwrap_or_default());
        }
    }
    v
}

/// Chemin du résumé de trafic écrit par le service.
pub fn usage_path() -> std::path::PathBuf {
    match std::env::var_os("ProgramData") {
        Some(p) => std::path::PathBuf::from(p).join("Nguba").join("net-usage.json"),
        None => std::path::PathBuf::from("nguba-data").join("net-usage.json"),
    }
}

/// Lit le résumé de trafic (`None` si le service ne l'a pas encore écrit).
pub fn read_usage() -> Option<usage::UsageFile> {
    serde_json::from_slice(&std::fs::read(usage_path()).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_roundtrip() {
        let ft = unix_to_filetime(1_765_000_000);
        assert_eq!(filetime_to_unix(ft), Some(1_765_000_000));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(file_name(r"C:\Program Files\App\app.exe"), "app.exe");
        assert_eq!(file_name("app.exe"), "app.exe");
    }
}

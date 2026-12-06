//! Opérateur (système autonome, AS) d'une adresse IP.
//!
//! Données téléchargées à la demande : « origin-asn » de ip-location-db
//! (domaine public, PDDL), construites à partir des tables de routage BGP
//! publiques (RIPE RIS, Route Views).

use std::net::IpAddr;
use std::path::Path;

#[derive(Default)]
pub struct AsnDb {
    names: Vec<String>,
    v4: Vec<(u32, u32, u32, u32)>,   // début, fin, numéro d'AS, index du nom
    v6: Vec<(u128, u128, u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsInfo {
    pub asn: u32,
    pub org: String,
}

/// Découpe une ligne CSV simple (guillemets doublés gérés).
pub fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

impl AsnDb {
    /// Lit un ou plusieurs fichiers CSV `début,fin,AS,organisation`.
    /// Retourne le nombre de lignes valides lues.
    pub fn add_csv(&mut self, text: &str) -> usize {
        let mut names = std::collections::HashMap::new();
        for (i, n) in self.names.iter().enumerate() {
            names.insert(n.clone(), i as u32);
        }
        let mut n = 0;
        for line in text.lines() {
            let f = split_csv(line.trim_end_matches('\r'));
            if f.len() < 4 {
                continue;
            }
            let (Ok(a), Ok(b), Ok(asn)) = (f[0].parse::<IpAddr>(), f[1].parse::<IpAddr>(), f[2].parse::<u32>()) else { continue };
            let next = names.len() as u32;
            let org = *names.entry(f[3].clone()).or_insert_with(|| {
                self.names.push(f[3].clone());
                next
            });
            match (a, b) {
                (IpAddr::V4(a), IpAddr::V4(b)) => self.v4.push((a.into(), b.into(), asn, org)),
                (IpAddr::V6(a), IpAddr::V6(b)) => self.v6.push((a.into(), b.into(), asn, org)),
                _ => continue,
            }
            n += 1;
        }
        self.v4.sort_unstable();
        self.v6.sort_unstable();
        n
    }

    pub fn load(files: &[&Path]) -> Option<Self> {
        let mut db = Self::default();
        let mut total = 0;
        for f in files {
            if let Ok(t) = std::fs::read_to_string(f) {
                total += db.add_csv(&t);
            }
        }
        (total > 0).then_some(db)
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<AsInfo> {
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            ip => ip,
        };
        let (asn, org) = match ip {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                let i = self.v4.partition_point(|r| r.0 <= x);
                let r = self.v4.get(i.checked_sub(1)?)?;
                (x <= r.1).then_some((r.2, r.3))?
            }
            IpAddr::V6(a) => {
                let x = u128::from(a);
                let i = self.v6.partition_point(|r| r.0 <= x);
                let r = self.v6.get(i.checked_sub(1)?)?;
                (x <= r.1).then_some((r.2, r.3))?
            }
        };
        Some(AsInfo { asn, org: self.names[org as usize].clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_lookup() {
        let mut db = AsnDb::default();
        let n = db.add_csv(
            "1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"\n2.27.57.0,2.27.57.255,207513,\"HOSTOFF LLC \"\"HOSTOFF CSL\"\"\"\n\
             2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,15169,Google LLC\nligne invalide\n",
        );
        assert_eq!(n, 3);
        assert_eq!(db.lookup("1.0.0.1".parse().unwrap()), Some(AsInfo { asn: 13335, org: "Cloudflare, Inc.".into() }));
        assert_eq!(db.lookup("2.27.57.9".parse().unwrap()).unwrap().org, "HOSTOFF LLC \"HOSTOFF CSL\"");
        assert_eq!(db.lookup("2001:4860:4860::8888".parse().unwrap()).unwrap().asn, 15169);
        assert_eq!(db.lookup("1.0.1.1".parse().unwrap()), None);
        assert_eq!(db.lookup("0.0.0.1".parse().unwrap()), None);
    }
}

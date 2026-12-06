//! Listes de blocage publiques (adresses malveillantes connues).
//!
//! Format accepté : une adresse IP ou un réseau CIDR par ligne ; les lignes
//! qui commencent par `#` ou `;` et le texte après un espace sont ignorés.

use ipnet::IpNet;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub struct Blocklist {
    /// Nom affiché (ex. « Feodo Tracker »).
    pub name: String,
    /// Ce que signifie une correspondance.
    pub meaning: String,
    ips: HashSet<IpAddr>,
    nets: Vec<IpNet>,
}

impl Blocklist {
    pub fn parse(name: &str, meaning: &str, text: &str) -> Self {
        let mut b = Self { name: name.into(), meaning: meaning.into(), ..Default::default() };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let tok = line.split([' ', '\t', ';', ',']).next().unwrap_or("");
            if let Ok(ip) = tok.parse::<IpAddr>() {
                b.ips.insert(ip);
            } else if let Ok(net) = tok.parse::<IpNet>() {
                // Garde-fou : une liste qui bloquerait un /0..../7 est une erreur.
                if net.prefix_len() >= if net.addr().is_ipv4() { 8 } else { 16 } {
                    b.nets.push(net.trunc());
                }
            }
        }
        b
    }

    pub fn len(&self) -> usize {
        self.ips.len() + self.nets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            ip => ip,
        };
        self.ips.contains(&ip) || self.nets.iter().any(|n| n.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_feodo_like() {
        let b = Blocklist::parse(
            "test",
            "",
            "# Feodo Tracker\n#\n203.0.113.7\n198.51.100.0/24 ; commentaire\n0.0.0.0/0\n2001:db8::1\n\nnimporte quoi\n",
        );
        assert_eq!(b.len(), 3);
        assert!(b.contains("203.0.113.7".parse().unwrap()));
        assert!(b.contains("198.51.100.99".parse().unwrap()));
        assert!(b.contains("::ffff:203.0.113.7".parse().unwrap()));
        assert!(b.contains("2001:db8::1".parse().unwrap()));
        assert!(!b.contains("8.8.8.8".parse().unwrap()));
    }
}

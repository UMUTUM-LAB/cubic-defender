//! Noms des services usuels par port TCP.

/// Ports les plus courants (scan « rapide »).
pub const TOP_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 179, 389, 427, 443, 445,
    465, 500, 513, 514, 515, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1080, 1194, 1433, 1434, 1521, 1723,
    1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128, 3268, 3306, 3389, 3690, 4443, 4848, 5000, 5060,
    5222, 5353, 5432, 5555, 5601, 5672, 5900, 5901, 5985, 5986, 6379, 6443, 6667, 7001, 7070, 8000, 8008, 8009,
    8080, 8081, 8083, 8086, 8088, 8443, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 11211, 27017, 49152, 62078,
];

pub fn name(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        69 => "TFTP",
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8083 | 8088 | 8888 | 3000 | 5000 | 9000 | 7070 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPC (portmap)",
        119 => "NNTP",
        123 => "NTP",
        135 => "RPC Microsoft",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        179 => "BGP",
        389 => "LDAP",
        427 => "SLP",
        443 | 4443 | 8443 | 9443 => "HTTPS",
        445 => "SMB (partage Windows)",
        500 => "IPsec/IKE",
        513 | 514 => "rlogin/rsh",
        515 => "Imprimante (LPD)",
        548 => "AFP",
        554 => "RTSP (caméra)",
        631 => "Imprimante (IPP)",
        636 => "LDAPS",
        873 => "rsync",
        902 => "VMware",
        990 => "FTPS",
        993 => "IMAPS",
        995 => "POP3S",
        1080 => "SOCKS",
        1194 => "OpenVPN",
        1433 | 1434 => "SQL Server",
        1521 => "Oracle",
        1723 => "PPTP",
        1883 => "MQTT",
        1900 => "UPnP",
        2049 => "NFS",
        2082 | 2083 => "cPanel",
        2181 => "ZooKeeper",
        2375 | 2376 => "Docker",
        3128 => "Proxy",
        3268 => "Catalogue global AD",
        3306 => "MySQL",
        3389 => "Bureau à distance (RDP)",
        3690 => "Subversion",
        4848 => "GlassFish",
        5060 => "SIP",
        5222 => "XMPP",
        5353 => "mDNS",
        5432 => "PostgreSQL",
        5555 => "ADB (Android)",
        5601 => "Kibana",
        5672 => "AMQP",
        5900 | 5901 => "VNC",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        6443 => "Kubernetes",
        6667 => "IRC",
        7001 => "WebLogic",
        8009 => "AJP",
        8086 => "InfluxDB",
        9090 => "Prometheus",
        9100 => "Imprimante (RAW)",
        9200 => "Elasticsearch",
        10000 => "Webmin",
        11211 => "Memcached",
        27017 => "MongoDB",
        62078 => "Appareil Apple (lockdown)",
        _ => return None,
    })
}

/// Ports considérés comme sensibles s'ils sont ouverts (accès à distance,
/// protocoles non chiffrés, bases de données exposées).
pub fn risk(port: u16) -> Option<&'static str> {
    Some(match port {
        23 => "Telnet : mot de passe envoyé en clair",
        21 => "FTP : mot de passe envoyé en clair",
        445 | 139 => "Partage Windows exposé : cible fréquente des rançongiciels",
        3389 => "Bureau à distance exposé : cible fréquente d'attaques par mot de passe",
        5900 | 5901 => "VNC exposé : souvent sans chiffrement",
        2375 => "Docker sans TLS : prise de contrôle possible",
        6379 | 11211 | 27017 | 9200 => "Base de données souvent sans mot de passe",
        5555 => "Débogage Android accessible",
        1433 | 3306 | 5432 | 1521 => "Base de données accessible sur le réseau",
        _ => return None,
    })
}

/// Lit `top`, `all`, `1-1024`, `22,80,443` ou un mélange `22,8000-8100`.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    match spec {
        "" | "top" => return Ok(TOP_PORTS.to_vec()),
        "all" | "tous" => return Ok((1..=65535).collect()),
        _ => {}
    }
    let bad = |p: &str| format!("« {p} » n'est pas un port valide (1 à 65535)");
    let mut v = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| bad(part))?;
            let b: u16 = b.trim().parse().map_err(|_| bad(part))?;
            if a == 0 || b < a {
                return Err(bad(part));
            }
            v.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| bad(part))?;
            if p == 0 {
                return Err(bad(part));
            }
            v.push(p);
        }
    }
    v.sort_unstable();
    v.dedup();
    if v.is_empty() {
        return Err("Aucun port indiqué.".into());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(parse_ports("22, 80,443").unwrap(), vec![22, 80, 443]);
        assert_eq!(parse_ports("1-3,2").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_ports("top").unwrap().len(), TOP_PORTS.len());
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("80-20").is_err());
        assert!(parse_ports("abc").is_err());
    }
}

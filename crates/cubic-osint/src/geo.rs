//! Pays d'une adresse IP, hors ligne.
//!
//! Base intégrée au programme : « IP to Country Lite » de DB-IP
//! (CC BY 4.0, <https://db-ip.com>), compactée par `tools/make_geoip.py`.
//! Aucune requête réseau : la géolocalisation ne révèle à personne les
//! adresses que l'utilisateur consulte.

use std::io::Read;
use std::net::IpAddr;
use std::sync::OnceLock;

static DATA: &[u8] = include_bytes!("../data/geoip.bin.z");

/// Mention obligatoire de la licence CC BY 4.0.
pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0";

pub struct GeoDb {
    pub edition: String,
    countries: Vec<[u8; 2]>,
    v4: Vec<u32>,
    v4c: Vec<u8>,
    v6: Vec<u128>,
    v6c: Vec<u8>,
}

/// Base intégrée, décompressée au premier usage (~0,2 s).
pub fn db() -> &'static GeoDb {
    static DB: OnceLock<GeoDb> = OnceLock::new();
    DB.get_or_init(|| GeoDb::parse(DATA).expect("base de géolocalisation intégrée illisible"))
}

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let s = self.b.get(self.i..self.i + n).ok_or("base tronquée")?;
        self.i += n;
        Ok(s)
    }
    fn line(&mut self) -> Result<String, String> {
        let end = self.b[self.i..].iter().position(|&c| c == b'\n').ok_or("base tronquée")?;
        let s = String::from_utf8_lossy(&self.b[self.i..self.i + end]).into_owned();
        self.i += end + 1;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn leb(&mut self) -> Result<u128, String> {
        let mut v: u128 = 0;
        let mut shift = 0;
        loop {
            let b = self.take(1)?[0];
            if shift >= 128 {
                return Err("nombre invalide".into());
            }
            v |= ((b & 0x7f) as u128) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
        }
    }
}

impl GeoDb {
    pub fn parse(compressed: &[u8]) -> Result<Self, String> {
        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(compressed).read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let mut c = Cursor { b: &raw, i: 0 };
        if c.line()? != "CDGEO1" {
            return Err("format inconnu".into());
        }
        let edition = c.line()?;
        let n = c.u16()? as usize;
        let countries = c.take(n * 2)?.chunks(2).map(|x| [x[0], x[1]]).collect();
        let (mut v4, mut v4c, mut v6, mut v6c) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for family in 0..2 {
            let count = c.u32()? as usize;
            let mut prev: u128 = 0;
            for _ in 0..count {
                prev = prev.checked_add(c.leb()?).ok_or("plage invalide")?;
                let idx = c.take(1)?[0];
                if idx as usize >= n {
                    return Err("pays invalide".into());
                }
                if family == 0 {
                    v4.push(u32::try_from(prev).map_err(|_| "plage IPv4 invalide")?);
                    v4c.push(idx);
                } else {
                    v6.push(prev);
                    v6c.push(idx);
                }
            }
        }
        Ok(Self { edition, countries, v4, v4c, v6, v6c })
    }

    /// Code pays ISO 3166 à deux lettres (`FR`, `CM`...), ou `None` si inconnu.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let idx = match ip {
            IpAddr::V4(a) => find(&self.v4, &self.v4c, u32::from(a)),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => find(&self.v4, &self.v4c, u32::from(v4)),
                None => find(&self.v6, &self.v6c, u128::from(a)),
            },
        }?;
        let cc = self.countries[idx as usize];
        (idx != 0 && cc != *b"--").then(|| String::from_utf8_lossy(&cc).into_owned())
    }

    pub fn ranges(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }
}

fn find<T: Ord + Copy>(starts: &[T], idx: &[u8], x: T) -> Option<u8> {
    let i = starts.partition_point(|&s| s <= x);
    (i > 0).then(|| idx[i - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_addresses() {
        let db = db();
        assert!(db.ranges().0 > 100_000 && db.ranges().1 > 100_000);
        // Plages attribuées de longue date (registres régionaux).
        assert_eq!(db.country("1.0.1.1".parse().unwrap()).as_deref(), Some("CN"));
        assert_eq!(db.country("193.51.24.1".parse().unwrap()).as_deref(), Some("FR")); // RENATER
        assert_eq!(db.country("41.202.219.1".parse().unwrap()).as_deref(), Some("CM")); // CAMTEL
        assert_eq!(db.country("::ffff:193.51.24.1".parse().unwrap()).as_deref(), Some("FR"));
        assert!(db.country("2001:660::1".parse().unwrap()).is_some());
        assert_eq!(db.country("10.0.0.1".parse().unwrap()), None);
        assert_eq!(db.country("255.255.255.255".parse().unwrap()), None);
    }
}

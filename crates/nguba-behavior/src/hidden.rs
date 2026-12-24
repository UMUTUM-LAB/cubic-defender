//! Noms d'outils d'attaque gardés brouillés dans le programme.
//!
//! Nguba cherche ces noms, donc il les contient. En clair, ils font passer
//! ses propres fichiers pour l'outil recherché auprès des antivirus, Nguba
//! compris (la 0.24.1 s'est mise elle-même en quarantaine sous le nom
//! « Mimikatz »). Ce n'est pas une protection : juste éviter la confusion.

const KEY: u8 = 0xA7;

pub const fn mask<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] ^ KEY;
        i += 1;
    }
    out
}

pub fn reveal(masked: &[u8]) -> String {
    // `black_box` : empêche le compilateur de recalculer le texte en clair.
    std::hint::black_box(masked).iter().map(|b| (b ^ KEY) as char).collect()
}

/// Texte ASCII gardé brouillé dans l'exécutable et rétabli à l'exécution.
macro_rules! hidden {
    ($s:literal) => {{
        const N: usize = $s.len();
        static M: [u8; N] = $crate::hidden::mask::<N>($s.as_bytes());
        $crate::hidden::reveal(&M)
    }};
}
pub(crate) use hidden;

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        assert_eq!(super::hidden!("outil-Test.exe"), "outil-Test.exe");
    }
}

//! ML-KEM parameter sets (FIPS 203 §8, Table 2).

/// One ML-KEM parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Name as NIST writes it, e.g. "ML-KEM-768".
    pub name: &'static str,
    /// Module rank k.
    pub k: usize,
    /// CBD parameter for s, e and y.
    pub eta1: u32,
    /// CBD parameter for e1 and e2.
    pub eta2: u32,
    /// Compression bits for u.
    pub du: u32,
    /// Compression bits for v.
    pub dv: u32,
}

/// ML-KEM-512 (security category 1).
pub const ML_KEM_512: Params = Params {
    name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};
/// ML-KEM-768 (security category 3).
pub const ML_KEM_768: Params = Params {
    name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};
/// ML-KEM-1024 (security category 5).
pub const ML_KEM_1024: Params = Params {
    name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

impl Params {
    /// Encapsulation key length: 384k + 32 bytes.
    pub const fn ek_len(&self) -> usize {
        384 * self.k + 32
    }
    /// Decapsulation key length: 768k + 96 bytes.
    pub const fn dk_len(&self) -> usize {
        768 * self.k + 96
    }
    /// Ciphertext length: 32(du·k + dv) bytes.
    pub const fn ct_len(&self) -> usize {
        32 * (self.du as usize * self.k + self.dv as usize)
    }
    /// Look a parameter set up by its NIST name.
    pub fn by_name(name: &str) -> Option<Params> {
        [ML_KEM_512, ML_KEM_768, ML_KEM_1024]
            .into_iter()
            .find(|p| p.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_follow_from_the_formulas_in_table_3() {
        // Table 3 lists these sizes; they are recomputed here from k, du and dv.
        let sizes: Vec<_> = [ML_KEM_512, ML_KEM_768, ML_KEM_1024]
            .iter()
            .map(|p| (p.ek_len(), p.dk_len(), p.ct_len()))
            .collect();
        assert_eq!(
            sizes,
            [(800, 1632, 768), (1184, 2400, 1088), (1568, 3168, 1568)]
        );
    }
}

//! ML-DSA parameter sets (FIPS 204 §4, Table 1).

use super::field::Q;
use super::rounding::{D, GAMMA2_32, GAMMA2_88};

/// One ML-DSA parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Name as NIST writes it, e.g. "ML-DSA-65".
    pub name: &'static str,
    /// Rows of A.
    pub k: usize,
    /// Columns of A.
    pub l: usize,
    /// Private key range η.
    pub eta: u32,
    /// Number of ±1s in the challenge c.
    pub tau: usize,
    /// Collision strength λ in bits; the challenge seed c̃ is λ/4 bytes.
    pub lambda: usize,
    /// Mask range γ1.
    pub gamma1: u32,
    /// Low-order rounding range γ2.
    pub gamma2: u32,
    /// Maximum number of 1s in the hint h.
    pub omega: usize,
}

/// ML-DSA-44 (security category 2).
pub const ML_DSA_44: Params = Params {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    lambda: 128,
    gamma1: 1 << 17,
    gamma2: GAMMA2_88,
    omega: 80,
};
/// ML-DSA-65 (security category 3).
pub const ML_DSA_65: Params = Params {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    lambda: 192,
    gamma1: 1 << 19,
    gamma2: GAMMA2_32,
    omega: 55,
};
/// ML-DSA-87 (security category 5).
pub const ML_DSA_87: Params = Params {
    name: "ML-DSA-87",
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    lambda: 256,
    gamma1: 1 << 19,
    gamma2: GAMMA2_32,
    omega: 75,
};

/// bitlen(x): number of bits in x's binary representation.
pub const fn bitlen(x: u32) -> u32 {
    32 - x.leading_zeros()
}

impl Params {
    /// β = τ·η.
    pub const fn beta(&self) -> u32 {
        self.tau as u32 * self.eta
    }
    /// Bytes of the challenge seed c̃.
    pub const fn ctilde_len(&self) -> usize {
        self.lambda / 4
    }
    /// Bits per coefficient of t1.
    pub const fn t1_bits(&self) -> u32 {
        bitlen(Q - 1) - D
    }
    /// Bits per coefficient of s1 and s2.
    pub const fn eta_bits(&self) -> u32 {
        bitlen(2 * self.eta)
    }
    /// Bits per coefficient of z.
    pub const fn z_bits(&self) -> u32 {
        1 + bitlen(self.gamma1 - 1)
    }
    /// Bits per coefficient of w1.
    pub const fn w1_bits(&self) -> u32 {
        bitlen((Q - 1) / (2 * self.gamma2) - 1)
    }
    /// Public key length.
    pub const fn pk_len(&self) -> usize {
        32 + 32 * self.k * self.t1_bits() as usize
    }
    /// Private key length.
    pub const fn sk_len(&self) -> usize {
        128 + 32 * ((self.k + self.l) * self.eta_bits() as usize + D as usize * self.k)
    }
    /// Signature length.
    pub const fn sig_len(&self) -> usize {
        self.ctilde_len() + 32 * self.l * self.z_bits() as usize + self.omega + self.k
    }
    /// Look a parameter set up by its NIST name.
    pub fn by_name(name: &str) -> Option<Params> {
        [ML_DSA_44, ML_DSA_65, ML_DSA_87]
            .into_iter()
            .find(|p| p.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_beta() {
        // Table 2's sizes, recomputed from Table 1 through the formulas above.
        let got: Vec<_> = [ML_DSA_44, ML_DSA_65, ML_DSA_87]
            .iter()
            .map(|p| (p.pk_len(), p.sk_len(), p.sig_len(), p.beta()))
            .collect();
        assert_eq!(
            got,
            [
                (1312, 2560, 2420, 78),
                (1952, 4032, 3309, 196),
                (2592, 4896, 4627, 120)
            ]
        );
    }
}

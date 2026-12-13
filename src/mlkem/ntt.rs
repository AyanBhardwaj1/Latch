//! The number-theoretic transform (FIPS 203 §4.3, Algorithms 9–12).

use super::field::{add, mul, pow, sub};
use super::{N, Poly};

/// BitRev7: reverse the low 7 bits of i.
pub const fn bitrev7(i: u8) -> u8 {
    (i.reverse_bits()) >> 1
}

/// ZETAS[i] = 17^BitRev7(i) mod q (FIPS 203 Appendix A).
pub const ZETAS: [u16; 128] = {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow(17, bitrev7(i as u8) as u32);
        i += 1;
    }
    t
};

/// GAMMAS[i] = 17^(2·BitRev7(i)+1) mod q, used by BaseCaseMultiply (Appendix A).
pub const GAMMAS: [u16; 128] = {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow(17, 2 * bitrev7(i as u8) as u32 + 1);
        i += 1;
    }
    t
};

/// 128^-1 mod q = 3303.
const N_INV: u16 = 3303;

/// Algorithm 9: NTT, in place.
pub fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
        }
        len /= 2;
    }
}

/// Algorithm 10: inverse NTT, in place.
pub fn ntt_inv(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, N_INV);
    }
}

/// Algorithm 11: MultiplyNTTs, the product of two NTT-domain polynomials.
pub fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        // Algorithm 12: BaseCaseMultiply modulo X^2 - gamma.
        let (a0, a1, b0, b1) = (f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]);
        h[2 * i] = add(mul(a0, b0), mul(mul(a1, b1), GAMMAS[i]));
        h[2 * i + 1] = add(mul(a0, b1), mul(a1, b0));
    }
    h
}

#[cfg(test)]
mod tests {
    use super::super::Q;
    use super::*;

    fn pseudo_poly(seed: u32) -> Poly {
        let mut s = seed;
        core::array::from_fn(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
            ((s >> 8) % Q as u32) as u16
        })
    }

    /// Schoolbook multiplication in Z_q[X]/(X^256 + 1).
    fn negacyclic(f: &Poly, g: &Poly) -> Poly {
        let mut h = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let p = mul(f[i], g[j]);
                if i + j < N {
                    h[i + j] = add(h[i + j], p);
                } else {
                    h[i + j - N] = sub(h[i + j - N], p);
                }
            }
        }
        h
    }

    #[test]
    fn zeta_table_matches_fips203_appendix_a() {
        assert_eq!(&ZETAS[..8], &[1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
        // 17 · 1175 = 19975 = 6q + 1, so 17^-1 = 1175. With 17^128 = -1:
        // ZETAS[127] = 17^127 = -17^-1 = q - 1175, and GAMMAS[127] = 17^255 = 17^-1.
        assert_eq!(ZETAS[127], Q - 1175);
        assert_eq!(GAMMAS[127], 1175);
        assert_eq!(&GAMMAS[..2], &[17, Q - 17]); // ±17 for i = 0 (BitRev7 = 0) and i = 1 (= 64)
    }

    #[test]
    fn inverse_undoes_forward() {
        for seed in 0..20 {
            let f = pseudo_poly(seed);
            let mut g = f;
            ntt(&mut g);
            ntt_inv(&mut g);
            assert_eq!(f, g);
        }
    }

    #[test]
    fn ntt_multiplication_equals_negacyclic_schoolbook() {
        for seed in 0..5 {
            let (f, g) = (pseudo_poly(seed), pseudo_poly(seed + 100));
            let (mut fh, mut gh) = (f, g);
            ntt(&mut fh);
            ntt(&mut gh);
            let mut h = multiply_ntts(&fh, &gh);
            ntt_inv(&mut h);
            assert_eq!(h, negacyclic(&f, &g));
        }
    }
}

//! Pseudorandom sampling (FIPS 204 §7.3, Algorithms 29–34). H = SHAKE256, G = SHAKE128.

use super::field::{N, Poly, Q, from_i64};
use super::params::Params;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

/// H(parts…) read into `out`.
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    for p in parts {
        x.update(p);
    }
    x.finalize_xof().read(out);
}

/// Algorithm 29: SampleInBall(ρ). τ coefficients of ±1, the rest 0. ρ (= c̃) is public.
pub fn sample_in_ball(p: &Params, rho: &[u8]) -> Poly {
    let mut x = Shake256::default();
    x.update(rho);
    let mut r = x.finalize_xof();
    let mut s = [0u8; 8];
    r.read(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0u32; N];
    let mut b = [0u8; 1];
    for i in (N - p.tau)..N {
        let j = loop {
            r.read(&mut b);
            if b[0] as usize <= i {
                break b[0] as usize;
            }
        };
        c[i] = c[j];
        let bit = (signs >> (i + p.tau - N)) & 1;
        c[j] = if bit == 1 { Q - 1 } else { 1 };
    }
    c
}

/// Algorithm 30: RejNTTPoly(ρ ‖ s ‖ r). Rejection on public data (ρ) only.
pub fn rej_ntt_poly(seed: &[u8; 34]) -> Poly {
    let mut x = Shake128::default();
    x.update(seed);
    let mut r = x.finalize_xof();
    let mut a = [0u32; N];
    let mut j = 0;
    let mut s = [0u8; 3];
    while j < N {
        r.read(&mut s);
        // Algorithm 14: CoeffFromThreeBytes, top bit of the third byte cleared.
        let z = s[0] as u32 | (s[1] as u32) << 8 | ((s[2] & 0x7f) as u32) << 16;
        if z < Q {
            a[j] = z;
            j += 1;
        }
    }
    a
}

/// Algorithm 15: CoeffFromHalfByte(b), None for rejected nibbles.
fn coeff_from_half_byte(b: u8, eta: u32) -> Option<u32> {
    match eta {
        2 if b < 15 => Some(from_i64(2 - (b % 5) as i64)),
        4 if b < 9 => Some(from_i64(4 - b as i64)),
        _ => None,
    }
}

/// Algorithm 31: RejBoundedPoly(ρ' ‖ r). Which nibbles are rejected depends only on the
/// SHAKE output, and the rejection pattern reveals nothing about the accepted values.
pub fn rej_bounded_poly(p: &Params, seed: &[u8; 66]) -> Poly {
    let mut x = Shake256::default();
    x.update(seed);
    let mut r = x.finalize_xof();
    let mut a = [0u32; N];
    let mut j = 0;
    let mut z = [0u8; 1];
    while j < N {
        r.read(&mut z);
        if let Some(v) = coeff_from_half_byte(z[0] & 15, p.eta) {
            a[j] = v;
            j += 1;
        }
        if j < N
            && let Some(v) = coeff_from_half_byte(z[0] >> 4, p.eta)
        {
            a[j] = v;
            j += 1;
        }
    }
    a
}

/// Algorithm 32: ExpandA(ρ), returned as rows Â[r][s] in the NTT domain.
pub fn expand_a(p: &Params, rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..p.k)
        .map(|r| {
            (0..p.l)
                .map(|s| {
                    let mut seed = [0u8; 34];
                    seed[..32].copy_from_slice(rho);
                    seed[32] = s as u8;
                    seed[33] = r as u8;
                    rej_ntt_poly(&seed)
                })
                .collect()
        })
        .collect()
}

/// Algorithm 33: ExpandS(ρ'). Returns (s1, s2).
pub fn expand_s(p: &Params, rho: &[u8; 64]) -> (Vec<Poly>, Vec<Poly>) {
    let poly = |r: usize| {
        let mut seed = [0u8; 66];
        seed[..64].copy_from_slice(rho);
        seed[64..].copy_from_slice(&(r as u16).to_le_bytes());
        rej_bounded_poly(p, &seed)
    };
    (
        (0..p.l).map(poly).collect(),
        (p.l..p.l + p.k).map(poly).collect(),
    )
}

/// Algorithm 34: ExpandMask(ρ'', κ).
pub fn expand_mask(p: &Params, rho: &[u8; 64], kappa: u16) -> Vec<Poly> {
    let c = p.z_bits() as usize;
    (0..p.l)
        .map(|r| {
            let mut v = vec![0u8; 32 * c];
            shake256(&[rho, &(kappa + r as u16).to_le_bytes()], &mut v);
            super::encode::bit_unpack(&v, p.gamma1 - 1, p.gamma1)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::field::centered;
    use super::super::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use super::*;

    #[test]
    fn sample_in_ball_has_exactly_tau_signs() {
        for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            for seed in 0..20u8 {
                let c = sample_in_ball(&p, &vec![seed; p.ctilde_len()]);
                assert_eq!(c.iter().filter(|&&x| x != 0).count(), p.tau);
                assert!(c.iter().all(|&x| x == 0 || x == 1 || x == Q - 1));
            }
        }
    }

    #[test]
    fn bounded_and_uniform_samplers_stay_in_range() {
        for p in [ML_DSA_44, ML_DSA_65] {
            let (s1, s2) = expand_s(&p, &[9; 64]);
            assert_eq!((s1.len(), s2.len()), (p.l, p.k));
            for c in s1.iter().chain(&s2).flatten() {
                assert!(centered(*c).unsigned_abs() <= p.eta);
            }
            assert_ne!(s1[0], s2[0]);
        }
        let a = expand_a(&ML_DSA_87, &[3; 32]);
        assert_eq!((a.len(), a[0].len()), (8, 7));
        assert!(a.iter().flatten().flatten().all(|&c| c < Q));
        assert_ne!(a[0][1], a[1][0]); // index order matters
    }

    #[test]
    fn mask_is_within_gamma1() {
        let p = ML_DSA_65;
        for y in expand_mask(&p, &[1; 64], 0).iter().flatten() {
            let v = centered(*y);
            assert!(-(p.gamma1 as i32) < v && v <= p.gamma1 as i32);
        }
    }
}

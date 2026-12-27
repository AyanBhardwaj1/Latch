//! Sampling (FIPS 203 §4.2.2, Algorithms 7–8) and the PRF/XOF wrappers (§4.1).

use super::field::sub;
use super::{N, Poly, Q};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

/// Algorithm 7: SampleNTT. Rejection-samples an NTT-domain polynomial from SHAKE128(rho ‖ j ‖ i).
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[j, i]);
    let mut reader = xof.finalize_xof();
    let mut a = [0u16; N];
    let mut n = 0;
    let mut c = [0u8; 3];
    while n < N {
        reader.read(&mut c);
        let d1 = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
        let d2 = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
        // Rejection depends only on public data (rho), so branching here is fine.
        if d1 < Q {
            a[n] = d1;
            n += 1;
        }
        if d2 < Q && n < N {
            a[n] = d2;
            n += 1;
        }
    }
    a
}

/// PRF_eta(s, b) = SHAKE256(s ‖ b), 64·eta bytes (§4.1, eq. 4.3).
pub fn prf(eta: u32, s: &[u8; 32], b: u8) -> Vec<u8> {
    let mut xof = Shake256::default();
    xof.update(s);
    xof.update(&[b]);
    let mut out = vec![0u8; 64 * eta as usize];
    xof.finalize_xof().read(&mut out);
    out
}

// ct: secret
/// Algorithm 8: SamplePolyCBD_eta. Centered binomial sample from 64·eta bytes. Branch-free.
pub fn sample_poly_cbd(bytes: &[u8], eta: u32) -> Poly {
    assert!(eta == 2 || eta == 3, "ML-KEM uses eta in {{2, 3}}");
    assert_eq!(bytes.len(), 64 * eta as usize);
    let bit = |k: usize| ((bytes[k / 8] >> (k % 8)) & 1) as u16;
    let eta = eta as usize;
    let mut f = [0u16; N];
    for (i, c) in f.iter_mut().enumerate() {
        let x: u16 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
        let y: u16 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
        *c = sub(x, y);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_ntt_is_deterministic_in_range_and_index_sensitive() {
        let rho = [7u8; 32];
        let a = sample_ntt(&rho, 0, 0);
        assert_eq!(a, sample_ntt(&rho, 0, 0));
        assert_ne!(a, sample_ntt(&rho, 0, 1));
        assert_ne!(sample_ntt(&rho, 0, 1), sample_ntt(&rho, 1, 0)); // order of j, i matters
        assert!(a.iter().all(|&c| c < Q));
    }

    #[test]
    fn cbd_values_stay_within_eta_and_are_centered() {
        for eta in [2u32, 3] {
            let mut hist = vec![0i64; 2 * eta as usize + 1];
            let mut total = 0i64;
            for b in 0..=255u8 {
                let f = sample_poly_cbd(&prf(eta, &[b; 32], b), eta);
                for &c in f.iter() {
                    let v = if c > Q / 2 {
                        c as i64 - Q as i64
                    } else {
                        c as i64
                    };
                    assert!(v.unsigned_abs() <= eta as u64, "eta={eta} got {v}");
                    hist[(v + eta as i64) as usize] += 1;
                    total += v;
                }
            }
            let mean = total as f64 / (256.0 * 256.0);
            assert!(mean.abs() < 0.02, "eta={eta} mean {mean}");
            // Binomial shape: the middle bucket is the most common.
            assert_eq!(hist.iter().max(), hist.get(eta as usize));
        }
    }

    #[test]
    fn cbd_all_zero_and_all_one_bytes() {
        assert!(sample_poly_cbd(&[0u8; 128], 2).iter().all(|&c| c == 0));
        assert!(sample_poly_cbd(&[0xffu8; 192], 3).iter().all(|&c| c == 0)); // x = y = 3
    }

    #[test]
    fn prf_output_length() {
        assert_eq!(prf(2, &[0; 32], 0).len(), 128);
        assert_eq!(prf(3, &[0; 32], 0).len(), 192);
    }
}

//! Rounding and hints (FIPS 204 §7.4, Algorithms 35–40). Branch-free on coefficient values.

use super::field::Q;

/// D = 13 dropped bits of t (FIPS 204 Table 1).
pub const D: u32 = 13;

// ct: secret
/// r mod± α for even α and r in [0, α): the representative in (−α/2, α/2].
#[inline]
fn center_mod(r: u32, alpha: u32) -> i32 {
    let mask = ((alpha / 2).wrapping_sub(r) as i32) >> 31; // all ones if r > α/2
    r as i32 - (alpha as i32 & mask)
}

// ct: secret
/// Algorithm 35: Power2Round. Returns (r1, r0) with r = r1·2^d + r0, r0 in (−2^12, 2^12].
pub fn power2round(r: u32) -> (u32, i32) {
    let r0 = center_mod(r & ((1 << D) - 1), 1 << D);
    (((r as i32 - r0) >> D) as u32, r0)
}

// ct: secret
/// Algorithm 36: Decompose with a compile-time γ2, so `/` and `%` divide by a constant.
#[inline]
fn decompose_g<const G2: u32>(r: u32) -> (u32, i32) {
    let alpha = 2 * G2;
    let mut r0 = center_mod(r % alpha, alpha);
    let diff = (r as i32 - r0) as u32;
    // If r+ − r0 = q − 1 then r1 = 0 and r0 −= 1. Done with a mask, not a branch.
    // black_box keeps the optimiser from turning this mask back into a branch: without it,
    // rustc emitted a `js` on the edge case inside make_hint, which ct_timing.rs caught.
    let is_edge = core::hint::black_box(((diff ^ (Q - 1)).wrapping_sub(1) >> 31) as i32); // 1 iff diff == q − 1
    r0 -= is_edge;
    let r1 = (diff / alpha) & (is_edge as u32).wrapping_sub(1);
    (r1, r0)
}

/// The two γ2 values ML-DSA uses.
pub const GAMMA2_88: u32 = (Q - 1) / 88;
/// γ2 for ML-DSA-65 and ML-DSA-87.
pub const GAMMA2_32: u32 = (Q - 1) / 32;

// ct: secret
/// Algorithm 36: Decompose(r) = (r1, r0). γ2 is public, so the dispatch branch is fine.
pub fn decompose(r: u32, gamma2: u32) -> (u32, i32) {
    match gamma2 {
        // public: gamma2 is a parameter-set constant
        GAMMA2_88 => decompose_g::<GAMMA2_88>(r),
        GAMMA2_32 => decompose_g::<GAMMA2_32>(r),
        _ => panic!("unsupported gamma2 {gamma2}"),
    }
}

// ct: secret
/// Algorithm 37: HighBits.
pub fn high_bits(r: u32, gamma2: u32) -> u32 {
    decompose(r, gamma2).0
}

// ct: secret
/// Algorithm 38: LowBits, as an element of Z_q.
pub fn low_bits(r: u32, gamma2: u32) -> u32 {
    super::field::from_i64(decompose(r, gamma2).1 as i64)
}

// ct: secret
/// Algorithm 39: MakeHint(z, r) = [HighBits(r) ≠ HighBits(r + z)], as 0 or 1.
pub fn make_hint(z: u32, r: u32, gamma2: u32) -> u32 {
    let a = high_bits(r, gamma2);
    let b = high_bits(super::field::add(r, z), gamma2);
    ((a ^ b) | (a ^ b).wrapping_neg()) >> 31
}

/// Algorithm 40: UseHint(h, r). Only used in verification, on public values.
pub fn use_hint(h: u32, r: u32, gamma2: u32) -> u32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    if h == 1 && r0 > 0 {
        (r1 + 1) % m
    } else if h == 1 {
        (r1 + m - 1) % m
    } else {
        r1
    }
}

#[cfg(test)]
mod tests {
    use super::super::field::{add, from_i64};
    use super::*;

    #[test]
    fn power2round_reconstructs_and_bounds() {
        for r in (0..Q).step_by(997).chain([0, 1, 4096, 4097, Q - 1]) {
            let (r1, r0) = power2round(r);
            assert_eq!(from_i64(r1 as i64 * (1 << D) + r0 as i64), r);
            assert!(-(1 << (D - 1)) < r0 && r0 <= 1 << (D - 1));
        }
    }

    #[test]
    fn decompose_reconstructs_and_bounds() {
        for g2 in [GAMMA2_88, GAMMA2_32] {
            let m = (Q - 1) / (2 * g2);
            for r in (0..Q).step_by(613).chain([0, 1, g2, g2 + 1, Q - g2, Q - 1]) {
                let (r1, r0) = decompose(r, g2);
                assert!(r1 < m, "r1 {r1} out of range for r {r}");
                assert!(-(g2 as i32) <= r0 && r0 <= g2 as i32, "r0 {r0} for r {r}");
                assert_eq!(from_i64(r1 as i64 * 2 * g2 as i64 + r0 as i64), r);
            }
        }
    }

    #[test]
    fn decompose_edge_case_matches_the_spec() {
        // r+ − r0 = q − 1 happens just below q: then r1 = 0 and r0 = (r − q).
        for g2 in [GAMMA2_88, GAMMA2_32] {
            for r in Q - g2..Q {
                let (r1, r0) = decompose(r, g2);
                assert_eq!(r1, 0);
                assert_eq!(r0, r as i32 - Q as i32);
            }
        }
    }

    #[test]
    fn use_hint_recovers_high_bits_of_r_plus_z() {
        // FIPS 204 Lemma: if ‖z‖∞ ≤ γ2 then UseHint(MakeHint(z, r), r) = HighBits(r + z).
        for g2 in [GAMMA2_88, GAMMA2_32] {
            for r in (0..Q).step_by(7919) {
                for z in [0, 1, g2 / 3, g2, Q - 1, Q - g2] {
                    let h = make_hint(z, r, g2);
                    assert_eq!(use_hint(h, r, g2), high_bits(add(r, z), g2), "r {r} z {z}");
                }
            }
        }
    }
}

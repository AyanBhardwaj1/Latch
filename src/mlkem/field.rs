//! Arithmetic in Z_q, q = 3329. Branch-free; all values are kept in [0, q).

use super::Q;

const Q32: u32 = Q as u32;
/// Barrett constant floor(2^24 / q).
const BARRETT: u32 = (1 << 24) / Q32;

// ct: secret
/// Reduce x < 2^24 (any product of two reduced values, since q^2 < 2^24) to [0, q), branch-free.
#[inline]
pub fn reduce(x: u32) -> u16 {
    debug_assert!(x < (1 << 24));
    let quot = ((x as u64 * BARRETT as u64) >> 24) as u32;
    let r = x - quot * Q32; // r in [0, 2q)
    csub(r) as u16
}

// ct: secret
/// Conditionally subtract q from r in [0, 2q) using a mask, not a branch.
#[inline]
fn csub(r: u32) -> u32 {
    let t = r.wrapping_sub(Q32);
    let mask = 0u32.wrapping_sub(t >> 31); // all ones if r < q
    t.wrapping_add(Q32 & mask)
}

// ct: secret
/// a + b mod q.
#[inline]
pub fn add(a: u16, b: u16) -> u16 {
    csub(a as u32 + b as u32) as u16
}

// ct: secret
/// a - b mod q.
#[inline]
pub fn sub(a: u16, b: u16) -> u16 {
    csub(a as u32 + Q32 - b as u32) as u16
}

// ct: secret
/// a * b mod q.
#[inline]
pub fn mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

/// a^e mod q (only used to build constant tables; not constant-time in e).
pub const fn pow(a: u16, mut e: u32) -> u16 {
    let mut base = a as u32 % Q32;
    let mut acc = 1u32;
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * base % Q32;
        }
        base = base * base % Q32;
        e >>= 1;
    }
    acc as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce_matches_modulo_over_full_product_range() {
        for x in (0..(Q32 * Q32))
            .step_by(7)
            .chain([0, 1, Q32 - 1, Q32, Q32 * Q32 - 1])
        {
            assert_eq!(reduce(x) as u32, x % Q32, "x = {x}");
        }
    }

    #[test]
    fn add_sub_mul_exhaustive_on_a_grid() {
        for a in (0..Q).step_by(13).chain([Q - 1]) {
            for b in (0..Q).step_by(17).chain([Q - 1]) {
                let (a32, b32) = (a as u32, b as u32);
                assert_eq!(add(a, b) as u32, (a32 + b32) % Q32);
                assert_eq!(sub(a, b) as u32, (a32 + Q32 - b32) % Q32);
                assert_eq!(mul(a, b) as u32, a32 * b32 % Q32);
            }
        }
    }

    #[test]
    fn seventeen_is_a_primitive_256th_root_of_unity() {
        assert_eq!(pow(17, 128), Q - 1); // 17^128 = -1, so order is exactly 256
        assert_eq!(pow(17, 256), 1);
    }
}

//! Constant-time helpers. No branches or early exits on the data they compare.
//! Public so the timing tests can measure them directly; most callers won't need them.

use core::hint::black_box;

// ct: secret
/// 0xff if a == b (same length), else 0x00. Runs over the whole input whatever it holds.
/// Lengths are public, so a length mismatch may return early.
pub fn eq_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        // public: lengths are public
        return 0; // public: lengths are public
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // diff == 0  ->  0xff, else 0x00, with no branch.
    let diff = black_box(diff) as u16;
    (((diff.wrapping_sub(1)) >> 8) & 0xff) as u8
}

// ct: secret
/// Copy `b` into `out` where mask = 0xff, keep `out` where mask = 0x00.
pub fn select_into(out: &mut [u8], b: &[u8], mask: u8) {
    debug_assert_eq!(out.len(), b.len());
    let mask = black_box(mask);
    for (o, y) in out.iter_mut().zip(b) {
        *o ^= mask & (*o ^ y);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_mask_values() {
        assert_eq!(eq_mask(b"abc", b"abc"), 0xff);
        assert_eq!(eq_mask(b"abc", b"abd"), 0x00);
        assert_eq!(eq_mask(b"", b""), 0xff);
        assert_eq!(eq_mask(b"ab", b"abc"), 0x00);
        for bit in 0..8 {
            assert_eq!(eq_mask(&[0], &[1 << bit]), 0, "bit {bit}");
        }
    }

    #[test]
    fn select_into_picks_by_mask() {
        let mut out = [1u8, 2, 3];
        select_into(&mut out, &[9, 9, 9], 0x00);
        assert_eq!(out, [1, 2, 3]);
        select_into(&mut out, &[7, 8, 9], 0xff);
        assert_eq!(out, [7, 8, 9]);
    }
}

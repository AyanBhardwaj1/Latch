//! Compression and byte encoding (FIPS 203 §4.2.1, Algorithms 3–6).

use super::{N, Poly, Q};

// ct: secret
/// Compress_d(x) = round((2^d / q) · x) mod 2^d, for 1 ≤ d < 12. Division by the constant q only.
pub fn compress(x: u16, d: u32) -> u16 {
    debug_assert!((1..12).contains(&d));
    let num = ((x as u32) << (d + 1)) + Q as u32; // 2·2^d·x + q, so /(2q) rounds half up
    ((num / (2 * Q as u32)) & ((1 << d) - 1)) as u16
}

// ct: secret
/// Decompress_d(y) = round((q / 2^d) · y).
pub fn decompress(y: u16, d: u32) -> u16 {
    debug_assert!((1..12).contains(&d));
    ((y as u32 * Q as u32 + (1 << (d - 1))) >> d) as u16
}

// ct: secret
/// Algorithm 5: ByteEncode_d. Packs 256 d-bit integers little-endian into 32·d bytes.
pub fn byte_encode(f: &Poly, d: u32) -> Vec<u8> {
    debug_assert!((1..=12).contains(&d));
    let mut out = vec![0u8; 32 * d as usize];
    let mut bit = 0usize;
    for &c in f.iter() {
        for k in 0..d {
            out[bit / 8] |= (((c >> k) & 1) as u8) << (bit % 8);
            bit += 1;
        }
    }
    out
}

// ct: secret
/// Algorithm 6: ByteDecode_d. For d = 12 values are reduced mod q, as the spec requires.
pub fn byte_decode(bytes: &[u8], d: u32) -> Poly {
    assert_eq!(
        bytes.len(),
        32 * d as usize,
        "ByteDecode_{d} needs {} bytes",
        32 * d
    );
    let mut f = [0u16; N];
    let mut bit = 0usize;
    for c in f.iter_mut() {
        let mut v = 0u16;
        for k in 0..d {
            v |= (((bytes[bit / 8] >> (bit % 8)) & 1) as u16) << k;
            bit += 1;
        }
        // For d < 12, v < 2^11 < q and reduce is the identity, so no branch on d is needed.
        *c = super::field::reduce(v as u32);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_matches_exact_rational_rounding() {
        for d in 1..12u32 {
            for x in 0..Q {
                // round(2^d x / q) computed with exact integers, half rounds up.
                let exact = (((2u64 << d) * x as u64 + Q as u64) / (2 * Q as u64)) % (1 << d);
                assert_eq!(compress(x, d) as u64, exact, "d={d} x={x}");
            }
        }
    }

    #[test]
    fn decompress_then_compress_is_identity() {
        // FIPS 203 §4.2.1: Compress_d(Decompress_d(y)) = y for all y in Z_{2^d}.
        for d in 1..12u32 {
            for y in 0..(1u16 << d) {
                assert_eq!(compress(decompress(y, d), d), y, "d={d} y={y}");
            }
        }
    }

    #[test]
    fn compression_error_is_bounded() {
        // |x - Decompress(Compress(x))| mod± q ≤ round(q / 2^(d+1)).
        for d in 1..12u32 {
            let bound = (Q as i32 + (1 << d)) >> (d + 1);
            for x in 0..Q {
                let back = decompress(compress(x, d), d) as i32;
                let mut e = (x as i32 - back).rem_euclid(Q as i32);
                if e > Q as i32 / 2 {
                    e -= Q as i32;
                }
                assert!(e.abs() <= bound, "d={d} x={x} err={e}");
            }
        }
    }

    #[test]
    fn byte_encode_roundtrips_for_every_width() {
        for d in 1..=12u32 {
            let max = if d == 12 { Q } else { 1 << d };
            let f: Poly =
                core::array::from_fn(|i| ((i as u32).wrapping_mul(2654435761) % max as u32) as u16);
            let bytes = byte_encode(&f, d);
            assert_eq!(bytes.len(), 32 * d as usize);
            assert_eq!(byte_decode(&bytes, d), f);
        }
    }

    #[test]
    fn byte_decode_12_reduces_out_of_range_values() {
        let bytes = vec![0xff; 384]; // every 12-bit value is 4095
        assert!(byte_decode(&bytes, 12).iter().all(|&c| c == 4095 - Q));
    }

    #[test]
    fn byte_encode_1_is_little_endian_bits() {
        let mut f = [0u16; N];
        f[0] = 1;
        f[9] = 1;
        let b = byte_encode(&f, 1);
        assert_eq!((b[0], b[1]), (0b0000_0001, 0b0000_0010));
    }
}

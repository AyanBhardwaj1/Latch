//! Z_q arithmetic for q = 8380417 and the NTT (FIPS 204 §7.5, Algorithms 41–42).
//! Coefficients are u32 values kept in [0, q). Every `%` divides by the constant q.

/// The modulus q = 2^23 − 2^13 + 1.
pub const Q: u32 = 8_380_417;
/// Number of coefficients.
pub const N: usize = 256;
/// A polynomial (or its NTT image) with coefficients in [0, q).
pub type Poly = [u32; N];

// ct: secret
/// a + b mod q, branch-free.
#[inline]
pub fn add(a: u32, b: u32) -> u32 {
    csub(a + b)
}

// ct: secret
/// a − b mod q, branch-free.
#[inline]
pub fn sub(a: u32, b: u32) -> u32 {
    csub(a + Q - b)
}

// ct: secret
/// a · b mod q.
#[inline]
pub fn mul(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
}

// ct: secret
/// r − q if r ≥ q, for r < 2q, using a mask instead of a branch.
#[inline]
fn csub(r: u32) -> u32 {
    let t = r.wrapping_sub(Q);
    t.wrapping_add(Q & 0u32.wrapping_sub(t >> 31))
}

// ct: secret
/// Map a signed integer to [0, q).
#[inline]
pub fn from_i64(x: i64) -> u32 {
    // `%` by the constant q compiles to a multiply; the sign fix-up is a mask, not a branch.
    let r = x % Q as i64; // in (−q, q)
    (r + (Q as i64 & (r >> 63))) as u32
}

// ct: secret
/// The representative of x in (−(q−1)/2, (q−1)/2], branch-free.
#[inline]
pub fn centered(x: u32) -> i32 {
    // mask is all ones when x > (q−1)/2.
    let mask = (((Q - 1) / 2).wrapping_sub(x) as i32) >> 31;
    x as i32 - (Q as i32 & mask)
}

// ct: secret
/// |x mod± q|.
#[inline]
pub fn abs_centered(x: u32) -> u32 {
    let c = centered(x);
    let sign = c >> 31; // all ones if negative
    ((c ^ sign) - sign) as u32
}

/// max(a, b) for a, b < 2^31, with a mask instead of a comparison branch.
// ct: secret
#[inline]
fn ct_max(a: u32, b: u32) -> u32 {
    let b_bigger = 0u32.wrapping_sub(a.wrapping_sub(b) >> 31); // all ones if a < b
    a ^ ((a ^ b) & b_bigger)
}

/// a^e mod q, for building constant tables.
pub const fn pow(a: u32, mut e: u32) -> u32 {
    let q = Q as u64;
    let mut base = a as u64 % q;
    let mut acc = 1u64;
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * base % q;
        }
        base = base * base % q;
        e >>= 1;
    }
    acc as u32
}

/// ZETAS[m] = 1753^BitRev8(m) mod q (FIPS 204 Appendix B).
pub const ZETAS: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut m = 0;
    while m < 256 {
        t[m] = pow(1753, (m as u8).reverse_bits() as u32);
        m += 1;
    }
    t
};

/// 256^-1 mod q, so that NTT^-1 ∘ NTT is the identity.
const N_INV: u32 = pow(256, Q - 2);

/// Algorithm 41: NTT, in place.
pub fn ntt(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        for start in (0..N).step_by(2 * len) {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
        }
        len /= 2;
    }
}

/// Algorithm 42: inverse NTT, in place.
pub fn ntt_inv(w: &mut Poly) {
    let mut m = 256;
    let mut len = 1;
    while len < 256 {
        for start in (0..N).step_by(2 * len) {
            m -= 1;
            let z = Q - ZETAS[m]; // −zeta
            for j in start..start + len {
                let t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = mul(*c, N_INV);
    }
}

// ct: secret
/// Pointwise product of two NTT images (Algorithm 45, MultiplyNTT).
pub fn pointwise(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| mul(a[i], b[i]))
}

/// Coefficient-wise sum.
pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| add(a[i], b[i]))
}

/// Coefficient-wise difference.
pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| sub(a[i], b[i]))
}

// ct: secret
/// Infinity norm ‖w‖∞ of a vector of polynomials, using centered representatives.
/// Computed over every coefficient with no early exit.
pub fn inf_norm(v: &[Poly]) -> u32 {
    v.iter()
        .flatten()
        .fold(0, |m, &c| ct_max(m, abs_centered(c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo(seed: u64) -> Poly {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        core::array::from_fn(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s % Q as u64) as u32
        })
    }

    #[test]
    fn root_of_unity_and_inverse() {
        assert_eq!(pow(1753, 256), Q - 1); // 1753 has order exactly 512
        assert_eq!(pow(1753, 512), 1);
        assert_eq!(mul(N_INV, 256), 1);
        assert_eq!(ZETAS[0], 1);
    }

    #[test]
    fn inverse_undoes_forward() {
        for seed in 0..10 {
            let f = pseudo(seed);
            let mut g = f;
            ntt(&mut g);
            ntt_inv(&mut g);
            assert_eq!(f, g);
        }
    }

    #[test]
    fn ntt_product_is_negacyclic_product() {
        for seed in 0..3 {
            let (f, g) = (pseudo(seed), pseudo(seed + 50));
            let mut want = [0u32; N];
            for (i, &fi) in f.iter().enumerate() {
                for (j, &gj) in g.iter().enumerate() {
                    let p = mul(fi, gj);
                    let k = (i + j) % N;
                    want[k] = if i + j < N {
                        add(want[k], p)
                    } else {
                        sub(want[k], p)
                    };
                }
            }
            let (mut fh, mut gh) = (f, g);
            ntt(&mut fh);
            ntt(&mut gh);
            let mut h = pointwise(&fh, &gh);
            ntt_inv(&mut h);
            assert_eq!(h, want);
        }
    }

    #[test]
    fn branch_free_helpers_match_the_obvious_versions() {
        for x in [
            0i64,
            1,
            -1,
            Q as i64 - 1,
            -(Q as i64) + 1,
            Q as i64,
            -(Q as i64),
            3 * Q as i64 + 5,
            -7 * Q as i64 - 3,
            1 << 40,
            -(1 << 40),
        ] {
            assert_eq!(from_i64(x), x.rem_euclid(Q as i64) as u32, "from_i64({x})");
        }
        for x in (0..Q)
            .step_by(4099)
            .chain([0, 1, (Q - 1) / 2, Q.div_ceil(2), Q - 1])
        {
            assert_eq!(
                abs_centered(x),
                centered(x).unsigned_abs(),
                "abs_centered({x})"
            );
        }
        for (a, b) in [
            (0, 0),
            (0, 1),
            (1, 0),
            (5, 5),
            (1 << 30, 3),
            (3, (1 << 31) - 1),
        ] {
            assert_eq!(ct_max(a, b), a.max(b), "ct_max({a}, {b})");
        }
        let v = vec![
            [0u32; N],
            core::array::from_fn(|i| if i == 77 { Q - 12345 } else { i as u32 }),
        ];
        assert_eq!(inf_norm(&v), 12345);
    }

    #[test]
    fn centered_representatives() {
        assert_eq!(centered(0), 0);
        assert_eq!(centered((Q - 1) / 2), ((Q - 1) / 2) as i32);
        assert_eq!(centered((Q - 1) / 2 + 1), -(((Q - 1) / 2) as i32));
        assert_eq!(centered(Q - 1), -1);
        for x in (0..Q).step_by(9973) {
            assert_eq!(from_i64(centered(x) as i64), x);
        }
    }
}

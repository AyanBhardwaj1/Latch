//! Bit packing and the key/signature encodings (FIPS 204 §7.1–7.2, Algorithms 16–28).

use super::field::{N, Poly, Q};
use super::params::{Params, bitlen};
use super::rounding::D;

// ct: secret
/// Pack values (each < 2^bits) little-endian, bit by bit, as SimpleBitPack does.
fn pack(values: &[u32], bits: u32, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut n = 0;
    for &v in values {
        acc |= (v as u64) << n;
        n += bits;
        while n >= 8 {
            // public: depends only on the bit width
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    }
    debug_assert_eq!(n, 0, "256 coefficients always fill whole bytes");
}

// ct: secret
fn unpack(bytes: &[u8], bits: u32) -> Poly {
    debug_assert_eq!(bytes.len(), 32 * bits as usize);
    let mut f = [0u32; N];
    let mut acc: u64 = 0;
    let mut n = 0;
    let mut it = bytes.iter();
    for c in f.iter_mut() {
        while n < bits {
            // public: depends only on the bit width
            acc |= (*it.next().expect("length checked") as u64) << n;
            n += 8;
        }
        *c = (acc & ((1 << bits) - 1)) as u32;
        acc >>= bits;
        n -= bits;
    }
    f
}

/// Algorithm 16: SimpleBitPack(w, b), coefficients in [0, b].
pub fn simple_bit_pack(w: &Poly, b: u32, out: &mut Vec<u8>) {
    pack(w, bitlen(b), out);
}

// ct: secret
/// Algorithm 17: BitPack(w, a, b), coefficients in [−a, b] (stored mod q).
pub fn bit_pack(w: &Poly, a: u32, b: u32, out: &mut Vec<u8>) {
    let shifted = w.map(|c| super::field::sub(b, c));
    pack(&shifted, bitlen(a + b), out);
}

/// Algorithm 18: SimpleBitUnpack.
pub fn simple_bit_unpack(v: &[u8], b: u32) -> Poly {
    unpack(v, bitlen(b))
}

// ct: secret
/// Algorithm 19: BitUnpack. Result coefficients are b − (packed value), mod q.
pub fn bit_unpack(v: &[u8], a: u32, b: u32) -> Poly {
    unpack(v, bitlen(a + b)).map(|u| super::field::from_i64(b as i64 - u as i64))
}

/// Algorithm 20: HintBitPack.
pub fn hint_bit_pack(p: &Params, h: &[Poly], out: &mut Vec<u8>) {
    let mut y = vec![0u8; p.omega + p.k];
    let mut index = 0;
    for (i, hi) in h.iter().enumerate() {
        for (j, &bit) in hi.iter().enumerate() {
            if bit != 0 {
                y[index] = j as u8;
                index += 1;
            }
        }
        y[p.omega + i] = index as u8;
    }
    out.extend(y);
}

/// Algorithm 21: HintBitUnpack. None for a malformed hint (the spec's ⊥). Public data only.
pub fn hint_bit_unpack(p: &Params, y: &[u8]) -> Option<Vec<Poly>> {
    let mut h = vec![[0u32; N]; p.k];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let end = y[p.omega + i] as usize;
        if end < index || end > p.omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            hi[y[index] as usize] = 1;
            index += 1;
        }
    }
    if y[index..p.omega].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// Algorithm 22: pkEncode(ρ, t1).
pub fn pk_encode(p: &Params, rho: &[u8; 32], t1: &[Poly]) -> Vec<u8> {
    let mut pk = Vec::with_capacity(p.pk_len());
    pk.extend_from_slice(rho);
    for t in t1 {
        simple_bit_pack(t, (1 << p.t1_bits()) - 1, &mut pk);
    }
    pk
}

/// Algorithm 23: pkDecode. The caller checks the length.
pub fn pk_decode(p: &Params, pk: &[u8]) -> ([u8; 32], Vec<Poly>) {
    let rho = pk[..32].try_into().expect("length checked");
    let width = 32 * p.t1_bits() as usize;
    let t1 = pk[32..]
        .chunks(width)
        .map(|c| simple_bit_unpack(c, (1 << p.t1_bits()) - 1))
        .collect();
    (rho, t1)
}

/// The decoded private key: (ρ, K, tr, s1, s2, t0).
pub struct SecretParts {
    /// Public seed ρ for A.
    pub rho: [u8; 32],
    /// Signing seed K.
    pub key: [u8; 32],
    /// tr = H(pk).
    pub tr: [u8; 64],
    /// Secret vector s1 (l polynomials).
    pub s1: Vec<Poly>,
    /// Secret vector s2 (k polynomials).
    pub s2: Vec<Poly>,
    /// Low bits t0 of t (k polynomials).
    pub t0: Vec<Poly>,
}

/// Algorithm 24: skEncode.
pub fn sk_encode(p: &Params, s: &SecretParts) -> Vec<u8> {
    let mut sk = Vec::with_capacity(p.sk_len());
    sk.extend_from_slice(&s.rho);
    sk.extend_from_slice(&s.key);
    sk.extend_from_slice(&s.tr);
    for f in s.s1.iter().chain(&s.s2) {
        bit_pack(f, p.eta, p.eta, &mut sk);
    }
    for f in &s.t0 {
        bit_pack(f, (1 << (D - 1)) - 1, 1 << (D - 1), &mut sk);
    }
    sk
}

/// Algorithm 25: skDecode. The caller checks the length.
pub fn sk_decode(p: &Params, sk: &[u8]) -> SecretParts {
    let ew = 32 * p.eta_bits() as usize;
    let tw = 32 * D as usize;
    let mut at = 128;
    let mut take = |n: usize| {
        let s = &sk[at..at + n];
        at += n;
        s
    };
    let s1 = (0..p.l)
        .map(|_| bit_unpack(take(ew), p.eta, p.eta))
        .collect();
    let s2 = (0..p.k)
        .map(|_| bit_unpack(take(ew), p.eta, p.eta))
        .collect();
    let t0 = (0..p.k)
        .map(|_| bit_unpack(take(tw), (1 << (D - 1)) - 1, 1 << (D - 1)))
        .collect();
    SecretParts {
        rho: sk[..32].try_into().expect("32"),
        key: sk[32..64].try_into().expect("32"),
        tr: sk[64..128].try_into().expect("64"),
        s1,
        s2,
        t0,
    }
}

/// Algorithm 26: sigEncode(c̃, z, h).
pub fn sig_encode(p: &Params, ctilde: &[u8], z: &[Poly], h: &[Poly]) -> Vec<u8> {
    let mut sig = Vec::with_capacity(p.sig_len());
    sig.extend_from_slice(ctilde);
    for f in z {
        bit_pack(f, p.gamma1 - 1, p.gamma1, &mut sig);
    }
    hint_bit_pack(p, h, &mut sig);
    sig
}

/// Algorithm 27: sigDecode. None if the hint is malformed. The caller checks the length.
pub fn sig_decode(p: &Params, sig: &[u8]) -> Option<(Vec<u8>, Vec<Poly>, Vec<Poly>)> {
    let cl = p.ctilde_len();
    let zw = 32 * p.z_bits() as usize;
    let z = sig[cl..cl + p.l * zw]
        .chunks(zw)
        .map(|c| bit_unpack(c, p.gamma1 - 1, p.gamma1))
        .collect();
    let h = hint_bit_unpack(p, &sig[cl + p.l * zw..])?;
    Some((sig[..cl].to_vec(), z, h))
}

/// Algorithm 28: w1Encode.
pub fn w1_encode(p: &Params, w1: &[Poly]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * p.k * p.w1_bits() as usize);
    for f in w1 {
        simple_bit_pack(f, (Q - 1) / (2 * p.gamma2) - 1, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::field::from_i64;
    use super::super::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use super::*;

    fn ramp(lo: i64, hi: i64, salt: i64) -> Poly {
        core::array::from_fn(|i| from_i64(lo + (i as i64 * 7919 + salt).rem_euclid(hi - lo + 1)))
    }

    #[test]
    fn bit_pack_roundtrips_at_every_range_used() {
        for (a, b) in [
            (2, 2),
            (4, 4),
            (4095, 4096),
            ((1 << 17) - 1, 1 << 17),
            ((1 << 19) - 1, 1 << 19),
        ] {
            let w = ramp(-(a as i64), b as i64, 3);
            let mut out = Vec::new();
            bit_pack(&w, a, b, &mut out);
            assert_eq!(out.len(), 32 * bitlen(a + b) as usize);
            assert_eq!(bit_unpack(&out, a, b), w, "a={a} b={b}");
        }
        for b in [1023, 15, 43] {
            let w = ramp(0, b as i64, 5);
            let mut out = Vec::new();
            simple_bit_pack(&w, b, &mut out);
            assert_eq!(simple_bit_unpack(&out, b), w);
        }
    }

    #[test]
    fn hint_pack_roundtrips_and_rejects_malformed() {
        let p = ML_DSA_44;
        let mut h = vec![[0u32; N]; p.k];
        h[0][3] = 1;
        h[0][200] = 1;
        h[2][0] = 1;
        let mut y = Vec::new();
        hint_bit_pack(&p, &h, &mut y);
        assert_eq!(y.len(), p.omega + p.k);
        assert_eq!(hint_bit_unpack(&p, &y), Some(h));

        let mut unordered = y.clone();
        unordered.swap(0, 1); // indices must strictly increase within a polynomial
        assert_eq!(hint_bit_unpack(&p, &unordered), None);
        let mut too_many = y.clone();
        too_many[p.omega] = (p.omega + 1) as u8;
        assert_eq!(hint_bit_unpack(&p, &too_many), None);
        let mut trailing = y.clone();
        trailing[p.omega - 1] = 9; // unused slots must be zero
        assert_eq!(hint_bit_unpack(&p, &trailing), None);
        let mut shrinking = y;
        shrinking[p.omega + 3] = 1; // cumulative counts can't go down
        assert_eq!(hint_bit_unpack(&p, &shrinking), None);
    }

    #[test]
    fn encodings_have_spec_lengths() {
        for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            let zero = vec![[0u32; N]; p.k.max(p.l)];
            let pk = pk_encode(&p, &[0; 32], &zero[..p.k]);
            assert_eq!(pk.len(), p.pk_len());
            let parts = SecretParts {
                rho: [0; 32],
                key: [0; 32],
                tr: [0; 64],
                s1: zero[..p.l].to_vec(),
                s2: zero[..p.k].to_vec(),
                t0: zero[..p.k].to_vec(),
            };
            assert_eq!(sk_encode(&p, &parts).len(), p.sk_len());
            let sig = sig_encode(&p, &vec![0; p.ctilde_len()], &zero[..p.l], &zero[..p.k]);
            assert_eq!(sig.len(), p.sig_len());
        }
    }
}

//! K-PKE, the CPA-secure encryption scheme under ML-KEM (FIPS 203 §5, Algorithms 13–15).

use super::encode::{byte_decode, byte_encode, compress, decompress};
use super::field::{add, sub};
use super::hash::g;
use super::ntt::{multiply_ntts, ntt, ntt_inv};
use super::params::Params;
use super::sample::{prf, sample_ntt, sample_poly_cbd};
use super::{N, Poly};

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| add(a[i], b[i]))
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| sub(a[i], b[i]))
}

/// Sum over j of a[j] ∘ b[j] in the NTT domain.
fn dot_ntt(a: &[Poly], b: &[Poly]) -> Poly {
    a.iter().zip(b).fold([0u16; N], |acc, (x, y)| {
        poly_add(&acc, &multiply_ntts(x, y))
    })
}

/// Â[i][j] = SampleNTT(rho ‖ j ‖ i). Derived from public data only.
fn expand_a(p: &Params, rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..p.k)
        .map(|i| {
            (0..p.k)
                .map(|j| sample_ntt(rho, j as u8, i as u8))
                .collect()
        })
        .collect()
}

fn cbd_vec(eta: u32, seed: &[u8; 32], n: &mut u8, k: usize) -> Vec<Poly> {
    (0..k)
        .map(|_| {
            let f = sample_poly_cbd(&prf(eta, seed, *n), eta);
            *n += 1;
            f
        })
        .collect()
}

/// Algorithm 13: K-PKE.KeyGen(d). Returns (ek_PKE, dk_PKE).
pub fn keygen(p: &Params, d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (rho, sigma) = g(&[d, &[p.k as u8]]);
    let a = expand_a(p, &rho);
    let mut n = 0u8;
    let mut s = cbd_vec(p.eta1, &sigma, &mut n, p.k);
    let mut e = cbd_vec(p.eta1, &sigma, &mut n, p.k);
    s.iter_mut().for_each(ntt);
    e.iter_mut().for_each(ntt);
    let mut ek = Vec::with_capacity(p.ek_len());
    for i in 0..p.k {
        let t = poly_add(&dot_ntt(&a[i], &s), &e[i]);
        ek.extend(byte_encode(&t, 12));
    }
    ek.extend_from_slice(&rho);
    let dk = s.iter().flat_map(|f| byte_encode(f, 12)).collect();
    (ek, dk)
}

/// Algorithm 14: K-PKE.Encrypt(ek, m, r). `ek` must already have passed the §7.2 checks.
pub fn encrypt(p: &Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    let k = p.k;
    let t: Vec<Poly> = ek[..384 * k]
        .chunks(384)
        .map(|c| byte_decode(c, 12))
        .collect();
    let rho: [u8; 32] = ek[384 * k..]
        .try_into()
        .expect("ek length checked by caller");
    let a = expand_a(p, &rho);
    let mut n = 0u8;
    let mut y = cbd_vec(p.eta1, r, &mut n, k);
    let e1 = cbd_vec(p.eta2, r, &mut n, k);
    let e2 = sample_poly_cbd(&prf(p.eta2, r, n), p.eta2);
    y.iter_mut().for_each(ntt);

    let mut c = Vec::with_capacity(p.ct_len());
    for i in 0..k {
        // (Â^T ∘ ŷ)[i] = sum over j of Â[j][i] ∘ ŷ[j]
        let col: Vec<Poly> = (0..k).map(|j| a[j][i]).collect();
        let mut u = dot_ntt(&col, &y);
        ntt_inv(&mut u);
        let u = poly_add(&u, &e1[i]);
        c.extend(byte_encode(&u.map(|x| compress(x, p.du)), p.du));
    }
    let mu = byte_decode(m, 1).map(|b| decompress(b, 1));
    let mut v = dot_ntt(&t, &y);
    ntt_inv(&mut v);
    let v = poly_add(&poly_add(&v, &e2), &mu);
    c.extend(byte_encode(&v.map(|x| compress(x, p.dv)), p.dv));
    c
}

/// Algorithm 15: K-PKE.Decrypt(dk, c).
pub fn decrypt(p: &Params, dk: &[u8], c: &[u8]) -> [u8; 32] {
    let k = p.k;
    let split = 32 * p.du as usize * k;
    let mut u: Vec<Poly> = c[..split]
        .chunks(32 * p.du as usize)
        .map(|b| byte_decode(b, p.du).map(|x| decompress(x, p.du)))
        .collect();
    let v = byte_decode(&c[split..], p.dv).map(|x| decompress(x, p.dv));
    let s: Vec<Poly> = dk.chunks(384).map(|b| byte_decode(b, 12)).collect();
    u.iter_mut().for_each(ntt);
    let mut su = dot_ntt(&s, &u);
    ntt_inv(&mut su);
    let w = poly_sub(&v, &su);
    let mut m = [0u8; 32];
    m.copy_from_slice(&byte_encode(&w.map(|x| compress(x, 1)), 1));
    m
}

#[cfg(test)]
mod tests {
    use super::super::params::{ML_KEM_512, ML_KEM_768, ML_KEM_1024};
    use super::*;

    #[test]
    fn decrypt_inverts_encrypt_for_every_parameter_set() {
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            for seed in 0..4u8 {
                let (ek, dk) = keygen(&p, &[seed; 32]);
                assert_eq!((ek.len(), dk.len()), (p.ek_len(), 384 * p.k));
                let m: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ seed);
                let c = encrypt(&p, &ek, &m, &[seed.wrapping_add(100); 32]);
                assert_eq!(c.len(), p.ct_len());
                assert_eq!(decrypt(&p, &dk, &c), m, "{} seed {seed}", p.name);
            }
        }
    }
}

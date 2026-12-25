//! ML-DSA key generation, signing and verification (FIPS 204 §5–6, Algorithms 1–8).

use super::encode::{
    SecretParts, pk_decode, pk_encode, sig_decode, sig_encode, sk_decode, sk_encode, w1_encode,
};
use super::field::{N, Poly, Q, inf_norm, ntt, ntt_inv, pointwise, poly_add, poly_sub};
use super::params::Params;
use super::rounding::{D, high_bits, low_bits, make_hint, power2round, use_hint};
use super::sample::{expand_a, expand_mask, expand_s, sample_in_ball, shake256};
use crate::ct;
use core::fmt;

/// Why an input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key has the wrong length for its parameter set.
    Length,
    /// The context string is longer than 255 bytes.
    ContextTooLong,
    /// The operating system's random number generator failed.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Length => "wrong key length for this parameter set",
            Error::ContextTooLong => "context string longer than 255 bytes",
            Error::Rng => "system random number generator failed",
        })
    }
}

impl std::error::Error for Error {}

/// What is signed: a message M′ (hashed with tr into μ inside), or a precomputed μ.
#[derive(Clone, Copy, Debug)]
pub enum Input<'a> {
    /// M′ as given to ML-DSA.Sign_internal / Verify_internal.
    Message(&'a [u8]),
    /// μ = H(tr ‖ M′, 64), computed by the caller ("external μ").
    Mu(&'a [u8; 64]),
}

/// A public verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    params: Params,
    bytes: Vec<u8>,
}

/// A private signing key. Its bytes are overwritten on drop (best effort).
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKey {
    params: Params,
    bytes: Vec<u8>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({}, <secret>)", self.params.name)
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.bytes.iter_mut().for_each(|b| *b = 0);
        core::hint::black_box(&self.bytes);
    }
}

fn ntt_vec(v: &[Poly]) -> Vec<Poly> {
    v.iter()
        .map(|f| {
            let mut g = *f;
            ntt(&mut g);
            g
        })
        .collect()
}

fn inv_vec(v: Vec<Poly>) -> Vec<Poly> {
    v.into_iter()
        .map(|mut f| {
            ntt_inv(&mut f);
            f
        })
        .collect()
}

/// Â ∘ v̂ (matrix–vector product in the NTT domain).
fn mat_vec(a: &[Vec<Poly>], v: &[Poly]) -> Vec<Poly> {
    a.iter()
        .map(|row| {
            row.iter()
                .zip(v)
                .fold([0u32; N], |acc, (x, y)| poly_add(&acc, &pointwise(x, y)))
        })
        .collect()
}

/// c ∘ v̂ for every entry, then back out of the NTT domain.
fn scale_inv(c: &Poly, v: &[Poly]) -> Vec<Poly> {
    inv_vec(v.iter().map(|f| pointwise(c, f)).collect())
}

/// Verification's bound on the response: ‖z‖∞ < γ1 − β (Algorithm 8, line 13). NIST's vectors
/// never isolate this check, since a tampered z also breaks the c̃ comparison, so it's tested
/// on its own below.
fn z_in_bounds(p: &Params, z: &[Poly]) -> bool {
    inf_norm(z) < p.gamma1 - p.beta()
}

fn mu_from(tr: &[u8; 64], input: Input<'_>) -> [u8; 64] {
    match input {
        Input::Message(m) => {
            let mut mu = [0u8; 64];
            shake256(&[tr, m], &mut mu);
            mu
        }
        Input::Mu(mu) => *mu,
    }
}

/// M′ = 0 ‖ |ctx| ‖ ctx ‖ M for pure (non-prehash) ML-DSA (Algorithms 2 and 3).
fn pure_message(ctx: &[u8], m: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong)?;
    let mut out = Vec::with_capacity(2 + ctx.len() + m.len());
    out.extend_from_slice(&[0, len]);
    out.extend_from_slice(ctx);
    out.extend_from_slice(m);
    Ok(out)
}

/// Algorithm 6: ML-DSA.KeyGen_internal(ξ). Deterministic, for known-answer tests.
pub fn keygen_internal(params: Params, xi: &[u8; 32]) -> (VerifyingKey, SigningKey) {
    let p = &params;
    let mut seeds = [0u8; 128];
    shake256(&[xi, &[p.k as u8, p.l as u8]], &mut seeds);
    let rho: [u8; 32] = seeds[..32].try_into().expect("32");
    let rho_prime: [u8; 64] = seeds[32..96].try_into().expect("64");
    let key: [u8; 32] = seeds[96..].try_into().expect("32");

    let a = expand_a(p, &rho);
    let (s1, s2) = expand_s(p, &rho_prime);
    let as1 = inv_vec(mat_vec(&a, &ntt_vec(&s1)));
    let t: Vec<Poly> = as1.iter().zip(&s2).map(|(x, y)| poly_add(x, y)).collect();
    let (t1, t0): (Vec<Poly>, Vec<Poly>) = t
        .iter()
        .map(|f| {
            let parts = f.map(power2round);
            (
                parts.map(|(hi, _)| hi),
                parts.map(|(_, lo)| super::field::from_i64(lo as i64)),
            )
        })
        .unzip();
    let pk = pk_encode(p, &rho, &t1);
    let mut tr = [0u8; 64];
    shake256(&[&pk], &mut tr);
    let sk = sk_encode(
        p,
        &SecretParts {
            rho,
            key,
            tr,
            s1,
            s2,
            t0,
        },
    );
    seeds.iter_mut().for_each(|b| *b = 0);
    (
        VerifyingKey { params, bytes: pk },
        SigningKey { params, bytes: sk },
    )
}

/// Algorithm 1: ML-DSA.KeyGen, with fresh randomness from the operating system.
pub fn keygen(params: Params) -> Result<(VerifyingKey, SigningKey), Error> {
    let mut xi = [0u8; 32];
    getrandom::fill(&mut xi).map_err(|_| Error::Rng)?;
    let out = keygen_internal(params, &xi);
    xi.iter_mut().for_each(|b| *b = 0);
    Ok(out)
}

impl SigningKey {
    /// Parse a private key. Only the length is checked: FIPS 204 has no private-key check.
    pub fn from_bytes(params: Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.sk_len() {
            return Err(Error::Length);
        }
        Ok(Self {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The key's encoding. Secret.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Algorithm 7: ML-DSA.Sign_internal(sk, M′, rnd). `rnd` is 32 random bytes for hedged
    /// signing, or all zeros for the deterministic variant.
    pub fn sign_internal(&self, input: Input<'_>, rnd: &[u8; 32]) -> Vec<u8> {
        let p = &self.params;
        let s = sk_decode(p, &self.bytes);
        let (s1h, s2h, t0h) = (ntt_vec(&s.s1), ntt_vec(&s.s2), ntt_vec(&s.t0));
        let a = expand_a(p, &s.rho);
        let mu = mu_from(&s.tr, input);
        let mut rho2 = [0u8; 64];
        shake256(&[&s.key, rnd, &mu], &mut rho2);

        let (gamma1, gamma2, beta) = (p.gamma1, p.gamma2, p.beta());
        let mut kappa: u16 = 0;
        // Rejection sampling: the number of attempts is not secret (FIPS 204 §3.6.2), and each
        // rejected attempt is discarded whole, so the loop and its checks may branch.
        loop {
            let y = expand_mask(p, &rho2, kappa);
            kappa += p.l as u16;
            let w = inv_vec(mat_vec(&a, &ntt_vec(&y)));
            let w1: Vec<Poly> = w.iter().map(|f| f.map(|c| high_bits(c, gamma2))).collect();
            let mut ctilde = vec![0u8; p.ctilde_len()];
            shake256(&[&mu, &w1_encode(p, &w1)], &mut ctilde);
            let mut c = sample_in_ball(p, &ctilde);
            ntt(&mut c);

            let cs1 = scale_inv(&c, &s1h);
            let cs2 = scale_inv(&c, &s2h);
            let z: Vec<Poly> = y.iter().zip(&cs1).map(|(a, b)| poly_add(a, b)).collect();
            let w_cs2: Vec<Poly> = w.iter().zip(&cs2).map(|(a, b)| poly_sub(a, b)).collect();
            let r0: Vec<Poly> = w_cs2
                .iter()
                .map(|f| f.map(|c| low_bits(c, gamma2)))
                .collect();
            if inf_norm(&z) >= gamma1 - beta || inf_norm(&r0) >= gamma2 - beta {
                continue;
            }
            let ct0 = scale_inv(&c, &t0h);
            let h: Vec<Poly> = ct0
                .iter()
                .zip(&w_cs2)
                .map(|(ct, wc)| {
                    core::array::from_fn(|i| {
                        let neg = (Q - ct[i]) % Q;
                        make_hint(neg, super::field::add(wc[i], ct[i]), gamma2)
                    })
                })
                .collect();
            let ones: u32 = h.iter().flatten().sum();
            if inf_norm(&ct0) >= gamma2 || ones as usize > p.omega {
                continue;
            }
            rho2.iter_mut().for_each(|b| *b = 0);
            return sig_encode(p, &ctilde, &z, &h);
        }
    }

    /// Algorithm 2: ML-DSA.Sign (pure, hedged). `ctx` is an optional context string ≤ 255 bytes.
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let m = pure_message(ctx, message)?;
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).map_err(|_| Error::Rng)?;
        Ok(self.sign_internal(Input::Message(&m), &rnd))
    }

    /// Pure ML-DSA.Sign with rnd = 0 (the deterministic variant, §3.4).
    pub fn sign_deterministic(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let m = pure_message(ctx, message)?;
        Ok(self.sign_internal(Input::Message(&m), &[0; 32]))
    }
}

impl VerifyingKey {
    /// Parse a public key. Only the length is checked: every encoding of that length is valid.
    pub fn from_bytes(params: Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.pk_len() {
            return Err(Error::Length);
        }
        Ok(Self {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The key's encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Algorithm 8: ML-DSA.Verify_internal(pk, M′, σ). Everything here is public.
    pub fn verify_internal(&self, input: Input<'_>, sig: &[u8]) -> bool {
        let p = &self.params;
        if sig.len() != p.sig_len() {
            return false;
        }
        let (rho, t1) = pk_decode(p, &self.bytes);
        let Some((ctilde, z, h)) = sig_decode(p, sig) else {
            return false;
        };
        if !z_in_bounds(p, &z) {
            return false;
        }
        let a = expand_a(p, &rho);
        let mut tr = [0u8; 64];
        shake256(&[&self.bytes], &mut tr);
        let mu = mu_from(&tr, input);
        let mut c = sample_in_ball(p, &ctilde);
        ntt(&mut c);
        let az = mat_vec(&a, &ntt_vec(&z));
        let t1d: Vec<Poly> = t1.iter().map(|f| f.map(|x| x << D)).collect();
        let ct1: Vec<Poly> = ntt_vec(&t1d).iter().map(|f| pointwise(&c, f)).collect();
        let w_approx = inv_vec(az.iter().zip(&ct1).map(|(x, y)| poly_sub(x, y)).collect());
        let w1: Vec<Poly> = w_approx
            .iter()
            .zip(&h)
            .map(|(w, hi)| core::array::from_fn(|i| use_hint(hi[i], w[i], p.gamma2)))
            .collect();
        let mut ctilde2 = vec![0u8; p.ctilde_len()];
        shake256(&[&mu, &w1_encode(p, &w1)], &mut ctilde2);
        ct::eq_mask(&ctilde, &ctilde2) == 0xff
    }

    /// Algorithm 3: ML-DSA.Verify (pure). Returns false for a context over 255 bytes.
    pub fn verify(&self, message: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        match pure_message(ctx, message) {
            Ok(m) => self.verify_internal(Input::Message(&m), sig),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use super::*;

    #[test]
    fn sign_then_verify_for_every_parameter_set() {
        for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            let (vk, sk) = keygen(p).unwrap();
            assert_eq!(
                (vk.as_bytes().len(), sk.as_bytes().len()),
                (p.pk_len(), p.sk_len())
            );
            let sig = sk.sign(b"firmware v1.2.3", b"latch").unwrap();
            assert_eq!(sig.len(), p.sig_len());
            assert!(vk.verify(b"firmware v1.2.3", b"latch", &sig), "{}", p.name);
            assert!(
                !vk.verify(b"firmware v1.2.4", b"latch", &sig),
                "message bound"
            );
            assert!(
                !vk.verify(b"firmware v1.2.3", b"other", &sig),
                "context bound"
            );
            let mut bad = sig.clone();
            bad[5] ^= 0x10;
            assert!(
                !vk.verify(b"firmware v1.2.3", b"latch", &bad),
                "tampered signature"
            );
            assert!(
                !vk.verify(b"firmware v1.2.3", b"latch", &sig[1..]),
                "short signature"
            );
        }
    }

    #[test]
    fn deterministic_signing_is_repeatable_and_hedged_is_not() {
        let (_, sk) = keygen_internal(ML_DSA_44, &[4; 32]);
        assert_eq!(
            sk.sign_deterministic(b"m", b"").unwrap(),
            sk.sign_deterministic(b"m", b"").unwrap()
        );
        assert_ne!(sk.sign(b"m", b"").unwrap(), sk.sign(b"m", b"").unwrap());
    }

    #[test]
    fn external_mu_equals_hashing_inside() {
        let (vk, sk) = keygen_internal(ML_DSA_65, &[8; 32]);
        let mut tr = [0u8; 64];
        shake256(&[vk.as_bytes()], &mut tr);
        let mut mu = [0u8; 64];
        shake256(&[&tr, b"hello"], &mut mu);
        let a = sk.sign_internal(Input::Message(b"hello"), &[1; 32]);
        let b = sk.sign_internal(Input::Mu(&mu), &[1; 32]);
        assert_eq!(a, b);
        assert!(vk.verify_internal(Input::Mu(&mu), &a));
    }

    #[test]
    fn z_bound_is_strict_at_gamma1_minus_beta() {
        let p = ML_DSA_44;
        let limit = p.gamma1 - p.beta();
        let mut z = vec![[0u32; N]; p.l];
        z[3][100] = limit - 1;
        assert!(z_in_bounds(&p, &z));
        z[3][100] = limit;
        assert!(!z_in_bounds(&p, &z));
        z[3][100] = Q - limit; // −(γ1 − β)
        assert!(!z_in_bounds(&p, &z));
        z[3][100] = Q - (limit - 1);
        assert!(z_in_bounds(&p, &z));
    }

    #[test]
    fn context_limit_and_key_lengths() {
        let (vk, sk) = keygen_internal(ML_DSA_44, &[0; 32]);
        assert_eq!(sk.sign(b"m", &[0; 256]), Err(Error::ContextTooLong));
        assert!(!vk.verify(b"m", &[0; 256], &[0; 2420]));
        assert_eq!(
            VerifyingKey::from_bytes(ML_DSA_65, vk.as_bytes()),
            Err(Error::Length)
        );
        assert_eq!(
            SigningKey::from_bytes(ML_DSA_44, &[0; 5]).unwrap_err(),
            Error::Length
        );
        assert_eq!(format!("{sk:?}"), "SigningKey(ML-DSA-44, <secret>)");
    }
}

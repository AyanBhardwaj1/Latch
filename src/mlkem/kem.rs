//! The ML-KEM key-encapsulation mechanism (FIPS 203 §6–7, Algorithms 16–21).

use super::encode::{byte_decode, byte_encode};
use super::hash::{g, h, j};
use super::kpke;
use super::params::Params;
use crate::ct;
use core::fmt;

/// A 32-byte shared secret.
pub type SharedKey = [u8; 32];

/// Why an input was refused. Decapsulation never fails on a well-formed but wrong ciphertext:
/// it returns a pseudorandom key instead (implicit rejection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key or ciphertext has the wrong length for the parameter set (§7.2 / §7.3 type check).
    Length,
    /// An encapsulation key holds a coefficient ≥ q (§7.2 modulus check).
    Modulus,
    /// A decapsulation key's stored H(ek) doesn't match its ek (§7.3 hash check).
    Hash,
    /// The operating system's random number generator failed.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Length => "wrong input length for this parameter set",
            Error::Modulus => "encapsulation key fails the modulus check",
            Error::Hash => "decapsulation key fails the hash check",
            Error::Rng => "system random number generator failed",
        })
    }
}

impl std::error::Error for Error {}

/// A checked encapsulation (public) key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationKey {
    params: Params,
    bytes: Vec<u8>,
}

/// A checked decapsulation (secret) key. Its bytes are overwritten on drop (best effort).
#[derive(Clone, PartialEq, Eq)]
pub struct DecapsulationKey {
    params: Params,
    bytes: Vec<u8>,
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DecapsulationKey({}, <secret>)", self.params.name)
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.bytes.iter_mut().for_each(|b| *b = 0);
        core::hint::black_box(&self.bytes);
    }
}

/// §7.2 input check for an encapsulation key: length, then ByteEncode12(ByteDecode12(t)) == t.
pub fn check_encapsulation_key(p: &Params, ek: &[u8]) -> Result<(), Error> {
    if ek.len() != p.ek_len() {
        return Err(Error::Length);
    }
    // ek is public, so an early exit here leaks nothing.
    for chunk in ek[..384 * p.k].chunks(384) {
        if byte_encode(&byte_decode(chunk, 12), 12) != chunk {
            return Err(Error::Modulus);
        }
    }
    Ok(())
}

/// §7.3 input check for a decapsulation key: length, then H(ek) stored inside it matches ek.
pub fn check_decapsulation_key(p: &Params, dk: &[u8]) -> Result<(), Error> {
    if dk.len() != p.dk_len() {
        return Err(Error::Length);
    }
    let k = p.k;
    // The comparison involves only the public ek and its hash.
    if h(&dk[384 * k..768 * k + 32]) != dk[768 * k + 32..768 * k + 64] {
        return Err(Error::Hash);
    }
    Ok(())
}

impl EncapsulationKey {
    /// Parse and check (§7.2) an encapsulation key.
    pub fn from_bytes(params: Params, bytes: &[u8]) -> Result<Self, Error> {
        check_encapsulation_key(&params, bytes)?;
        Ok(Self {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The key's encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Algorithm 17: ML-KEM.Encaps_internal, with caller-chosen randomness m.
    /// Only for testing against known-answer vectors; use [`Self::encapsulate`] otherwise.
    pub fn encapsulate_internal(&self, m: &[u8; 32]) -> (SharedKey, Vec<u8>) {
        let (key, r) = g(&[m, &h(&self.bytes)]);
        let c = kpke::encrypt(&self.params, &self.bytes, m, &r);
        (key, c)
    }

    /// Algorithm 20: ML-KEM.Encaps. Returns (shared key, ciphertext).
    pub fn encapsulate(&self) -> Result<(SharedKey, Vec<u8>), Error> {
        let mut m = [0u8; 32];
        getrandom::fill(&mut m).map_err(|_| Error::Rng)?;
        let out = self.encapsulate_internal(&m);
        m.iter_mut().for_each(|b| *b = 0);
        Ok(out)
    }
}

impl DecapsulationKey {
    /// Parse and check (§7.3) a decapsulation key.
    pub fn from_bytes(params: Params, bytes: &[u8]) -> Result<Self, Error> {
        check_decapsulation_key(&params, bytes)?;
        Ok(Self {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The key's encoding. Secret.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The matching encapsulation key, read out of the decapsulation key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let k = self.params.k;
        EncapsulationKey {
            params: self.params,
            bytes: self.bytes[384 * k..768 * k + 32].to_vec(),
        }
    }

    /// Algorithm 18 (with the §7.3 ciphertext length check): ML-KEM.Decaps.
    pub fn decapsulate(&self, c: &[u8]) -> Result<SharedKey, Error> {
        let p = &self.params;
        if c.len() != p.ct_len() {
            return Err(Error::Length);
        }
        let k = p.k;
        let dk_pke = &self.bytes[..384 * k];
        let ek_pke = &self.bytes[384 * k..768 * k + 32];
        let hash = &self.bytes[768 * k + 32..768 * k + 64];
        let z = &self.bytes[768 * k + 64..];

        let m = kpke::decrypt(p, dk_pke, c);
        let (mut key, r) = g(&[&m, hash]);
        let rejected = j(&[z, c]);
        let c2 = kpke::encrypt(p, ek_pke, &m, &r);
        // Implicit rejection: if c != c', return J(z ‖ c). Selected with masks, no branch.
        let same = ct::eq_mask(c, &c2);
        ct::select_into(&mut key, &rejected, !same);
        Ok(key)
    }
}

/// Algorithm 16: ML-KEM.KeyGen_internal(d, z). Deterministic, for known-answer tests.
pub fn keygen_internal(
    params: Params,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (EncapsulationKey, DecapsulationKey) {
    let (ek, dk_pke) = kpke::keygen(&params, d);
    let mut dk = dk_pke;
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h(&ek));
    dk.extend_from_slice(z);
    (
        EncapsulationKey { params, bytes: ek },
        DecapsulationKey { params, bytes: dk },
    )
}

/// Algorithm 19: ML-KEM.KeyGen, with fresh randomness from the operating system.
pub fn keygen(params: Params) -> Result<(EncapsulationKey, DecapsulationKey), Error> {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).map_err(|_| Error::Rng)?;
    let (d, z) = seed.split_at(32);
    let out = keygen_internal(params, d.try_into().expect("32"), z.try_into().expect("32"));
    seed.iter_mut().for_each(|b| *b = 0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::params::{ML_KEM_512, ML_KEM_768, ML_KEM_1024};
    use super::*;

    #[test]
    fn roundtrip_with_system_randomness() {
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            let (ek, dk) = keygen(p).unwrap();
            assert_eq!(dk.encapsulation_key(), ek);
            let (k1, c) = ek.encapsulate().unwrap();
            assert_eq!(dk.decapsulate(&c).unwrap(), k1, "{}", p.name);
        }
    }

    #[test]
    fn tampered_ciphertext_gives_the_implicit_rejection_key() {
        let p = ML_KEM_768;
        let (ek, dk) = keygen_internal(p, &[1; 32], &[2; 32]);
        let (k1, mut c) = ek.encapsulate_internal(&[3; 32]);
        c[0] ^= 1;
        let k2 = dk.decapsulate(&c).unwrap();
        assert_ne!(k2, k1);
        assert_eq!(k2, j(&[&[2u8; 32], &c])); // exactly J(z ‖ c)
    }

    #[test]
    fn input_checks_refuse_bad_lengths_modulus_and_hash() {
        let p = ML_KEM_512;
        let (ek, dk) = keygen_internal(p, &[5; 32], &[6; 32]);
        assert_eq!(
            EncapsulationKey::from_bytes(p, &ek.as_bytes()[1..]),
            Err(Error::Length)
        );
        assert_eq!(
            EncapsulationKey::from_bytes(ML_KEM_768, ek.as_bytes()),
            Err(Error::Length)
        );
        let mut bad = ek.as_bytes().to_vec();
        bad[0] = 0xff;
        bad[1] |= 0x0f; // first 12-bit coefficient = 4095 ≥ q
        assert_eq!(EncapsulationKey::from_bytes(p, &bad), Err(Error::Modulus));
        assert!(EncapsulationKey::from_bytes(p, ek.as_bytes()).is_ok());

        let mut bad_dk = dk.as_bytes().to_vec();
        bad_dk[768 * p.k + 40] ^= 1; // inside the stored H(ek)
        assert_eq!(
            DecapsulationKey::from_bytes(p, &bad_dk).unwrap_err(),
            Error::Hash
        );
        assert!(DecapsulationKey::from_bytes(p, dk.as_bytes()).is_ok());
        assert_eq!(dk.decapsulate(&[0u8; 10]), Err(Error::Length));
    }

    #[test]
    fn secret_key_debug_output_hides_bytes() {
        let (_, dk) = keygen_internal(ML_KEM_512, &[0; 32], &[0; 32]);
        assert_eq!(format!("{dk:?}"), "DecapsulationKey(ML-KEM-512, <secret>)");
    }
}

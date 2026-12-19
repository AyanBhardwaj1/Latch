//! ML-KEM (FIPS 203). Section and algorithm numbers in comments refer to FIPS 203 (Aug 2024).
//!
//! ```
//! use latch::mlkem::{keygen, ML_KEM_768};
//!
//! let (ek, dk) = keygen(ML_KEM_768)?;          // receiver
//! let (key, ciphertext) = ek.encapsulate()?;   // sender: send `ciphertext`
//! assert_eq!(dk.decapsulate(&ciphertext)?, key);
//! # Ok::<(), latch::mlkem::Error>(())
//! ```

pub mod encode;
pub mod field;
mod hash;
pub mod kem;
pub mod kpke;
pub mod ntt;
pub mod params;
pub mod sample;

pub use kem::{
    DecapsulationKey, EncapsulationKey, Error, SharedKey, check_decapsulation_key,
    check_encapsulation_key, keygen, keygen_internal,
};
pub use params::{ML_KEM_512, ML_KEM_768, ML_KEM_1024, Params};

/// The modulus q (FIPS 203 §2.4).
pub const Q: u16 = 3329;
/// Number of coefficients per polynomial.
pub const N: usize = 256;

/// A polynomial in R_q = Z_q[X]/(X^256 + 1), or its NTT representation in T_q.
/// Coefficients are always fully reduced to [0, q).
pub type Poly = [u16; N];

//! ML-KEM (FIPS 203). Section and algorithm numbers in comments refer to FIPS 203 (Aug 2024).

pub mod encode;
pub mod field;
pub mod ntt;
pub mod sample;

/// The modulus q (FIPS 203 §2.4).
pub const Q: u16 = 3329;
/// Number of coefficients per polynomial.
pub const N: usize = 256;

/// A polynomial in R_q = Z_q[X]/(X^256 + 1), or its NTT representation in T_q.
/// Coefficients are always fully reduced to [0, q).
pub type Poly = [u16; N];

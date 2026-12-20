//! ML-DSA (FIPS 204). Section and algorithm numbers in comments refer to FIPS 204 (Aug 2024).
//!
//! ```
//! use latch::mldsa::{keygen, ML_DSA_65};
//!
//! let (vk, sk) = keygen(ML_DSA_65)?;
//! let sig = sk.sign(b"firmware image bytes", b"latch-fw")?;
//! assert!(vk.verify(b"firmware image bytes", b"latch-fw", &sig));
//! # Ok::<(), latch::mldsa::Error>(())
//! ```
//!
//! Pure ML-DSA and the internal interface (including external μ) are implemented.
//! HashML-DSA (pre-hash) is not yet.

mod dsa;
pub mod encode;
pub mod field;
pub mod params;
pub mod rounding;
pub mod sample;

pub use dsa::{Error, Input, SigningKey, VerifyingKey, keygen, keygen_internal};
pub use params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};

//! Latch: post-quantum signatures and key encapsulation, implemented from the NIST specs,
//! for signing and verifying firmware updates.
//!
//! - [`mlkem`]: ML-KEM (FIPS 203): ML-KEM-512/768/1024, checked against NIST ACVP vectors.
//! - [`mldsa`]: ML-DSA (FIPS 204): ML-DSA-44/65/87, checked against NIST ACVP vectors.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod ct;
pub mod firmware;
pub mod mldsa;
pub mod mlkem;

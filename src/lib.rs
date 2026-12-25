//! Latch: post-quantum signatures and key encapsulation, implemented from the NIST specs,
//! for signing and verifying firmware updates.
//!
//! - [`mlkem`]: ML-KEM (FIPS 203): ML-KEM-512/768/1024, checked against NIST ACVP vectors.
//! - ML-DSA (FIPS 204): planned, see docs/ROADMAP.md.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod ct;
pub mod mlkem;

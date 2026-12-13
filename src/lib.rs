//! Latch: post-quantum signatures and key encapsulation, implemented from the NIST specs,
//! for signing and verifying firmware updates.
//!
//! - [`mlkem`]: ML-KEM (FIPS 203). Arithmetic layer done; K-PKE and the KEM are next.
//! - ML-DSA (FIPS 204): planned, see docs/ROADMAP.md.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod mlkem;

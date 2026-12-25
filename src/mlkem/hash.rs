//! The hash functions H, J and G (FIPS 203 §4.1).

use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};
use sha3::{Sha3_256, Sha3_512, Shake256};

/// H(s) = SHA3-256(s).
pub fn h(s: &[u8]) -> [u8; 32] {
    Sha3_256::digest(s).into()
}

/// J(s) = SHAKE256(s, 8·32), used for implicit rejection.
pub fn j(parts: &[&[u8]]) -> [u8; 32] {
    let mut x = Shake256::default();
    for p in parts {
        x.update(p);
    }
    let mut out = [0u8; 32];
    x.finalize_xof().read(&mut out);
    out
}

/// G(c) = SHA3-512(c), split into two 32-byte halves.
pub fn g(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut x = Sha3_512::new();
    for p in parts {
        Digest::update(&mut x, p);
    }
    let out = x.finalize();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

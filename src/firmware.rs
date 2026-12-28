//! Firmware signing with ML-DSA-65: a signed manifest that binds an image to a version and a
//! target, plus rollback protection. See docs/firmware.md for the format and threat model.
//!
//! ```
//! use latch::firmware::{self, Policy};
//!
//! let (vk, sk) = firmware::keygen()?;
//! let image = b"\x7fELF...firmware bytes...";
//! let manifest = firmware::sign(&sk, &vk, image, 7, "board-rev-c")?;
//!
//! let policy = Policy { target: "board-rev-c", installed_version: 6 };
//! let ok = firmware::verify(&vk, &manifest, image, &policy)?;
//! assert_eq!(ok.version, 7);
//!
//! // The same manifest is refused once version 7 is installed: no rollback or replay.
//! let policy = Policy { target: "board-rev-c", installed_version: 7 };
//! assert_eq!(firmware::verify(&vk, &manifest, image, &policy), Err(firmware::Error::Rollback { version: 7, installed: 7 }));
//! # Ok::<(), firmware::Error>(())
//! ```

use crate::mldsa::{self, ML_DSA_65, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_256};
use std::fmt;
use std::io::Read;

/// First 8 bytes of every manifest.
pub const MANIFEST_MAGIC: &[u8; 8] = b"LATCHFW1";
/// First 8 bytes of a verifying-key file.
pub const PUBLIC_KEY_MAGIC: &[u8; 8] = b"LATCHPK1";
/// First 8 bytes of a signing-key file.
pub const SECRET_KEY_MAGIC: &[u8; 8] = b"LATCHSK1";
/// ML-DSA context string. Signatures made for another purpose with the same key don't verify.
pub const CONTEXT: &[u8] = b"latch-firmware-v1";
/// Longest target name, in bytes.
pub const MAX_TARGET_LEN: usize = 64;

const DIGEST_LEN: usize = 32;

/// Why signing or verifying failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The manifest isn't well formed (bad magic, length or field).
    Malformed(&'static str),
    /// A key file isn't well formed.
    BadKey(&'static str),
    /// The target name is empty, too long or not printable ASCII.
    BadTarget,
    /// The manifest names a different signing key.
    WrongKey,
    /// The ML-DSA signature doesn't verify.
    BadSignature,
    /// The manifest is for another device.
    WrongTarget {
        /// Target named in the manifest.
        manifest: String,
        /// Target the device expects.
        expected: String,
    },
    /// The version isn't newer than what's installed.
    Rollback {
        /// Version in the manifest.
        version: u64,
        /// Version currently installed.
        installed: u64,
    },
    /// The image's length or SHA3-256 digest doesn't match the manifest.
    ImageMismatch,
    /// Reading the image failed.
    Io(String),
    /// ML-DSA failed (randomness or key length).
    Dsa(mldsa::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed manifest: {why}"),
            Error::BadKey(why) => write!(f, "bad key file: {why}"),
            Error::BadTarget => {
                write!(f, "target must be 1-{MAX_TARGET_LEN} printable ASCII bytes")
            }
            Error::WrongKey => write!(f, "manifest was signed by a different key"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::WrongTarget { manifest, expected } => {
                write!(
                    f,
                    "manifest is for target {manifest:?}, this device is {expected:?}"
                )
            }
            Error::Rollback { version, installed } => {
                write!(
                    f,
                    "version {version} is not newer than installed version {installed}"
                )
            }
            Error::ImageMismatch => {
                write!(f, "image does not match the manifest's length and digest")
            }
            Error::Io(e) => write!(f, "reading image: {e}"),
            Error::Dsa(e) => write!(f, "ML-DSA: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mldsa::Error> for Error {
    fn from(e: mldsa::Error) -> Self {
        Error::Dsa(e)
    }
}

/// What the device checks a manifest against.
#[derive(Debug, Clone, Copy)]
pub struct Policy<'a> {
    /// This device's target name.
    pub target: &'a str,
    /// The version currently installed. Only strictly newer versions are accepted.
    pub installed_version: u64,
}

/// The manifest fields that are covered by the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Monotonic firmware version.
    pub version: u64,
    /// Device or board the image is built for.
    pub target: String,
    /// Image length in bytes.
    pub image_len: u64,
    /// SHA3-256 of the image.
    pub image_digest: [u8; DIGEST_LEN],
    /// SHA3-256 of the verifying key that signed it.
    pub key_id: [u8; DIGEST_LEN],
}

impl Manifest {
    /// The signed part of the manifest: everything but the signature.
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + 8 + 1 + self.target.len() + 8 + 2 * DIGEST_LEN);
        b.extend_from_slice(MANIFEST_MAGIC);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.push(self.target.len() as u8);
        b.extend_from_slice(self.target.as_bytes());
        b.extend_from_slice(&self.image_len.to_be_bytes());
        b.extend_from_slice(&self.image_digest);
        b.extend_from_slice(&self.key_id);
        b
    }

    /// Splits a manifest into its fields, its signed body and its signature. Checks only the
    /// layout. Nothing here is trustworthy until the signature has been checked.
    pub fn parse(bytes: &[u8]) -> Result<(Manifest, &[u8], &[u8]), Error> {
        let mut r = bytes;
        let mut take = |n: usize, what: &'static str| -> Result<&[u8], Error> {
            if r.len() < n {
                return Err(Error::Malformed(what));
            }
            let (head, tail) = r.split_at(n);
            r = tail;
            Ok(head)
        };
        if take(8, "too short for magic")? != MANIFEST_MAGIC {
            return Err(Error::Malformed("bad magic"));
        }
        let version = u64::from_be_bytes(take(8, "truncated version")?.try_into().unwrap());
        let tlen = take(1, "truncated target length")?[0] as usize;
        let target = std::str::from_utf8(take(tlen, "truncated target")?)
            .map_err(|_| Error::Malformed("target is not UTF-8"))?
            .to_string();
        check_target(&target).map_err(|_| Error::Malformed("bad target"))?;
        let image_len = u64::from_be_bytes(take(8, "truncated image length")?.try_into().unwrap());
        let image_digest = take(DIGEST_LEN, "truncated digest")?.try_into().unwrap();
        let key_id = take(DIGEST_LEN, "truncated key id")?.try_into().unwrap();
        let sig = take(ML_DSA_65.sig_len(), "truncated signature")?;
        if !r.is_empty() {
            return Err(Error::Malformed("trailing bytes"));
        }
        let body_len = bytes.len() - sig.len();
        let m = Manifest {
            version,
            target,
            image_len,
            image_digest,
            key_id,
        };
        Ok((m, &bytes[..body_len], sig))
    }
}

fn check_target(t: &str) -> Result<(), Error> {
    let ok = !t.is_empty() && t.len() <= MAX_TARGET_LEN && t.bytes().all(|b| b.is_ascii_graphic());
    if ok { Ok(()) } else { Err(Error::BadTarget) }
}

/// SHA3-256 of a verifying key, used as its ID in manifests.
pub fn key_id(vk: &VerifyingKey) -> [u8; DIGEST_LEN] {
    Sha3_256::digest(vk.as_bytes()).into()
}

/// Length and SHA3-256 of an image read from `r`, streamed so large images aren't held in memory.
pub fn digest_reader(mut r: impl Read) -> Result<(u64, [u8; DIGEST_LEN]), Error> {
    let mut h = Sha3_256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|e| Error::Io(e.to_string()))?;
        if n == 0 {
            return Ok((len, h.finalize().into()));
        }
        h.update(&buf[..n]);
        len += n as u64;
    }
}

/// A new ML-DSA-65 key pair for signing firmware.
pub fn keygen() -> Result<(VerifyingKey, SigningKey), Error> {
    Ok(mldsa::keygen(ML_DSA_65)?)
}

/// Signs an image held in memory. See [`sign_digest`] for large images.
pub fn sign(
    sk: &SigningKey,
    vk: &VerifyingKey,
    image: &[u8],
    version: u64,
    target: &str,
) -> Result<Vec<u8>, Error> {
    let (len, digest) = digest_reader(image)?;
    sign_digest(sk, vk, len, digest, version, target)
}

/// Signs a manifest for an image with the given length and SHA3-256 digest.
pub fn sign_digest(
    sk: &SigningKey,
    vk: &VerifyingKey,
    image_len: u64,
    image_digest: [u8; DIGEST_LEN],
    version: u64,
    target: &str,
) -> Result<Vec<u8>, Error> {
    check_target(target)?;
    let m = Manifest {
        version,
        target: target.to_string(),
        image_len,
        image_digest,
        key_id: key_id(vk),
    };
    let mut out = m.body();
    let sig = sk.sign(&out, CONTEXT)?;
    // Refuse to emit a manifest the matching key can't verify (wrong key pair given).
    if !vk.verify(&out, CONTEXT, &sig) {
        return Err(Error::WrongKey);
    }
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Verifies an image held in memory. See [`verify_digest`] for large images.
pub fn verify(
    vk: &VerifyingKey,
    manifest: &[u8],
    image: &[u8],
    policy: &Policy<'_>,
) -> Result<Manifest, Error> {
    let (len, digest) = digest_reader(image)?;
    verify_digest(vk, manifest, len, &digest, policy)
}

/// Checks a manifest, in this order: layout, signing key, signature, target, version, image.
/// No field is acted on before the signature over it has been checked.
pub fn verify_digest(
    vk: &VerifyingKey,
    manifest: &[u8],
    image_len: u64,
    image_digest: &[u8; DIGEST_LEN],
    policy: &Policy<'_>,
) -> Result<Manifest, Error> {
    let (m, body, sig) = Manifest::parse(manifest)?;
    if m.key_id != key_id(vk) {
        return Err(Error::WrongKey);
    }
    if !vk.verify(body, CONTEXT, sig) {
        return Err(Error::BadSignature);
    }
    if m.target != policy.target {
        return Err(Error::WrongTarget {
            manifest: m.target,
            expected: policy.target.to_string(),
        });
    }
    if m.version <= policy.installed_version {
        return Err(Error::Rollback {
            version: m.version,
            installed: policy.installed_version,
        });
    }
    if m.image_len != image_len || &m.image_digest != image_digest {
        return Err(Error::ImageMismatch);
    }
    Ok(m)
}

/// A verifying key as stored in a `.pub` file: magic, then the FIPS 204 encoding.
pub fn encode_public_key(vk: &VerifyingKey) -> Vec<u8> {
    [PUBLIC_KEY_MAGIC.as_slice(), vk.as_bytes()].concat()
}

/// Reads a `.pub` file.
pub fn decode_public_key(bytes: &[u8]) -> Result<VerifyingKey, Error> {
    let body = bytes
        .strip_prefix(PUBLIC_KEY_MAGIC)
        .ok_or(Error::BadKey("not a Latch public key"))?;
    VerifyingKey::from_bytes(ML_DSA_65, body).map_err(|_| Error::BadKey("wrong public key length"))
}

/// A signing key as stored in a `.key` file: magic, then the FIPS 204 encoding.
/// The returned buffer holds secret material: wipe or protect it.
pub fn encode_secret_key(sk: &SigningKey) -> Vec<u8> {
    [SECRET_KEY_MAGIC.as_slice(), sk.as_bytes()].concat()
}

/// Reads a `.key` file.
pub fn decode_secret_key(bytes: &[u8]) -> Result<SigningKey, Error> {
    let body = bytes
        .strip_prefix(SECRET_KEY_MAGIC)
        .ok_or(Error::BadKey("not a Latch signing key"))?;
    SigningKey::from_bytes(ML_DSA_65, body).map_err(|_| Error::BadKey("wrong signing key length"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    fn keys() -> &'static (VerifyingKey, SigningKey) {
        static K: OnceLock<(VerifyingKey, SigningKey)> = OnceLock::new();
        K.get_or_init(|| mldsa::keygen_internal(ML_DSA_65, &[42; 32]))
    }

    const IMAGE: &[u8] = b"firmware image v5 for rev-c";
    const POLICY: Policy<'static> = Policy {
        target: "rev-c",
        installed_version: 4,
    };

    fn signed() -> Vec<u8> {
        let (vk, sk) = keys();
        sign(sk, vk, IMAGE, 5, "rev-c").unwrap()
    }

    #[test]
    fn round_trip_and_layout() {
        let (vk, _) = keys();
        let man = signed();
        assert_eq!(man.len(), 8 + 8 + 1 + 5 + 8 + 32 + 32 + ML_DSA_65.sig_len());
        let m = verify(vk, &man, IMAGE, &POLICY).unwrap();
        assert_eq!(
            (m.version, m.target.as_str(), m.image_len),
            (5, "rev-c", IMAGE.len() as u64)
        );
        assert_eq!(m.image_digest, <[u8; 32]>::from(Sha3_256::digest(IMAGE)));
        assert_eq!(m.key_id, key_id(vk));
    }

    #[test]
    fn every_single_bit_flip_in_the_manifest_is_rejected() {
        let (vk, _) = keys();
        let man = signed();
        // Every bit of the signed body, and a spread of signature bits.
        let body_bits = (man.len() - ML_DSA_65.sig_len()) * 8;
        let bits = (0..body_bits).chain((body_bits..man.len() * 8).step_by(97));
        for bit in bits {
            let mut t = man.clone();
            t[bit / 8] ^= 1 << (bit % 8);
            assert!(
                verify(vk, &t, IMAGE, &POLICY).is_err(),
                "flip of bit {bit} accepted"
            );
        }
    }

    #[test]
    fn tampered_or_swapped_image_is_rejected() {
        let (vk, _) = keys();
        let man = signed();
        let mut img = IMAGE.to_vec();
        img[3] ^= 0x20;
        assert_eq!(verify(vk, &man, &img, &POLICY), Err(Error::ImageMismatch));
        assert_eq!(
            verify(vk, &man, &IMAGE[..IMAGE.len() - 1], &POLICY),
            Err(Error::ImageMismatch)
        );
        assert_eq!(
            verify(vk, &man, &[IMAGE, b"\0"].concat(), &POLICY),
            Err(Error::ImageMismatch)
        );
        assert_eq!(verify(vk, &man, b"", &POLICY), Err(Error::ImageMismatch));
    }

    #[test]
    fn rollback_and_replay_are_rejected() {
        let (vk, _) = keys();
        let man = signed();
        for installed in [5, 6, u64::MAX] {
            let p = Policy {
                installed_version: installed,
                ..POLICY
            };
            assert_eq!(
                verify(vk, &man, IMAGE, &p),
                Err(Error::Rollback {
                    version: 5,
                    installed
                })
            );
        }
        let p = Policy {
            installed_version: 0,
            ..POLICY
        };
        assert!(verify(vk, &man, IMAGE, &p).is_ok());
    }

    #[test]
    fn changing_the_version_breaks_the_signature() {
        // An attacker bumping the version to get past rollback protection must fail.
        let (vk, _) = keys();
        let mut man = signed();
        man[8..16].copy_from_slice(&99u64.to_be_bytes());
        assert_eq!(verify(vk, &man, IMAGE, &POLICY), Err(Error::BadSignature));
    }

    #[test]
    fn wrong_target_is_rejected() {
        let (vk, _) = keys();
        let p = Policy {
            target: "rev-d",
            ..POLICY
        };
        assert_eq!(
            verify(vk, &signed(), IMAGE, &p),
            Err(Error::WrongTarget {
                manifest: "rev-c".into(),
                expected: "rev-d".into()
            })
        );
    }

    #[test]
    fn another_key_is_rejected() {
        let (vk2, sk2) = mldsa::keygen_internal(ML_DSA_65, &[7; 32]);
        assert_eq!(
            verify(&vk2, &signed(), IMAGE, &POLICY),
            Err(Error::WrongKey)
        );
        // A forger who also rewrites key_id still fails on the signature.
        let mut man = signed();
        let at = 8 + 8 + 1 + 5 + 8 + 32;
        man[at..at + 32].copy_from_slice(&key_id(&vk2));
        assert_eq!(verify(&vk2, &man, IMAGE, &POLICY), Err(Error::BadSignature));
        // Signing with a mismatched pair is refused rather than producing a dud manifest.
        let (vk, _) = keys();
        assert_eq!(sign(&sk2, vk, IMAGE, 5, "rev-c"), Err(Error::WrongKey));
    }

    #[test]
    fn a_signature_for_another_purpose_does_not_verify() {
        // Same key, same bytes, different ML-DSA context: domain separation holds.
        let (vk, sk) = keys();
        let man = signed();
        let body_len = man.len() - ML_DSA_65.sig_len();
        let other = sk.sign(&man[..body_len], b"something-else").unwrap();
        let forged = [&man[..body_len], &other].concat();
        assert_eq!(
            verify(vk, &forged, IMAGE, &POLICY),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn malformed_manifests_are_rejected_without_panicking() {
        let (vk, _) = keys();
        let man = signed();
        for n in 0..man.len() {
            assert!(
                matches!(
                    verify(vk, &man[..n], IMAGE, &POLICY),
                    Err(Error::Malformed(_))
                ),
                "prefix {n}"
            );
        }
        let mut long = man.clone();
        long.push(0);
        assert_eq!(
            verify(vk, &long, IMAGE, &POLICY),
            Err(Error::Malformed("trailing bytes"))
        );
        let mut magic = man.clone();
        magic[7] = b'2';
        assert_eq!(
            verify(vk, &magic, IMAGE, &POLICY),
            Err(Error::Malformed("bad magic"))
        );
    }

    #[test]
    fn target_names_are_validated() {
        let (vk, sk) = keys();
        for bad in [
            "",
            "has space",
            "tab\t",
            "ünï",
            &"x".repeat(MAX_TARGET_LEN + 1),
        ] {
            assert_eq!(
                sign(sk, vk, IMAGE, 1, bad),
                Err(Error::BadTarget),
                "{bad:?}"
            );
        }
        assert!(sign(sk, vk, IMAGE, 1, &"x".repeat(MAX_TARGET_LEN)).is_ok());
    }

    #[test]
    fn key_files_round_trip_and_are_not_interchangeable() {
        let (vk, sk) = keys();
        let pk = encode_public_key(vk);
        let skb = encode_secret_key(sk);
        assert_eq!(decode_public_key(&pk).unwrap().as_bytes(), vk.as_bytes());
        assert_eq!(decode_secret_key(&skb).unwrap().as_bytes(), sk.as_bytes());
        assert!(matches!(decode_public_key(&skb), Err(Error::BadKey(_))));
        assert!(matches!(decode_secret_key(&pk), Err(Error::BadKey(_))));
        assert!(matches!(
            decode_public_key(&pk[..pk.len() - 1]),
            Err(Error::BadKey(_))
        ));
    }

    #[test]
    fn streaming_digest_matches_one_shot() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let (len, d) = digest_reader(&big[..]).unwrap();
        assert_eq!(len, big.len() as u64);
        assert_eq!(d, <[u8; 32]>::from(Sha3_256::digest(&big)));
    }
}

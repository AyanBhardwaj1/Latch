# Latch

Post-quantum signing for firmware updates, built from the NIST standards in Rust.

- **ML-KEM** (FIPS 203): key encapsulation.
- **ML-DSA** (FIPS 204): digital signatures.
- **`latch` firmware tool**: sign a firmware image and verify it before flashing, with ML-DSA keys.

Everything is implemented from the spec text, checked against NIST's official ACVP test vectors, and tested for timing leaks (see [docs/constant-time.md](docs/constant-time.md)). SHAKE and SHA-3 come from the audited [`sha3`](https://crates.io/crates/sha3) crate. Everything above it is written here.

## Status

| Part | State |
| --- | --- |
| ML-KEM arithmetic: Z_q, NTT/NTT⁻¹, MultiplyNTTs, Compress/Decompress, ByteEncode/Decode, SampleNTT, SamplePolyCBD | ✅ done, 16 tests |
| ML-KEM K-PKE + KEM (512/768/1024): keygen, encaps, decaps with implicit rejection, §7.2/§7.3 input checks | ✅ done: all 240 NIST ACVP cases pass (150 vendored, full set opt-in) |
| ML-DSA (44/65/87): keygen, pure and internal signing (hedged + deterministic, external μ), verify | ✅ done: all 480 non-prehash NIST ACVP cases pass (96 vendored, full set opt-in) |
| HashML-DSA (pre-hash signing) | not started |
| Constant-time checks: static lint of 33 secret-path functions, dudect timing tests (CI, release), assembly review | ✅ done: found and fixed a compiler-introduced branch in ML-DSA MakeHint ([docs/constant-time.md](docs/constant-time.md)) |
| Firmware signing CLI with a signed manifest and rollback protection | ✅ done: `latch keygen/sign/verify/inspect` ([docs/firmware.md](docs/firmware.md)) |

## Use

```rust
use latch::mlkem::{keygen, ML_KEM_768};

let (ek, dk) = keygen(ML_KEM_768)?;          // receiver
let (key, ciphertext) = ek.encapsulate()?;   // sender: send `ciphertext`
assert_eq!(dk.decapsulate(&ciphertext)?, key);
```

```rust
use latch::mldsa::{keygen, ML_DSA_65};

let (vk, sk) = keygen(ML_DSA_65)?;
let sig = sk.sign(b"firmware image bytes", b"latch-fw")?;   // context string ≤ 255 bytes
assert!(vk.verify(b"firmware image bytes", b"latch-fw", &sig));
```

Firmware signing, from the command line (`cargo install --path .` or `cargo run --release --`):

```bash
latch keygen --out release
latch sign   --key release.key --pub release.pub --image fw.bin --version 7 --target board-rev-c
latch verify --pub release.pub --image fw.bin --manifest fw.bin.latch --target board-rev-c --installed 6
```

`verify` rejects tampered images or manifests, other keys, other targets and any version that isn't newer than the installed one. See [docs/firmware.md](docs/firmware.md) for the manifest format and threat model.

## Build and test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# optional: every case in NIST's full ACVP files (download them first)
LATCH_ACVP_DIR=/path/to/ACVP-Server/gen-val/json-files cargo test --release -- --ignored full_acvp
```

Test vector provenance is in [tests/vectors/README.md](tests/vectors/README.md).

**Not audited.** This is a learning and portfolio implementation. Don't protect real devices with it.

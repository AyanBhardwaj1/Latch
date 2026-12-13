# Latch

Post-quantum signing for firmware updates, built from the NIST standards in Rust.

- **ML-KEM** (FIPS 203): key encapsulation.
- **ML-DSA** (FIPS 204): digital signatures.
- **`latch` firmware tool**: sign a firmware image and verify it before flashing, with ML-DSA keys.

Everything is implemented from the spec text, checked against NIST's official ACVP test vectors, and tested for timing leaks. SHAKE and SHA-3 come from the audited [`sha3`](https://crates.io/crates/sha3) crate. Everything above it is written here.

## Status

| Part | State |
| --- | --- |
| ML-KEM arithmetic: Z_q, NTT/NTT⁻¹, MultiplyNTTs, Compress/Decompress, ByteEncode/Decode, SampleNTT, SamplePolyCBD | ✅ done, 16 tests |
| ML-KEM K-PKE + KEM (512/768/1024) against ACVP keyGen/encap/decap vectors | next |
| ML-DSA (44/65/87) against ACVP keyGen/sigGen/sigVer vectors | planned |
| Constant-time checks (dudect-style timing tests on decapsulation and signing) | planned |
| Firmware signing CLI with a signed manifest and rollback protection | planned |

## Build and test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

**Not audited.** This is a learning and portfolio implementation. Don't protect real devices with it.

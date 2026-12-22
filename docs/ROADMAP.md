# Roadmap

Scheduled build days: Dec 19, 20, 27, 28 (2026). One milestone per day, each on its own branch and PR.

1. ✅ **ML-KEM complete (Dec 19).** K-PKE KeyGen/Encrypt/Decrypt (Alg 13–15), ML-KEM KeyGen/Encaps/Decaps internal + external (Alg 16–21), parameter sets 512/768/1024, input checks (§7.2, §7.3), implicit rejection with a constant-time select. Pass the ACVP ML-KEM keyGen and encapDecap vectors. *Done: all 240 ACVP cases pass. Secret-key bytes are overwritten on drop (best effort, without `unsafe`); intermediate secrets inside K-PKE are not wiped yet.*
2. ✅ **ML-DSA core (Dec 20).** Z_q with q = 8380417, NTT, Power2Round/Decompose/HighBits/LowBits/MakeHint/UseHint, ExpandA/ExpandS/ExpandMask/SampleInBall, bit packing. Then KeyGen/Sign/Verify (Alg 1–8, internal variants), 44/65/87. Pass the ACVP ML-DSA keyGen, sigGen and sigVer vectors. *Done for pure ML-DSA and the internal interface (including external μ): all 480 non-prehash ACVP cases pass. HashML-DSA (pre-hash) is not started. Ayan decided on Dec 22 not to add `sha2` for now: the firmware tool signs a SHA3-256 digest, which `sha3` covers. The pre-hash ACVP groups stay uncovered.*
3. **Constant-time checks (Dec 27).** A dudect-style Welch t-test harness, fixed-vs-random secret inputs, on Decaps (valid vs. tampered ciphertext) and the secret-dependent ML-DSA steps. Plus a lint test that greps the secret paths for `if`/`match` on secret values. CI runs a short version, and the full run is documented.
4. **Firmware tool (Dec 28).** A `latch` binary with `keygen`, `sign <image>` and `verify <image> <sig>`. A signed manifest (image SHA3-256, version, target, ML-DSA-65 signature), rollback protection (reject version ≤ installed), tests for tampered image/manifest/version, and a short threat model in docs/firmware.md.

Afterwards: zeroize-on-drop for secret keys, fuzzing the decoders (cargo-fuzz), and benchmarks.

# Constant-time checks

Secret-dependent code in Latch should take the same time whatever the secret is. Three checks
back that up, and each catches something the others miss.

## 1. Static check (`tests/ct_lint.rs`, runs in every `cargo test`)

Every function that touches secret values has a `// ct: secret` line above it. 33 functions
carry one, listed in the test. A marked function's body may not contain anything that commonly
becomes a data-dependent branch or early exit: `if`, `match`, loops with data-dependent
exits, `&&`/`||`, `?`, `rem_euclid`, `abs`, `min`/`max` and similar. A line that
branches only on public data (a length, a bit width, the parameter set) must carry a
`// public:` note saying so. Removing a marker fails the test, so the list can't shrink by
accident.

This check found three helpers in the ML-DSA field code that relied on library calls that may
branch: `rem_euclid` in `from_i64`, `unsigned_abs` in `abs_centered` and `max` in
`inf_norm`. They're now written with masks. It also removed a branch on `d` from ML-KEM's
`ByteDecode`, which is now unconditional because `reduce` is the identity below q.

## 2. Timing tests (`tests/ct_timing.rs`, CI runs them in release mode)

A dudect-style harness (Reparaz, Balasch and Verbauwhede, DATE 2017):
- Each sample runs the operation on either a fixed input or a fresh random one, picked at random.
- Welch's t-test compares the two timing distributions, on the raw data and on several
  percentile crops.
- |t| ≥ 10 counts as a leak. CI allows one retry for runner noise.
- The harness has to prove it can see a leak: an early-exit comparison must score |t| > 30.

What's measured:

| Test | Fixed class | Random class |
| --- | --- | --- |
| `ct::eq_mask` on 4 KiB | equal input | random input |
| ML-KEM-768 decapsulation | the valid ciphertext | random ciphertexts (implicit rejection every time) |
| ML-DSA HighBits/LowBits/MakeHint/‖·‖∞/BitPack | one random polynomial | fresh random polynomials |
| ML-DSA MakeHint alone (regression test) | one random polynomial | fresh random polynomials |

### Finding: rustc turned a mask back into a branch

The first run gave the combined ML-DSA test |t| = 74. The per-primitive report narrowed it to
`make_hint`, at |t| = 158. The source was branch-free. In the release assembly, though, rustc
had compiled Decompose's edge-case mask (`r⁺ − r0 = q − 1`) into a `decl` followed by a
`js`, a conditional jump. It did this only where `decompose` was inlined into
`make_hint`. The edge case hits about one coefficient in 64, so random inputs make the branch
predictor miss and the timing shows it.

Wrapping the mask in `core::hint::black_box` removed the jump: `make_hint` now has only the
two jumps that dispatch on the public γ2. Its |t| dropped to about 1. With the `black_box`
taken out, the regression test fails again (|t| ≈ 122).

### Long-run results

From `cargo test --release --test ct_timing -- --ignored --nocapture`, run on 2026-12-27 on
Intel(R) Xeon(R) Processor @ 2.30GHz (cloud VM), rustc 1.97.0:

| Operation | Samples | max \|t\| |
| --- | --- | --- |
| Early-exit compare (control, must leak) | 200,000 | 4302.8 |
| ML-KEM-768 decapsulation | 60,000 | 1.98 |
| ML-DSA secret steps (combined) | 200,000 | 1.07 |

Per primitive, 30,000 samples each: HighBits 1.09, LowBits 1.07, Decompose 1.82,
MakeHint 0.76 (158 before the fix), from_i64 3.36, abs_centered 2.79, ‖·‖∞ 1.37,
Power2Round 2.01, BitPack 2.02.

## 3. Assembly review (manual)

After the fix, I listed the conditional jumps in the release assembly of every marked function.
The ones that remain are loop counters, slice bounds checks and the γ2 dispatch. None depends on
coefficient values. This was done by hand once, not automated.

## Limits

- **A t-test can only show a leak, never prove there isn't one.** A small leak needs more
  samples than CI uses.
- **Tested on x86-64 only.** Other CPUs and compilers can make different choices, which is the
  reason for keeping all three checks.
- **`black_box` is best effort.** Rust doesn't promise that it stops every optimisation.
- **ML-DSA signing as a whole isn't constant time, by design.** Its rejection loop runs a
  variable number of times. FIPS 204 §3.6.2 allows this because rejected attempts are thrown
  away whole. The steps inside one attempt are what's tested.
- **SHAKE and SHA-3 come from the `sha3` crate** and aren't measured here.
- **No cache-timing analysis.** The secret paths use no secret-indexed tables, though, and the
  static check forbids adding them.

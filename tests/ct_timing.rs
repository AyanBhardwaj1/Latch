//! dudect-style timing tests ("Dude, is my code constant time?", Reparaz, Balasch, Verbauwhede,
//! DATE 2017). Each sample runs the operation on input from one of two classes, fixed or random,
//! chosen at random. Welch's t-test then compares the two timing distributions, on the raw data
//! and on several percentile crops, and the largest |t| is reported. Past |t| = 10 the timing
//! depends on the secret input.
//!
//! Short versions run in `cargo test --release`. The leak assertions are skipped in debug
//! builds, where unoptimised code says little about the shipped binary. The long version is opt-in:
//! `cargo test --release --test ct_timing -- --ignored --nocapture`.

use latch::mldsa::{encode, field, rounding};
use latch::mlkem::{self, ML_KEM_768};
use std::hint::black_box;
use std::time::Instant;

/// dudect's threshold for "definitely not constant time".
const T_LEAK: f64 = 10.0;
/// Percentile crops, as in dudect: the upper tail is mostly scheduler and interrupt noise.
const CROPS: [f64; 7] = [1.0, 0.99, 0.95, 0.9, 0.8, 0.7, 0.5];

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).expect("os rng");
    v
}

/// Welch's t statistic between the two classes.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let n = x.len() as f64;
        let mean = x.iter().sum::<f64>() / n;
        let var = x.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (n, mean, var)
    };
    let ((na, ma, va), (nb, mb, vb)) = (stats(a), stats(b));
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Largest |t| over the crops, with the crop it came from.
fn max_t(times: &[(bool, f64)]) -> (f64, f64) {
    let mut sorted: Vec<f64> = times.iter().map(|&(_, t)| t).collect();
    sorted.sort_by(f64::total_cmp);
    let mut best = (0.0f64, 1.0);
    for crop in CROPS {
        let cut = sorted[((sorted.len() - 1) as f64 * crop) as usize];
        let (a, b): (Vec<_>, Vec<_>) = times
            .iter()
            .filter(|&&(_, t)| t <= cut)
            .partition(|&&(c, _)| c);
        let a: Vec<f64> = a.into_iter().map(|&(_, t)| t).collect();
        let b: Vec<f64> = b.into_iter().map(|&(_, t)| t).collect();
        if a.len() < 100 || b.len() < 100 {
            continue;
        }
        let t = welch(&a, &b).abs();
        if t > best.0 {
            best = (t, crop);
        }
    }
    best
}

/// Time `op` on `samples` inputs: class true gets `fixed`, class false a fresh `random()`.
/// Inputs are all prepared before timing starts, so preparing them isn't timed.
fn measure<I, R>(
    samples: usize,
    fixed: &I,
    random: impl Fn() -> I,
    op: impl Fn(&I) -> R,
) -> (f64, f64)
where
    I: Clone,
{
    let classes = random_bytes(samples);
    let inputs: Vec<(bool, I)> = classes
        .iter()
        .map(|b| {
            if b & 1 == 1 {
                (true, fixed.clone())
            } else {
                (false, random())
            }
        })
        .collect();
    for (_, input) in inputs.iter().take(samples / 10) {
        black_box(op(black_box(input))); // warm-up
    }
    let times: Vec<(bool, f64)> = inputs
        .iter()
        .map(|(c, input)| {
            let start = Instant::now();
            black_box(op(black_box(input)));
            (*c, start.elapsed().as_nanos() as f64)
        })
        .collect();
    max_t(&times)
}

/// Run a measurement, allowing one retry: noise on a shared CI runner can push a single run
/// over the line, but a real leak shows up again.
fn assert_constant_time(name: &str, run: impl Fn() -> (f64, f64)) {
    if cfg!(debug_assertions) {
        eprintln!("{name}: skipped in debug builds; run with --release");
        return;
    }
    let (t, crop) = run();
    let (t, crop) = if t >= T_LEAK { run() } else { (t, crop) };
    eprintln!("{name}: max |t| = {t:.2} (crop {crop})");
    assert!(
        t < T_LEAK,
        "{name} looks timing-dependent: |t| = {t:.2} at crop {crop}"
    );
}

// ---- the operations under test ------------------------------------------------------------

/// Early-exit comparison: deliberately leaky, used only to show the harness can see leaks.
fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return false;
        }
    }
    true
}

fn decaps_case() -> (mlkem::DecapsulationKey, Vec<u8>) {
    let (ek, dk) = mlkem::keygen(ML_KEM_768).unwrap();
    let (_, c) = ek.encapsulate().unwrap();
    (dk, c)
}

/// The secret-dependent steps of one ML-DSA signing attempt, on one polynomial's worth of
/// coefficients: HighBits/LowBits of w − cs2, MakeHint, the norm checks and packing s.
fn mldsa_secret_steps(w: &[u32; 256]) -> (u32, u32, u32, usize) {
    let g2 = rounding::GAMMA2_32;
    let mut hi = 0u32;
    let mut lo = [0u32; 256];
    let mut hints = 0u32;
    for (i, &c) in w.iter().enumerate() {
        hi = hi.wrapping_add(rounding::high_bits(c, g2));
        lo[i] = rounding::low_bits(c, g2);
        hints += rounding::make_hint(w[255 - i], c, g2);
    }
    let norm = field::inf_norm(&[lo]);
    let small: [u32; 256] = core::array::from_fn(|i| field::from_i64((w[i] % 9) as i64 - 4));
    let mut packed = Vec::with_capacity(128);
    encode::bit_pack(&small, 4, 4, &mut packed);
    (hi, norm, hints, packed.len())
}

fn random_poly() -> [u32; 256] {
    let b = random_bytes(1024);
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()) % field::Q)
}

// ---- tests -------------------------------------------------------------------------------------

#[test]
fn harness_detects_a_leaky_comparison() {
    // Equal inputs scan all 4096 bytes; random inputs almost always differ at byte 0.
    let fixed = vec![7u8; 4096];
    let (t, _) = measure(
        20_000,
        &fixed,
        || random_bytes(4096),
        |x| leaky_eq(x, &fixed),
    );
    assert!(
        t > 3.0 * T_LEAK,
        "the harness should flag an early-exit compare, got |t| = {t:.2}"
    );
}

#[test]
fn eq_mask_is_constant_time() {
    // The same 4 KiB inputs that make the early-exit compare above light up.
    let fixed = vec![7u8; 4096];
    assert_constant_time("ct::eq_mask", || {
        measure(
            20_000,
            &fixed,
            || random_bytes(4096),
            |x| latch::ct::eq_mask(x, &fixed),
        )
    });
}

#[test]
fn mldsa_make_hint_is_constant_time() {
    // Regression test: rustc once compiled Decompose's edge-case mask into a branch here
    // (|t| ≈ 158 before the black_box fix in rounding.rs).
    let fixed = random_poly();
    let g2 = rounding::GAMMA2_32;
    assert_constant_time("ML-DSA MakeHint", || {
        measure(20_000, &fixed, random_poly, |w| {
            w.iter()
                .enumerate()
                .map(|(i, &c)| rounding::make_hint(w[255 - i], c, g2))
                .sum::<u32>()
        })
    });
}

#[test]
fn mlkem_decapsulation_is_constant_time_in_the_ciphertext() {
    // Fixed: the valid ciphertext (implicit rejection not taken). Random: random ciphertexts of
    // the right length (implicit rejection taken every time). Timing must not tell them apart.
    let (dk, c) = decaps_case();
    let len = c.len();
    assert_constant_time(
        "ML-KEM-768 decapsulate (valid vs random ciphertext)",
        || {
            measure(
                6_000,
                &c,
                || random_bytes(len),
                |x| dk.decapsulate(x).unwrap(),
            )
        },
    );
}

#[test]
fn mldsa_secret_steps_are_constant_time() {
    let fixed = random_poly();
    assert_constant_time("ML-DSA HighBits/LowBits/MakeHint/norm/BitPack", || {
        measure(20_000, &fixed, random_poly, mldsa_secret_steps)
    });
}

/// The long run, for docs/constant-time.md. Prints max |t| per operation.
#[test]
#[ignore = "long; run with --release -- --ignored --nocapture"]
fn long_run_report() {
    if cfg!(debug_assertions) {
        eprintln!("run the long timing report with --release");
        return;
    }
    let fixed4k = vec![7u8; 4096];
    let (t, crop) = measure(
        200_000,
        &fixed4k,
        || random_bytes(4096),
        |x| leaky_eq(x, &fixed4k),
    );
    println!("leaky early-exit compare (control): |t| = {t:.1} (crop {crop})");
    let (dk, c) = decaps_case();
    let len = c.len();
    let (t, crop) = measure(
        60_000,
        &c,
        || random_bytes(len),
        |x| dk.decapsulate(x).unwrap(),
    );
    println!("ML-KEM-768 decapsulate: |t| = {t:.2} (crop {crop})");
    let fixed = random_poly();
    let (t, crop) = measure(200_000, &fixed, random_poly, mldsa_secret_steps);
    println!("ML-DSA secret steps: |t| = {t:.2} (crop {crop})");
}

/// Per-primitive breakdown, for finding which step leaks when the combined test fails.
#[test]
#[ignore = "diagnostic; run with --release -- --ignored --nocapture"]
fn per_primitive_report() {
    let fixed = random_poly();
    let g2 = rounding::GAMMA2_32;
    let run = |name: &str, f: &dyn Fn(&[u32; 256]) -> u64| {
        let (t, crop) = measure(30_000, &fixed, random_poly, |w| f(w));
        println!("{name:>12}: |t| = {t:6.2} (crop {crop})");
    };
    run("noop-sum", &|w| w.iter().map(|&c| c as u64).sum());
    run("high_bits", &|w| {
        w.iter().map(|&c| rounding::high_bits(c, g2) as u64).sum()
    });
    run("low_bits", &|w| {
        w.iter().map(|&c| rounding::low_bits(c, g2) as u64).sum()
    });
    run("decompose", &|w| {
        w.iter()
            .map(|&c| rounding::decompose(c, g2).1 as i64 as u64)
            .sum()
    });
    run("make_hint", &|w| {
        w.iter()
            .enumerate()
            .map(|(i, &c)| rounding::make_hint(w[255 - i], c, g2) as u64)
            .sum()
    });
    run("from_i64", &|w| {
        w.iter()
            .map(|&c| field::from_i64(c as i64 - 4_000_000) as u64)
            .sum()
    });
    run("abs_centered", &|w| {
        w.iter().map(|&c| field::abs_centered(c) as u64).sum()
    });
    run("inf_norm", &|w| field::inf_norm(&[*w]) as u64);
    run("power2round", &|w| {
        w.iter().map(|&c| rounding::power2round(c).0 as u64).sum()
    });
    run("bit_pack", &|w| {
        let small: [u32; 256] = core::array::from_fn(|i| field::from_i64((w[i] % 9) as i64 - 4));
        let mut p = Vec::with_capacity(128);
        encode::bit_pack(&small, 4, 4, &mut p);
        p[0] as u64
    });
}

//! ML-DSA against NIST's ACVP known-answer vectors (see tests/vectors/README.md for provenance).
//! Pre-hash (HashML-DSA) groups are skipped: they need SHA-2/SHA-3 pre-hashes not built yet.

use latch::mldsa::{Input, Params, SigningKey, VerifyingKey, keygen_internal};
use serde_json::Value;

fn hex(v: &Value, field: &str) -> Vec<u8> {
    let s = v[field]
        .as_str()
        .unwrap_or_else(|| panic!("missing {field}"));
    assert!(s.len().is_multiple_of(2), "odd-length hex in {field}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn params(g: &Value) -> Params {
    Params::by_name(g["parameterSet"].as_str().unwrap()).expect("known parameter set")
}

/// Counts of cases run, per mode.
#[derive(Default, Debug)]
struct Ran {
    keygen: usize,
    siggen: usize,
    sigver: usize,
    sigver_rejects: usize,
}

/// The message as ML-DSA sees it, for one test case of a sigGen/sigVer group.
enum Msg {
    Internal(Vec<u8>),
    Mu([u8; 64]),
    Pure { message: Vec<u8>, ctx: Vec<u8> },
}

fn msg(g: &Value, t: &Value) -> Option<Msg> {
    match (
        g["signatureInterface"].as_str()?,
        g["preHash"].as_str()?,
        g["externalMu"].as_bool()?,
    ) {
        ("internal", _, true) => Some(Msg::Mu(hex(t, "mu").try_into().expect("64-byte mu"))),
        ("internal", _, false) => Some(Msg::Internal(hex(t, "message"))),
        ("external", "pure", _) => Some(Msg::Pure {
            message: hex(t, "message"),
            ctx: hex(t, "context"),
        }),
        ("external", "preHash", _) => None,
        other => panic!("unexpected group shape {other:?}"),
    }
}

fn run_keygen(file: &Value, ran: &mut Ran) {
    for g in file["testGroups"].as_array().unwrap() {
        let p = params(g);
        for t in g["tests"].as_array().unwrap() {
            let (vk, sk) = keygen_internal(p, &hex(t, "seed").try_into().unwrap());
            assert_eq!(vk.as_bytes(), hex(t, "pk"), "keyGen tcId {}", t["tcId"]);
            assert_eq!(sk.as_bytes(), hex(t, "sk"), "keyGen tcId {}", t["tcId"]);
            ran.keygen += 1;
        }
    }
}

fn run_siggen(file: &Value, ran: &mut Ran) {
    for g in file["testGroups"].as_array().unwrap() {
        let p = params(g);
        let deterministic = g["deterministic"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let Some(m) = msg(g, t) else { continue };
            let sk = SigningKey::from_bytes(p, &hex(t, "sk")).unwrap();
            let rnd: [u8; 32] = if deterministic {
                [0; 32]
            } else {
                hex(t, "rnd").try_into().unwrap()
            };
            let sig = match &m {
                Msg::Internal(bytes) => sk.sign_internal(Input::Message(bytes), &rnd),
                Msg::Mu(mu) => sk.sign_internal(Input::Mu(mu), &rnd),
                Msg::Pure { message, ctx } => {
                    let mut mp = vec![0u8, ctx.len() as u8];
                    mp.extend_from_slice(ctx);
                    mp.extend_from_slice(message);
                    let s = sk.sign_internal(Input::Message(&mp), &rnd);
                    if deterministic {
                        assert_eq!(s, sk.sign_deterministic(message, ctx).unwrap());
                    }
                    s
                }
            };
            assert_eq!(sig, hex(t, "signature"), "sigGen tcId {}", t["tcId"]);
            ran.siggen += 1;
        }
    }
}

fn run_sigver(file: &Value, ran: &mut Ran) {
    for g in file["testGroups"].as_array().unwrap() {
        let p = params(g);
        for t in g["tests"].as_array().unwrap() {
            let Some(m) = msg(g, t) else { continue };
            let vk = VerifyingKey::from_bytes(p, &hex(t, "pk")).unwrap();
            let sig = hex(t, "signature");
            let got = match &m {
                Msg::Internal(bytes) => vk.verify_internal(Input::Message(bytes), &sig),
                Msg::Mu(mu) => vk.verify_internal(Input::Mu(mu), &sig),
                Msg::Pure { message, ctx } => vk.verify(message, ctx, &sig),
            };
            let want = t["testPassed"].as_bool().unwrap();
            assert_eq!(got, want, "sigVer tcId {}", t["tcId"]);
            ran.sigver += 1;
            ran.sigver_rejects += !want as usize;
        }
    }
}

#[test]
fn vendored_acvp_vectors() {
    let all: Value = serde_json::from_str(include_str!("vectors/mldsa_acvp.json")).expect("parses");
    let mut ran = Ran::default();
    run_keygen(&all["keyGen"], &mut ran);
    run_siggen(&all["sigGen"], &mut ran);
    run_sigver(&all["sigVer"], &mut ran);
    assert!(
        ran.keygen > 0
            && ran.siggen > 0
            && ran.sigver > ran.sigver_rejects
            && ran.sigver_rejects > 0,
        "{ran:?}"
    );
}

/// Every non-prehash case in the original ACVP files. Opt-in:
/// `LATCH_ACVP_DIR=/path/to/json-files cargo test --release -- --ignored full_acvp`
#[test]
#[ignore = "needs LATCH_ACVP_DIR pointing at the full ACVP json-files"]
fn full_acvp_files() {
    let dir = std::env::var("LATCH_ACVP_DIR").expect("set LATCH_ACVP_DIR");
    let load = |name: &str| -> Value {
        let path = format!("{dir}/{name}/internalProjection.json");
        serde_json::from_str(&std::fs::read_to_string(&path).expect(&path)).expect("json")
    };
    let mut ran = Ran::default();
    run_keygen(&load("ML-DSA-keyGen-FIPS204"), &mut ran);
    run_siggen(&load("ML-DSA-sigGen-FIPS204"), &mut ran);
    run_sigver(&load("ML-DSA-sigVer-FIPS204"), &mut ran);
    println!("ran {ran:?}");
}

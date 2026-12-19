//! ML-KEM against NIST's ACVP known-answer vectors (see tests/vectors/README.md for provenance).

use latch::mlkem::{
    DecapsulationKey, EncapsulationKey, Params, check_decapsulation_key, check_encapsulation_key,
    keygen_internal,
};
use serde_json::Value;

fn vectors() -> Value {
    let raw = include_str!("vectors/mlkem_acvp.json");
    serde_json::from_str(raw).expect("vector file parses")
}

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

fn arr32(v: &Value, field: &str) -> [u8; 32] {
    hex(v, field).try_into().expect("32 bytes")
}

fn params(v: &Value) -> Params {
    Params::by_name(v["parameterSet"].as_str().unwrap()).expect("known parameter set")
}

fn cases<'a>(all: &'a Value, kind: &str) -> &'a [Value] {
    let list = all[kind]
        .as_array()
        .unwrap_or_else(|| panic!("no {kind} cases"));
    assert!(!list.is_empty(), "no {kind} cases");
    list
}

#[test]
fn keygen_matches_acvp() {
    let all = vectors();
    for t in cases(&all, "keyGen") {
        let (ek, dk) = keygen_internal(params(t), &arr32(t, "d"), &arr32(t, "z"));
        assert_eq!(ek.as_bytes(), hex(t, "ek"), "tcId {}", t["tcId"]);
        assert_eq!(dk.as_bytes(), hex(t, "dk"), "tcId {}", t["tcId"]);
    }
}

#[test]
fn encapsulation_matches_acvp() {
    let all = vectors();
    for t in cases(&all, "encapsulation") {
        let ek = EncapsulationKey::from_bytes(params(t), &hex(t, "ek")).expect("valid ek");
        let (k, c) = ek.encapsulate_internal(&arr32(t, "m"));
        assert_eq!(c, hex(t, "c"), "tcId {}", t["tcId"]);
        assert_eq!(k.to_vec(), hex(t, "k"), "tcId {}", t["tcId"]);
    }
}

#[test]
fn decapsulation_matches_acvp_including_implicit_rejection() {
    let all = vectors();
    for t in cases(&all, "decapsulation") {
        let dk = DecapsulationKey::from_bytes(params(t), &hex(t, "dk")).expect("valid dk");
        let k = dk
            .decapsulate(&hex(t, "c"))
            .expect("well-formed ciphertext");
        assert_eq!(k.to_vec(), hex(t, "k"), "tcId {}", t["tcId"]);
    }
}

#[test]
fn key_checks_match_acvp_verdicts() {
    let all = vectors();
    let mut seen = [0usize; 2];
    for t in cases(&all, "encapsulationKeyCheck") {
        let want = t["testPassed"].as_bool().unwrap();
        seen[want as usize] += 1;
        let got = check_encapsulation_key(&params(t), &hex(t, "ek")).is_ok();
        assert_eq!(got, want, "ek check tcId {}", t["tcId"]);
    }
    for t in cases(&all, "decapsulationKeyCheck") {
        let want = t["testPassed"].as_bool().unwrap();
        seen[want as usize] += 1;
        let got = check_decapsulation_key(&params(t), &hex(t, "dk")).is_ok();
        assert_eq!(got, want, "dk check tcId {}", t["tcId"]);
    }
    assert!(
        seen[0] > 0 && seen[1] > 0,
        "vectors should hold both passing and failing keys"
    );
}

/// Every case in the original, untrimmed ACVP files. Opt-in:
/// `LATCH_ACVP_DIR=/path/to/json-files cargo test -- --ignored full_acvp`
#[test]
#[ignore = "needs LATCH_ACVP_DIR pointing at the full ACVP json-files"]
fn full_acvp_files() {
    let dir = std::env::var("LATCH_ACVP_DIR").expect("set LATCH_ACVP_DIR");
    let load = |name: &str| -> Value {
        let path = format!("{dir}/{name}/internalProjection.json");
        serde_json::from_str(&std::fs::read_to_string(&path).expect(&path)).expect("json")
    };
    let mut ran = 0;
    for g in load("ML-KEM-keyGen-FIPS203")["testGroups"]
        .as_array()
        .unwrap()
    {
        let p = params(g);
        for t in g["tests"].as_array().unwrap() {
            let (ek, dk) = keygen_internal(p, &arr32(t, "d"), &arr32(t, "z"));
            assert_eq!(
                (ek.as_bytes(), dk.as_bytes()),
                (&hex(t, "ek")[..], &hex(t, "dk")[..])
            );
            ran += 1;
        }
    }
    for g in load("ML-KEM-encapDecap-FIPS203")["testGroups"]
        .as_array()
        .unwrap()
    {
        let p = params(g);
        for t in g["tests"].as_array().unwrap() {
            match g["function"].as_str().unwrap() {
                "encapsulation" => {
                    let ek = EncapsulationKey::from_bytes(p, &hex(t, "ek")).unwrap();
                    let (k, c) = ek.encapsulate_internal(&arr32(t, "m"));
                    assert_eq!(
                        (c, k.to_vec()),
                        (hex(t, "c"), hex(t, "k")),
                        "tcId {}",
                        t["tcId"]
                    );
                }
                "decapsulation" => {
                    let dk = DecapsulationKey::from_bytes(p, &hex(t, "dk")).unwrap();
                    assert_eq!(dk.decapsulate(&hex(t, "c")).unwrap().to_vec(), hex(t, "k"));
                }
                "encapsulationKeyCheck" => assert_eq!(
                    check_encapsulation_key(&p, &hex(t, "ek")).is_ok(),
                    t["testPassed"].as_bool().unwrap()
                ),
                "decapsulationKeyCheck" => assert_eq!(
                    check_decapsulation_key(&p, &hex(t, "dk")).is_ok(),
                    t["testPassed"].as_bool().unwrap()
                ),
                other => panic!("unknown function {other}"),
            }
            ran += 1;
        }
    }
    println!("ran {ran} ACVP cases");
}

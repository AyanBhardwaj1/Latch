//! Static constant-time check. Functions that handle secret values carry a `// ct: secret`
//! line just above their signature. Their bodies may not contain anything that commonly
//! compiles to a data-dependent branch or early exit. A line that branches only on public
//! data (lengths, parameter sets) must say so with a `// public:` comment naming why, on that
//! line or, where rustfmt moves it after an opening brace, on the next line.
//!
//! This is a guard against regressions, not a proof: the timing harness in ct_timing.rs and
//! a look at the generated assembly are the other two legs.

use std::fs;
use std::path::Path;

/// Patterns that usually mean a branch, a short-circuit or a data-dependent library call.
const FORBIDDEN: &[&str] = &[
    "if ",
    "else",
    "match ",
    "while ",
    "loop ",
    "break",
    "continue",
    "return",
    "?;",
    "?)",
    "&&",
    "||",
    "rem_euclid",
    "unsigned_abs",
    ".abs()",
    ".max(",
    ".min(",
    ".then(",
    ".filter(",
    ".find(",
    ".any(",
    ".all(",
    ".position(",
];

/// Every function that must stay branch-free on secrets. Removing a marker fails this test.
const EXPECTED: &[(&str, &str)] = &[
    ("src/ct.rs", "eq_mask"),
    ("src/ct.rs", "select_into"),
    ("src/mlkem/field.rs", "reduce"),
    ("src/mlkem/field.rs", "csub"),
    ("src/mlkem/field.rs", "add"),
    ("src/mlkem/field.rs", "sub"),
    ("src/mlkem/field.rs", "mul"),
    ("src/mlkem/encode.rs", "compress"),
    ("src/mlkem/encode.rs", "decompress"),
    ("src/mlkem/encode.rs", "byte_encode"),
    ("src/mlkem/encode.rs", "byte_decode"),
    ("src/mlkem/sample.rs", "sample_poly_cbd"),
    ("src/mldsa/field.rs", "add"),
    ("src/mldsa/field.rs", "sub"),
    ("src/mldsa/field.rs", "mul"),
    ("src/mldsa/field.rs", "csub"),
    ("src/mldsa/field.rs", "from_i64"),
    ("src/mldsa/field.rs", "centered"),
    ("src/mldsa/field.rs", "abs_centered"),
    ("src/mldsa/field.rs", "inf_norm"),
    ("src/mldsa/field.rs", "ct_max"),
    ("src/mldsa/field.rs", "pointwise"),
    ("src/mldsa/rounding.rs", "center_mod"),
    ("src/mldsa/rounding.rs", "power2round"),
    ("src/mldsa/rounding.rs", "decompose_g"),
    ("src/mldsa/rounding.rs", "decompose"),
    ("src/mldsa/rounding.rs", "high_bits"),
    ("src/mldsa/rounding.rs", "low_bits"),
    ("src/mldsa/rounding.rs", "make_hint"),
    ("src/mldsa/encode.rs", "pack"),
    ("src/mldsa/encode.rs", "unpack"),
    ("src/mldsa/encode.rs", "bit_pack"),
    ("src/mldsa/encode.rs", "bit_unpack"),
];

const MARKER: &str = "// ct: secret";

/// (function name, body lines with their line numbers) for every marked function in `src`.
fn marked_functions(src: &str) -> Vec<(String, Vec<(usize, String)>)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim() != MARKER {
            continue;
        }
        // The signature is the first following line containing "fn ".
        let sig = (i + 1..lines.len())
            .find(|&j| lines[j].contains("fn "))
            .expect("fn after marker");
        let name = lines[sig]
            .split("fn ")
            .nth(1)
            .unwrap()
            .split(['(', '<'])
            .next()
            .unwrap()
            .trim();
        // Body: from the signature's `{` to its matching `}`.
        let mut depth = 0i32;
        let mut body = Vec::new();
        let mut started = false;
        for (j, l) in lines.iter().enumerate().skip(sig) {
            let code = l.split("//").next().unwrap();
            for ch in code.chars() {
                match ch {
                    '{' => {
                        depth += 1;
                        started = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if j > sig || started {
                body.push((j + 1, l.to_string()));
            }
            if started && depth == 0 {
                break;
            }
        }
        out.push((name.to_string(), body));
    }
    out
}

fn violations(body: &[(usize, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (i, (n, line)) in body.iter().enumerate() {
        let next_is_note = body
            .get(i + 1)
            .is_some_and(|(_, l)| l.trim_start().starts_with("// public:"));
        if line.contains("// public:") || (line.trim_end().ends_with('{') && next_is_note) {
            continue;
        }
        let code = line.split("//").next().unwrap();
        if code.trim_start().starts_with("debug_assert") || code.trim_start().starts_with("assert")
        {
            continue; // checks on public lengths and parameters
        }
        for pat in FORBIDDEN {
            if code.contains(pat) {
                bad.push(format!("line {n}: `{}` contains `{pat}`", code.trim()));
            }
        }
    }
    bad
}

#[test]
fn secret_functions_are_branch_free() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut problems = Vec::new();
    for (file, name) in EXPECTED {
        let src = fs::read_to_string(root.join(file)).unwrap();
        let found: Vec<_> = marked_functions(&src)
            .into_iter()
            .filter(|(n, _)| n == name)
            .collect();
        match found.as_slice() {
            [(_, body)] => problems.extend(
                violations(body)
                    .into_iter()
                    .map(|v| format!("{file} {name}: {v}")),
            ),
            [] => problems.push(format!("{file}: `{name}` is missing its `{MARKER}` marker")),
            _ => problems.push(format!("{file}: `{name}` is marked more than once")),
        }
    }
    assert!(
        problems.is_empty(),
        "constant-time lint:\n{}",
        problems.join("\n")
    );
}

#[test]
fn the_lint_catches_branches() {
    let src = "// ct: secret\nfn leaky(x: u32) -> u32 {\n    if x > 5 { 1 } else { 0 }\n}\n\
               // ct: secret\nfn fine(x: u32, n: usize) -> u32 {\n    if n == 3 {\n        // public: length\n        x\n    } else { x } // public: same branch\n}\n";
    let fns = marked_functions(src);
    assert_eq!(fns.len(), 2);
    assert!(!violations(&fns[0].1).is_empty());
    assert!(violations(&fns[1].1).is_empty());
}

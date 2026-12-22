# Latch: notes for coding sessions

- Implement from FIPS 203 / FIPS 204 text. Cite the algorithm number in a comment on each function.
- Only `sha3` (SHAKE/SHA-3) and `getrandom` (OS randomness) may be dependencies of the core. Dev-dependencies are fine for tests. No paid services, no secrets.
- No `sha2` and no HashML-DSA for now (Ayan, Dec 22): the firmware manifest uses a SHA3-256 digest. Don't revisit unless he asks.
- `#![forbid(unsafe_code)]` stays on.
- Secret-dependent code must be branch-free and table-lookup-free: masks, not `if`. Branching on public data (e.g. rejection sampling from rho) is fine but must be commented as such. Zeroize secrets on drop once keys exist.
- Correctness is proven by NIST ACVP vectors (github.com/usnistgov/ACVP-Server, gen-val/json-files). Vendor only the trimmed vectors needed under tests/vectors/ with their source path and commit noted.
- Never assert a "known value" from memory: derive it, or take it from the spec or vectors.
- Before pushing: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
- Feature work goes on a branch with an open PR into main. Don't merge to main and don't deploy or publish crates.

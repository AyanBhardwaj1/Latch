//! End-to-end tests of the `latch` binary: keygen, sign, verify, inspect, rollback state.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("latch-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn p(&self, f: &str) -> String {
        self.0.join(f).to_str().unwrap().to_string()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn latch(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(args)
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// keygen + sign version `v` of `image` for target rev-c; returns the manifest path.
fn setup(d: &Dir, image: &[u8], v: &str) -> String {
    if !Path::new(&d.p("k.pub")).exists() {
        assert_eq!(code(&latch(&["keygen", "--out", &d.p("k")])), 0);
    }
    fs::write(d.p("fw.bin"), image).unwrap();
    let man = d.p(&format!("fw-v{v}.latch"));
    let o = latch(&[
        "sign",
        "--key",
        &d.p("k.key"),
        "--pub",
        &d.p("k.pub"),
        "--image",
        &d.p("fw.bin"),
        "--version",
        v,
        "--target",
        "rev-c",
        "--out",
        &man,
    ]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    man
}

fn verify(d: &Dir, man: &str, extra: &[&str]) -> Output {
    let (pubk, image) = (d.p("k.pub"), d.p("fw.bin"));
    let mut args = vec![
        "verify",
        "--pub",
        &pubk,
        "--image",
        &image,
        "--manifest",
        man,
        "--target",
        "rev-c",
    ];
    args.extend_from_slice(extra);
    latch(&args)
}

#[test]
fn sign_then_verify_accepts() {
    let d = Dir::new("ok");
    let man = setup(&d, b"image-bytes", "3");
    let o = verify(&d, &man, &["--installed", "2"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("OK: version 3 for rev-c"));
}

#[test]
fn tampered_image_is_rejected() {
    let d = Dir::new("tamper");
    let man = setup(&d, b"image-bytes", "3");
    fs::write(d.p("fw.bin"), b"image-bytez").unwrap();
    let o = verify(&d, &man, &["--installed", "2"]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("does not match"), "{}", err(&o));
}

#[test]
fn tampered_manifest_is_rejected() {
    let d = Dir::new("tamper-man");
    let man = setup(&d, b"image-bytes", "3");
    let mut m = fs::read(&man).unwrap();
    m[15] = 9; // version 3 -> 9
    fs::write(&man, m).unwrap();
    let o = verify(&d, &man, &["--installed", "2"]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("signature does not verify"), "{}", err(&o));
}

#[test]
fn rollback_is_rejected_and_state_file_tracks_installs() {
    let d = Dir::new("state");
    let state = d.p("installed");
    let v3 = setup(&d, b"v3", "3");
    // Missing state file means nothing installed yet: v3 installs and is recorded.
    assert_eq!(code(&verify(&d, &v3, &["--state", &state, "--record"])), 0);
    assert_eq!(fs::read_to_string(&state).unwrap().trim(), "3");
    // Replaying v3 is refused.
    let o = verify(&d, &v3, &["--state", &state, "--record"]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("not newer"), "{}", err(&o));
    // v5 installs; then v4 (older, but correctly signed) is refused.
    let v5 = setup(&d, b"v5", "5");
    assert_eq!(code(&verify(&d, &v5, &["--state", &state, "--record"])), 0);
    let v4 = setup(&d, b"v4", "4");
    let o = verify(&d, &v4, &["--state", &state, "--record"]);
    assert_eq!(code(&o), 1);
    assert_eq!(
        fs::read_to_string(&state).unwrap().trim(),
        "5",
        "a rejected update must not change the state"
    );
    // Without --record, the state file isn't touched.
    let v6 = setup(&d, b"v6", "6");
    assert_eq!(code(&verify(&d, &v6, &["--state", &state])), 0);
    assert_eq!(fs::read_to_string(&state).unwrap().trim(), "5");
}

#[test]
fn wrong_target_and_wrong_key_are_rejected() {
    let d = Dir::new("target");
    let man = setup(&d, b"img", "1");
    let o = latch(&[
        "verify",
        "--pub",
        &d.p("k.pub"),
        "--image",
        &d.p("fw.bin"),
        "--manifest",
        &man,
        "--target",
        "rev-d",
        "--installed",
        "0",
    ]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("rev-d"));
    assert_eq!(code(&latch(&["keygen", "--out", &d.p("other")])), 0);
    let o = latch(&[
        "verify",
        "--pub",
        &d.p("other.pub"),
        "--image",
        &d.p("fw.bin"),
        "--manifest",
        &man,
        "--target",
        "rev-c",
        "--installed",
        "0",
    ]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("different key"));
}

#[test]
fn keygen_protects_keys() {
    let d = Dir::new("keygen");
    assert_eq!(code(&latch(&["keygen", "--out", &d.p("k")])), 0);
    let before = fs::read(d.p("k.key")).unwrap();
    // Refuses to overwrite an existing key without --force.
    assert_eq!(code(&latch(&["keygen", "--out", &d.p("k")])), 1);
    assert_eq!(fs::read(d.p("k.key")).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(d.p("k.key")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Using the public key as the signing key fails cleanly.
    fs::write(d.p("fw.bin"), b"x").unwrap();
    let o = latch(&[
        "sign",
        "--key",
        &d.p("k.pub"),
        "--pub",
        &d.p("k.pub"),
        "--image",
        &d.p("fw.bin"),
        "--version",
        "1",
        "--target",
        "rev-c",
    ]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("not a Latch signing key"));
}

#[test]
fn inspect_prints_fields_marked_unverified() {
    let d = Dir::new("inspect");
    let man = setup(&d, b"hello", "42");
    let o = latch(&["inspect", &man]);
    assert_eq!(code(&o), 0);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.starts_with("UNVERIFIED"));
    assert!(
        out.contains("version      42")
            && out.contains("target       rev-c")
            && out.contains("image length 5")
    );
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        vec!["bogus"],
        vec!["sign", "--image"],
        vec!["verify", "--nope", "x"],
        vec!["sign", "--version", "1", "--version", "2"],
    ] {
        assert_eq!(code(&latch(&args)), 2, "{args:?}");
    }
    let d = Dir::new("usage");
    let man = setup(&d, b"img", "1");
    // Both or neither of --installed / --state; --record without --state.
    assert_eq!(code(&verify(&d, &man, &[])), 2);
    assert_eq!(
        code(&verify(
            &d,
            &man,
            &["--installed", "0", "--state", &d.p("s")]
        )),
        2
    );
    assert_eq!(
        code(&verify(&d, &man, &["--installed", "0", "--record"])),
        2
    );
    assert_eq!(code(&verify(&d, &man, &["--installed", "-1"])), 2);
    assert_eq!(code(&latch(&["help"])), 0);
}

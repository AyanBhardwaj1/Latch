//! `latch`: sign and verify firmware images with ML-DSA-65. Run `latch help` for usage.

use latch::firmware::{self, Error, Manifest, Policy};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
latch: post-quantum firmware signing (ML-DSA-65, FIPS 204)

USAGE:
  latch keygen  --out <prefix> [--force]
      Writes <prefix>.pub (verifying key) and <prefix>.key (signing key, mode 0600).
  latch sign    --key <file.key> --pub <file.pub> --image <image> --version <n> --target <name> [--out <manifest>]
      Writes a signed manifest, by default <image>.latch.
  latch verify  --pub <file.pub> --image <image> --manifest <manifest> --target <name>
                (--installed <n> | --state <file> [--record])
      Accepts only a correctly signed manifest for this target, with a version newer than the
      installed one, matching the image. --state reads the installed version from a file (missing
      means 0); with --record, a successful verify writes the new version back.
  latch inspect <manifest>
      Prints a manifest's fields WITHOUT verifying it.

Exit status: 0 accepted / done, 1 rejected or failed, 2 usage error.";

enum Fail {
    Usage(String),
    Run(String),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        Fail::Run(e.to_string())
    }
}

type Res<T> = Result<T, Fail>;

/// `--flag value` pairs and bare `--switch`es. Rejects unknown or repeated flags.
struct Args {
    vals: HashMap<String, String>,
    switches: Vec<String>,
}

impl Args {
    fn parse(argv: &[String], with_value: &[&str], switches: &[&str]) -> Res<Args> {
        let mut vals = HashMap::new();
        let mut sw = Vec::new();
        let mut it = argv.iter();
        while let Some(a) = it.next() {
            let name = a
                .strip_prefix("--")
                .ok_or_else(|| Fail::Usage(format!("unexpected argument {a:?}")))?;
            if with_value.contains(&name) {
                let v = it
                    .next()
                    .ok_or_else(|| Fail::Usage(format!("--{name} needs a value")))?;
                if vals.insert(name.to_string(), v.clone()).is_some() {
                    return Err(Fail::Usage(format!("--{name} given twice")));
                }
            } else if switches.contains(&name) {
                sw.push(name.to_string());
            } else {
                return Err(Fail::Usage(format!("unknown flag --{name}")));
            }
        }
        Ok(Args { vals, switches: sw })
    }
    fn get(&self, name: &str) -> Res<&str> {
        self.vals
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Fail::Usage(format!("missing --{name}")))
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.vals.get(name).map(String::as_str)
    }
    fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
}

fn read(path: &str) -> Res<Vec<u8>> {
    fs::read(path).map_err(|e| Fail::Run(format!("{path}: {e}")))
}

fn parse_u64(name: &str, s: &str) -> Res<u64> {
    s.trim()
        .parse()
        .map_err(|_| Fail::Usage(format!("--{name} must be a whole number, got {s:?}")))
}

fn digest_file(path: &str) -> Res<(u64, [u8; 32])> {
    let f = File::open(path).map_err(|e| Fail::Run(format!("{path}: {e}")))?;
    Ok(firmware::digest_reader(BufReader::new(f))?)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Creates `path` (refusing to overwrite unless `force`), mode 0600 on Unix.
fn write_private(path: &Path, data: &[u8], force: bool) -> Res<()> {
    let mut o = OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true)
    } else {
        o.create_new(true)
    };
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(path)
        .map_err(|e| Fail::Run(format!("{}: {e}", path.display())))?;
    f.write_all(data)
        .map_err(|e| Fail::Run(format!("{}: {e}", path.display())))
}

/// Writes via a temporary file and rename, so a crash never leaves a half-written file.
fn write_atomic(path: &Path, data: &[u8]) -> Res<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)
        .and_then(|_| fs::rename(&tmp, path))
        .map_err(|e| Fail::Run(format!("{}: {e}", path.display())))
}

fn keygen(argv: &[String]) -> Res<()> {
    let a = Args::parse(argv, &["out"], &["force"])?;
    let prefix = a.get("out")?;
    let (pub_path, key_path) = (
        PathBuf::from(format!("{prefix}.pub")),
        PathBuf::from(format!("{prefix}.key")),
    );
    let (vk, sk) = firmware::keygen()?;
    let mut skb = firmware::encode_secret_key(&sk);
    let wrote = write_private(&key_path, &skb, a.has("force"));
    skb.fill(0);
    wrote?;
    write_private(&pub_path, &firmware::encode_public_key(&vk), a.has("force"))?;
    println!("wrote {} and {}", pub_path.display(), key_path.display());
    println!("key id {}", hex(&firmware::key_id(&vk)));
    Ok(())
}

fn sign(argv: &[String]) -> Res<()> {
    let a = Args::parse(
        argv,
        &["key", "pub", "image", "version", "target", "out"],
        &[],
    )?;
    let image = a.get("image")?;
    let version = parse_u64("version", a.get("version")?)?;
    let target = a.get("target")?;
    let mut skb = read(a.get("key")?)?;
    let sk = firmware::decode_secret_key(&skb);
    skb.fill(0);
    let sk = sk?;
    let vk = firmware::decode_public_key(&read(a.get("pub")?)?)?;
    let (len, digest) = digest_file(image)?;
    let manifest = firmware::sign_digest(&sk, &vk, len, digest, version, target)?;
    let out = a
        .opt("out")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{image}.latch")));
    write_atomic(&out, &manifest)?;
    println!(
        "signed {image} ({len} bytes) as version {version} for {target}: {}",
        out.display()
    );
    Ok(())
}

/// Ok(true) accepted, Ok(false) rejected (message already printed).
fn verify(argv: &[String]) -> Res<bool> {
    let a = Args::parse(
        argv,
        &["pub", "image", "manifest", "target", "installed", "state"],
        &["record"],
    )?;
    let vk = firmware::decode_public_key(&read(a.get("pub")?)?)?;
    let manifest = read(a.get("manifest")?)?;
    let target = a.get("target")?;
    let (installed, state) = match (a.opt("installed"), a.opt("state")) {
        (Some(n), None) => (parse_u64("installed", n)?, None),
        (None, Some(path)) => {
            let v = match fs::read_to_string(path) {
                Ok(s) => parse_u64("state", &s)
                    .map_err(|_| Fail::Run(format!("{path}: not a version number")))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(Fail::Run(format!("{path}: {e}"))),
            };
            (v, Some(path))
        }
        _ => {
            return Err(Fail::Usage(
                "give exactly one of --installed or --state".into(),
            ));
        }
    };
    if a.has("record") && state.is_none() {
        return Err(Fail::Usage("--record needs --state".into()));
    }
    let (len, digest) = digest_file(a.get("image")?)?;
    let policy = Policy {
        target,
        installed_version: installed,
    };
    match firmware::verify_digest(&vk, &manifest, len, &digest, &policy) {
        Ok(m) => {
            println!(
                "OK: version {} for {} (installed {installed})",
                m.version, m.target
            );
            if let (true, Some(path)) = (a.has("record"), state) {
                write_atomic(Path::new(path), format!("{}\n", m.version).as_bytes())?;
                println!("recorded installed version {} in {path}", m.version);
            }
            Ok(true)
        }
        Err(e) => {
            eprintln!("REJECTED: {e}");
            Ok(false)
        }
    }
}

fn inspect(argv: &[String]) -> Res<()> {
    let [path] = argv else {
        return Err(Fail::Usage("inspect takes one manifest path".into()));
    };
    let bytes = read(path)?;
    let (m, _, sig): (Manifest, _, _) = Manifest::parse(&bytes)?;
    println!("UNVERIFIED manifest {path} (use `latch verify` before trusting it)");
    println!("  version      {}", m.version);
    println!("  target       {}", m.target);
    println!("  image length {}", m.image_len);
    println!("  image sha3   {}", hex(&m.image_digest));
    println!("  key id       {}", hex(&m.key_id));
    println!("  signature    {} bytes (ML-DSA-65)", sig.len());
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = argv
        .split_first()
        .map(|(c, r)| (c.as_str(), r))
        .unwrap_or(("help", &[]));
    let result = match cmd {
        "keygen" => keygen(rest).map(|_| true),
        "sign" => sign(rest).map(|_| true),
        "verify" => verify(rest),
        "inspect" => inspect(rest).map(|_| true),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(true)
        }
        other => Err(Fail::Usage(format!("unknown command {other:?}"))),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(Fail::Run(e)) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Err(Fail::Usage(e)) => {
            eprintln!("error: {e}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

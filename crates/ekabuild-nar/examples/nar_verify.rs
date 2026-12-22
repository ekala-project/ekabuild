//! Verify `dump_path` + `NarHasher` against the real store, read-only.
//!
//! Reads store paths from stdin (one per line), asks `nix path-info --json`
//! for their recorded narHash/narSize in batches, dumps each path with
//! [`ekabuild_nar::dump_path`] and compares. With `--roundtrip`, each NAR of
//! at most 64 MiB is also parsed and re-written and must come out identical.
//!
//! ```sh
//! ls -d /nix/store/*-hello-* | cargo run --release --example nar_verify -- --roundtrip
//! ```
//!
//! Exits non-zero on any mismatch or error.

#![allow(clippy::unwrap_used)]

use std::io::{self, BufRead};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use ekabuild_core::hash::{Hash, HashFormat};
use ekabuild_nar::{NarHasher, copy_nar, dump_path};

const BATCH: usize = 100;
const ROUNDTRIP_MAX: u64 = 64 << 20;

#[derive(Debug)]
struct Expected {
    path: String,
    nar_hash: Hash,
    nar_size: u64,
}

/// `nix path-info --json` for a batch of paths.
fn path_info(paths: &[String]) -> Result<Vec<Expected>, String> {
    let out = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "path-info",
            "--json",
        ])
        .args(paths)
        .output()
        .map_err(|e| format!("running nix path-info: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nix path-info failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("bad JSON: {e}"))?;
    // Either `{path: info}` or, in newer versions, `{"version": n, "info": {…}}`.
    let map = match json.get("info").and_then(|v| v.as_object()) {
        Some(m) => m.clone(),
        None => json.as_object().cloned().ok_or("unexpected JSON shape")?,
    };
    let mut res = Vec::new();
    for p in paths {
        let base = p.trim_start_matches("/nix/store/");
        let info = map
            .get(p)
            .or_else(|| map.get(base))
            .filter(|v| !v.is_null())
            .ok_or_else(|| format!("{p}: not a valid path"))?;
        let h = info["narHash"]
            .as_str()
            .ok_or_else(|| format!("{p}: no narHash"))?;
        let nar_hash = Hash::parse_any_prefixed(h).map_err(|e| format!("{p}: {e}"))?;
        let nar_size = info["narSize"]
            .as_u64()
            .ok_or_else(|| format!("{p}: no narSize"))?;
        res.push(Expected {
            path: p.clone(),
            nar_hash,
            nar_size,
        });
    }
    Ok(res)
}

fn check(e: &Expected, roundtrip: bool) -> Result<bool, String> {
    let (_, hash, size) = dump_path(Path::new(&e.path), NarHasher::new(io::sink()))
        .map_err(|err| format!("dump: {err}"))?
        .finish();
    if hash != e.nar_hash || size != e.nar_size {
        // Tell our bugs apart from paths modified on disk behind Nix's back:
        // if `nix-store --dump` agrees with us, the store path itself changed.
        let theirs = nix_store_dump_hash(&e.path);
        let verdict = match theirs {
            Some((h, s)) if h == hash && s == size => {
                "nix-store --dump agrees with us: path modified on disk"
            }
            Some(_) => "nix-store --dump DISAGREES with us",
            None => "nix-store --dump unavailable",
        };
        return Err(format!(
            "MISMATCH ({verdict}): got {} / {size}, nix says {} / {}",
            hash.to_string_as(HashFormat::Sri, true),
            e.nar_hash.to_string_as(HashFormat::Sri, true),
            e.nar_size
        ));
    }
    if roundtrip && size <= ROUNDTRIP_MAX {
        let nar = dump_path(Path::new(&e.path), Vec::new()).map_err(|err| format!("{err}"))?;
        let again = copy_nar(&nar[..], Vec::new()).map_err(|err| format!("parse: {err}"))?;
        if again != nar {
            return Err("ROUNDTRIP MISMATCH".into());
        }
        return Ok(true);
    }
    Ok(false)
}

/// SHA-256 and size of `nix-store --dump <path>`.
fn nix_store_dump_hash(path: &str) -> Option<(Hash, u64)> {
    let mut child = Command::new("nix-store")
        .args(["--dump", path])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let mut tee = NarHasher::new(io::sink());
    io::copy(child.stdout.as_mut()?, &mut tee).ok()?;
    child.wait().ok()?.success().then_some(())?;
    let (_, h, s) = tee.finish();
    Some((h, s))
}

fn main() -> ExitCode {
    let roundtrip = std::env::args().any(|a| a == "--roundtrip");
    let paths: Vec<String> = io::stdin()
        .lock()
        .lines()
        .map(|l| l.unwrap().trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();

    let mut expected = Vec::new();
    let mut failures = 0usize;
    for batch in paths.chunks(BATCH) {
        match path_info(batch) {
            Ok(e) => expected.extend(e),
            Err(err) => {
                eprintln!("{err}");
                failures += batch.len();
            }
        }
    }

    let next = AtomicUsize::new(0);
    let matched = AtomicUsize::new(0);
    let roundtripped = AtomicUsize::new(0);
    let bytes = AtomicUsize::new(0);
    let failed = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(16));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(e) = expected.get(i) else { break };
                    match check(e, roundtrip) {
                        Ok(rt) => {
                            matched.fetch_add(1, Ordering::Relaxed);
                            bytes.fetch_add(e.nar_size as usize, Ordering::Relaxed);
                            if rt {
                                roundtripped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(err) => failed.lock().unwrap().push(format!("{}: {err}", e.path)),
                    }
                }
            });
        }
    });

    let failed = failed.into_inner().unwrap();
    for f in &failed {
        println!("{f}");
    }
    failures += failed.len();
    println!(
        "checked {} paths ({} NAR bytes): {} matched, {} failed; {} round-tripped",
        paths.len(),
        bytes.load(Ordering::Relaxed),
        matched.load(Ordering::Relaxed),
        failures,
        roundtripped.load(Ordering::Relaxed),
    );
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

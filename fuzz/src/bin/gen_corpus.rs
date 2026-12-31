//! Seed corpora and replay, without libFuzzer.
//!
//! - `gen-corpus [DIR [TARGET...]]`: writes the generated seeds to
//!   `DIR/<target>/` (default `fuzz/corpus`), one file per seed named by its
//!   BLAKE3 hash, after running each through its target's check (a seed
//!   that fails its own check is a bug here). Existing files are kept.
//! - `gen-corpus --replay TARGET FILE...`: runs files (crash artifacts,
//!   corpus entries) through TARGET's check, as the fuzz target would.

use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--replay") {
        let target = args.get(1).expect("--replay TARGET FILE...");
        let check = ekabuild_fuzz::check(target).expect("unknown target");
        for f in &args[2..] {
            println!("{target}: {f}");
            check(&std::fs::read(f)?);
        }
        return Ok(());
    }
    let root = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus"));
    let only = args.get(1..).unwrap_or_default();
    for (target, _) in ekabuild_fuzz::TARGETS {
        if !only.is_empty() && !only.iter().any(|t| t == target) {
            continue;
        }
        let check = ekabuild_fuzz::check(target).expect("every target has a check");
        let dir = root.join(target);
        std::fs::create_dir_all(&dir)?;
        let seeds = ekabuild_fuzz::seeds::corpus(target);
        assert!(!seeds.is_empty(), "no seeds for {target}");
        for s in &seeds {
            check(s);
            std::fs::write(dir.join(blake3::hash(s).to_hex().as_str()), s)?;
        }
        println!("{target}: {} seeds", seeds.len());
    }
    Ok(())
}

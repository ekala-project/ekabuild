//! The `(root → narHash)` cache on a real tree (`docs/m7-design.md` §7,
//! WP15; `docs/m7f-eval-results.md`).
//!
//! ```sh
//! cargo run --release -p ekabuild-store --example root_hash_bench -- <out-dir> <tree> [<tree-b>]
//! ```
//!
//! Serialises `<tree>` to a NAR in memory (as a client would), then, on a
//! fresh store under `<out-dir>`:
//!
//! 1. ingests it (cold: every object new);
//! 2. ingests it again (an unchanged re-add over the worker protocol: the
//!    bytes arrive, so SHA-256 and BLAKE3 are recomputed, nothing written);
//! 3. renders its narHash from the CAS by root (what a tree upload by root
//!    would cost without the cache);
//! 4. looks the root up in the cache (with it);
//! 5. with `<tree-b>`: ingests it (a nixpkgs bump: only changed files new),
//!    and counts the files and bytes that were new.
//!
//! Prints one line per step (seconds, MB/s) and the cache counters.

use std::path::Path;
use std::time::Instant;

use ekabuild_nar::dump_path;
use ekabuild_store::{Store, StoreConfig};

fn secs(t: Instant) -> f64 {
    t.elapsed().as_secs_f64()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: root_hash_bench <out-dir> <tree> [<tree-b>]");
        std::process::exit(2);
    }
    let out = Path::new(&args[0]);
    let t = Instant::now();
    let nar = dump_path(Path::new(&args[1]), Vec::new())?;
    let mb = nar.len() as f64 / 1e6;
    println!("dump (client NAR walk)  {:7.3} s  {:.1} MB", secs(t), mb);

    let store = Store::open(out, StoreConfig::default())?;
    let rate = |s: f64| mb / s;

    let t = Instant::now();
    let ing = store.ingest_nar(&nar[..], Some(nar.len() as u64))?;
    let s = secs(t);
    let root = ing.root().clone();
    let digest = ing.nar().clone();
    println!(
        "ingest cold             {s:7.3} s  {:7.0} MB/s  {} files",
        rate(s),
        ing.files()
    );
    println!(
        "  new objects {}, {:.1} MB written to packs (compressed)",
        ing.new_objects(),
        ing.new_bytes() as f64 / 1e6
    );
    // Not registered: the objects stay in the packs (pending), which is
    // enough for the CAS lookups and the render below.
    drop(ing);

    let t = Instant::now();
    let again = store.ingest_nar(&nar[..], Some(nar.len() as u64))?;
    let s = secs(t);
    println!("ingest unchanged        {s:7.3} s  {:7.0} MB/s", rate(s));
    drop(again);

    let t = Instant::now();
    let rendered = store.render_nar_digest(&root)?;
    let s = secs(t);
    println!("narHash by render       {s:7.3} s  {:7.0} MB/s", rate(s));
    assert_eq!(rendered, digest, "rendered narHash differs from the ingest");

    let t = Instant::now();
    let cached = store.root_nar_digest(&root)?;
    let s = secs(t);
    println!("narHash from cache      {:7.3} ms", s * 1e3);
    assert_eq!(cached, digest);

    if let Some(b) = args.get(2) {
        let nar_b = dump_path(Path::new(b), Vec::new())?;
        let t = Instant::now();
        let ing = store.ingest_nar(&nar_b[..], Some(nar_b.len() as u64))?;
        let s = secs(t);
        println!(
            "ingest bump (tree b)    {s:7.3} s  {:.1} MB NAR, {} files",
            nar_b.len() as f64 / 1e6,
            ing.files()
        );
        println!(
            "  new objects {}, {:.1} MB written to packs (compressed)",
            ing.new_objects(),
            ing.new_bytes() as f64 / 1e6
        );
    }
    let st = store.root_hash_stats();
    println!(
        "cache: {} hits, {} misses, {} entries",
        st.hits, st.misses, st.entries
    );
    Ok(())
}

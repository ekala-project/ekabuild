//! Reads this machine's real `/nix/var/nix/db/db.sqlite` strictly read-only
//! and imports it into a temporary ekabuild DB. Ignored by default:
//!
//! ```sh
//! cargo test --release -p ekabuild-db --test real_nix_db -- --ignored --nocapture
//! ```
//!
//! Set `EKABUILD_REAL_NIX_DB` to read another DB.
#![allow(clippy::unwrap_used)]

use std::time::Instant;

use ekabuild_db::nixdb::{self, ImportOptions, NixDb, NixDbOptions};
use ekabuild_db::{Db, DbOptions};

#[test]
#[ignore = "reads the host's /nix/var/nix/db/db.sqlite"]
fn import_real_nix_db() {
    let path = std::env::var("EKABUILD_REAL_NIX_DB")
        .unwrap_or_else(|_| "/nix/var/nix/db/db.sqlite".to_owned());

    let t = Instant::now();
    let nix = NixDb::open(&path, NixDbOptions::default()).unwrap();
    let count = nix.path_count().unwrap();
    let max_id = nix.max_path_id().unwrap();
    println!(
        "opened {path} (wal={}, schema={:?}, BuildTraceV3={}, legacy Realisations={}): \
         {count} paths, max id {max_id}, in {:?}",
        nix.is_wal(),
        nix.schema_version().unwrap(),
        nix.has_table("BuildTraceV3").unwrap(),
        nix.has_legacy_realisations().unwrap(),
        t.elapsed()
    );

    let t = Instant::now();
    let mut n = 0u64;
    let mut refs = 0u64;
    nix.for_each_path(5000, |r| {
        n += 1;
        refs += r.info.info.references.len() as u64;
        Ok(())
    })
    .unwrap();
    println!("iterated {n} paths, {refs} refs in {:?}", t.elapsed());

    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path().join("ekabuild.sqlite"), DbOptions::default()).unwrap();
    let t = Instant::now();
    let rep = nixdb::import(&nix, &db, &ImportOptions::default()).unwrap();
    let first = t.elapsed();
    println!("import: {rep:?} in {first:?}");

    let t = Instant::now();
    let again = nixdb::import(&nix, &db, &ImportOptions::default()).unwrap();
    println!("re-import: {again:?} in {:?}", t.elapsed());

    let ours = db.path_count().unwrap();
    println!("ekabuild DB now has {ours} paths");
    assert!(rep.imported > 0);
    assert_eq!(
        rep.imported + rep.already_present + rep.vanished,
        rep.scanned + rep.pulled_forward
    );
    assert!(ours >= count.saturating_sub(100), "{ours} vs {count}");
}

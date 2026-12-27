//! `ekabuild rollback --to-nix`: the last registration step of the rollback
//! to C++ Nix (Decision 37 (b); `docs/release-readiness.md` §4.3).
//!
//! Run as root after `nix-store --load-db < validity.dump` (C++ Nix writes
//! the rows itself, from `ekabuild-store-check export-validity`), with
//! ekabuildd stopped. It takes the ekabuild state lock (`<state>/lock`, so
//! no ekabuildd can start) and the fence (`db/big-lock` exclusively, so no
//! C++ `LocalStore` is open), then fills into `db.sqlite` what the
//! `--load-db` format cannot carry: content addresses, `ultimate`,
//! registration times, signatures and realisations
//! ([`ekabuild_db::nixdb_rollback`]). This is the only code that writes
//! Nix's `db.sqlite`; ekabuildd never does.

use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ekabuild_coexist::{Fence, NixStateDir};
use ekabuild_core::StoreDir;
use ekabuild_db::nixdb_rollback::{self, WriteBackOptions};

/// What to roll back.
#[derive(Debug)]
pub(crate) struct Options {
    /// The ekabuild state dir (`/nix/var/nix/ekabuild`).
    pub state_dir: PathBuf,
    /// Nix's state dir (`/nix/var/nix`).
    pub nix_state: PathBuf,
    /// The store dir (`/nix/store`).
    pub store_dir: String,
    /// Report only; write nothing.
    pub dry_run: bool,
    /// How long to wait for the fence.
    pub fence_timeout: Duration,
}

pub(crate) fn run(o: &Options) -> Result<String, String> {
    // ekabuildd holds `<state>/lock` exclusively while it runs; holding it
    // here also keeps a socket-activated ekabuildd from starting meanwhile.
    let lock_path = o.state_dir.join("lock");
    let lock = File::options()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("opening '{}': {e}", lock_path.display()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(format!(
                "'{}' is locked: ekabuildd (or another ekabuild tool) is running; stop \
                 ekabuild.socket and ekabuild.service first",
                lock_path.display()
            ));
        }
        Err(TryLockError::Error(e)) => {
            return Err(format!("locking '{}': {e}", lock_path.display()));
        }
    }
    let nix = NixStateDir::new(&o.nix_state);
    let fence = Fence::acquire(&nix, Some(o.fence_timeout)).map_err(|e| {
        format!("taking the fence: {e} (a C++ Nix process has the store open; wait for it or stop nix-daemon)")
    })?;
    let db_file = o.state_dir.join("db/ekabuild.sqlite");
    let db = ekabuild_db::Db::open_read_only(&db_file, 1)
        .map_err(|e| format!("opening '{}': {e}", db_file.display()))?;
    let (infos, reals) = nixdb_rollback::read_ekabuild(&db).map_err(|e| e.to_string())?;
    drop(db);
    let nix_db = nix.db_sqlite();
    let r = nixdb_rollback::write_back(
        &nix_db,
        &infos,
        &reals,
        &WriteBackOptions {
            store_dir: StoreDir::new(&o.store_dir),
            dry_run: o.dry_run,
            ..WriteBackOptions::default()
        },
    )
    .map_err(|e| format!("writing '{}': {e}", nix_db.display()))?;
    fence.verify().map_err(|e| e.to_string())?;
    drop(fence);
    drop(lock);
    Ok(report(&nix_db, &r))
}

fn report(nix_db: &Path, r: &nixdb_rollback::WriteBackReport) -> String {
    let mut s = format!(
        "rollback --to-nix{}: {} ekabuild paths; '{}': {} CA fields set ({} already there), \
         {} rows gained signatures, {} ultimate, {} registration times; realisations: {} added, \
         {} already there, {} conflicting, {} skipped\n",
        if r.committed {
            ""
        } else {
            " (dry run, nothing written)"
        },
        r.paths,
        nix_db.display(),
        r.ca_set,
        r.ca_present,
        r.sigs_added,
        r.ultimate_set,
        r.registration_times,
        r.realisations_added,
        r.realisations_present,
        r.realisation_conflicts,
        r.realisations_skipped,
    );
    if r.not_in_nix > 0 {
        s.push_str(&format!(
            "warning: {} paths valid in ekabuild are not valid in C++ Nix's DB (run \
             `nix-store --load-db < validity.dump` first, then rerun)\n",
            r.not_in_nix
        ));
    }
    if r.different > 0 {
        s.push_str(&format!(
            "note: {} paths have other contents in C++ Nix's DB; left alone\n",
            r.different
        ));
    }
    for p in &r.ca_conflicts {
        s.push_str(&format!(
            "warning: {p}: C++ Nix has another CA field; left alone\n"
        ));
    }
    for p in &r.ca_invalid {
        s.push_str(&format!(
            "warning: {p}: ekabuild's CA field does not reproduce the path; not written\n"
        ));
    }
    s
}

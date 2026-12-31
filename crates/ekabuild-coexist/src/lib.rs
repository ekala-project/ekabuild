//! Coexistence with C++ Nix on one `/nix/store`: detection, policy, and the
//! store fence.
//!
//! The model is specified in `research/coexistence.md` (§3 detection, §4 the
//! GC hazard, §7.2 policy) and README Decision 18 (fence mode).
//!
//! # Why this crate exists
//!
//! C++ Nix's garbage collector deletes every `/nix/store` entry that is not
//! valid in *its* `db.sqlite`, and filters every root source except temp
//! roots by that same validity (`nix:src/libstore/gc.cc`, `collectGarbage`,
//! `findRoots`, `maybeDeleteReferrersClosure`). C++ builds and `addToStore`
//! also delete existing-but-invalid paths (`nix:src/libstore/local-store.cc`).
//! ekabuild never writes `db.sqlite`, so any path it owns is at risk from any
//! C++ `LocalStore` that runs while ekabuild owns the store.
//!
//! # The three modes ([`Mode`], decided by [`decide`])
//!
//! - **Refuse** (the default on conflicting evidence): do nothing to the
//!   store or the daemon socket, report the culprits.
//! - **Guest**: a C++ nix-daemon owns the socket, store and GC. ekabuild reads
//!   `db.sqlite` read-only, writes only through nix-daemon, never collects
//!   `/nix/store`, and so never has paths C++ Nix doesn't know.
//! - **Owner**: after an explicit takeover, ekabuild serves the socket and
//!   holds the [`Fence`].
//!
//! # The fence
//!
//! Every C++ `LocalStore` constructor takes `db/big-lock` shared and blocks
//! if it cannot (`nix:src/libstore/local-store.cc`, via `lockFile` in
//! `nix:src/libstore/unix/pathlocks.cc`). Holding it **exclusively** keeps
//! every C++ store opener out of the store. Instead of writing, it waits with
//! `waiting for the big Nix store lock...`. [`Fence`] holds that lock, can be
//! handed to systemd's fd store and adopted back, so the lock survives
//! restarts (see the [`fence`] module docs for the wiring).
//!
//! # Detection ([`detect`])
//!
//! Detection is passive: `/proc/locks` for `flock` holders on `big-lock`,
//! `gc.lock` and `temproots/*` (matched by superblock device and inode, see
//! [`mounts`]); `/proc/net/unix` for a listener on the daemon
//! socket (never `connect()`, which would socket-activate nix-daemon);
//! `systemctl show` for unit state; `/proc/*/{comm,exe}` for Nix processes.
//!
//! # Temp roots ([`temproots`])
//!
//! Read-only helpers for `temproots/*` (`nix:src/libstore/gc.cc`,
//! `addTempRoots`/`findTempRoots`): listing with lock state, parsing the
//! NUL-terminated store paths, and a non-blocking lock probe that is refused
//! on the system state directory.

pub mod detect;
mod error;
pub mod fence;
pub mod mounts;
mod paths;
pub mod policy;
pub mod procfs;
pub mod systemd;
pub mod temproots;

pub use detect::{DetectOptions, Detection, LockHolder, detect};
pub use error::{Error, Result};
pub use fence::Fence;
pub use mounts::{LocalFileId, MountTable};
pub use paths::{DEFAULT_STATE_DIR, FileId, NixStateDir};
pub use policy::{Decision, Finding, Mode, PolicyConfig, Requested, decide};
pub use temproots::{
    LockState, TempRoots, TempRootsFile, list_temp_roots, parse_temp_roots, probe_temp_roots_lock,
    read_temp_roots,
};

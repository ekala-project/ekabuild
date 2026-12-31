//! Local build execution for ekabuild (M3, `docs/m3-design.md` §2.2, §5, §6).
//!
//! Modules are owned by separate work packages:
//! - `env`: builder environment and options (WP2)
//! - `register`: output registration (WP4)
//! - `local`, `log`, `builddir`, `hooks`: local executor and logs (WP6)
//! - `recursive`: recursive Nix and `builder-rpc-v0` (WP10)
//! - `uids`: build uid brokers, per-build subuids (M7a WP1)
//! - `external`: `external-builders` (Decision 42 (g))

pub mod builddir;
pub mod cgroup;
pub mod elfdeps;
pub mod env;
pub mod external;
pub mod hooks;
pub mod local;
pub mod log;
pub mod recursive;
pub mod register;
pub mod sandbox;
pub mod uids;

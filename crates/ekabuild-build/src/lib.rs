//! Local build execution for ekabuild (M3, `docs/m3-design.md` §2.2, §5, §6).
//!
//! Modules are owned by separate work packages:
//! - `env`: builder environment and options (WP2)
//! - `register`: output registration (WP4)
//! - `local`, `log`, `builddir`, `hooks`: local executor and logs (WP6)

pub mod env;
pub mod register;

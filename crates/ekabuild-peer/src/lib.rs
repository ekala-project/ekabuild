//! ekabuild remote executors (M5); iroh peers and the lease executor come
//! in M6 (`research/architecture-roadmap.md`).
//!
//! [`remote`] drives build machines from the `builders` setting
//! (`docs/m5-design.md` §2): stock or ekabuild daemons over `ssh-ng://`,
//! `unix://` and local stores with the worker protocol, and
//! `nix-store --serve --write` over `ssh://`.

pub mod remote;

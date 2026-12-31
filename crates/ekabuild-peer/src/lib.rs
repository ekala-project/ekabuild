//! ekabuild remote executors (M5); iroh peers and the lease executor come
//! in M6 (`research/architecture-roadmap.md`).
//!
//! [`remote`] drives build machines from the `builders` setting
//! (`docs/m5-design.md` §2): stock or ekabuild daemons over `ssh-ng://`,
//! `unix://` and local stores with the worker protocol, and
//! `nix-store --serve --write` over `ssh://`.
//!
//! [`iroh`] is the M6 peer transport (`docs/m6-design.md` §2): node keys,
//! the endpoint and acceptor, and the connector `ekabuild://` machines use.
//!
//! [`lease`] is the M6b lease executor's protocol side (§3): `ekalease2`
//! and ekapkgs `ekalease1` tickets, redemption, limits and drain.
//!
//! [`dialin`] is the dial-in builders' protocol side
//! (`docs/m8-dialin-design.md`): join tokens and the `DialinJoin` bodies.

// The dev shell's nightly (1.100) overflows the default limit (128) proving
// the remote executor's boxed futures `Send`; stable 1.98 does not.
#![recursion_limit = "256"]

pub mod bandwidth;
pub mod dialin;
pub mod iroh;
pub mod lease;
pub mod remote;

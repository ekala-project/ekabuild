//! The isolation seam: where the M3b namespace sandbox plugs in.
//!
//! Each stage calls one hook. For [`Isolation::None`] both are no-ops; for
//! [`Isolation::Namespaces`] they will do §4.2's steps once Decision D2 lands
//! (`ekabuild-sys::sandbox` providing `unshare`, `personality` and the seccomp
//! install). Until then they refuse, as [`crate::SandboxSpec::validate`]
//! already does, so a spec that slips past validation still cannot run
//! unsandboxed by accident.

use crate::{Isolation, NamespaceSpec};

/// Stage 1, before stage 2 is spawned. M3b (§4.2 stage 1 steps 3–5):
/// `PR_SET_PDEATHSIG`, `unshare(USER|NS|PID|IPC|UTS|CGROUP[|NET])`, write
/// `setgroups`/`uid_map`/`gid_map`, raise inheritable+ambient capabilities.
/// Stage 2 then starts as PID 1 of the new PID namespace.
pub(super) fn enter(isolation: &Isolation) -> Result<(), String> {
    match isolation {
        Isolation::None => Ok(()),
        Isolation::Namespaces(ns) => enter_namespaces(ns),
    }
}

/// Stage 2, after `setsid` and before the hardening. M3b (§4.2 stage 2 steps
/// 1–3): `lo` over rtnetlink, hostname, the chroot mounts, `pivot_root`,
/// clearing the ambient capabilities.
pub(super) fn prepare_root(isolation: &Isolation) -> Result<(), String> {
    match isolation {
        Isolation::None => Ok(()),
        Isolation::Namespaces(ns) => prepare_namespaced_root(ns),
    }
}

fn enter_namespaces(_: &NamespaceSpec) -> Result<(), String> {
    Err(unsupported())
}

fn prepare_namespaced_root(_: &NamespaceSpec) -> Result<(), String> {
    Err(unsupported())
}

fn unsupported() -> String {
    crate::SpecError::Unsupported("the namespace sandbox").to_string()
}

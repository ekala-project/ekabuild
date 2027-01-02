//! Determinate Nix's provenance in ekabuildd (Decision 42 (i);
//! `research/upstream/determinate-nix.md` §2.2): an unsigned JSON record
//! per path of where it came from, behind
//! `experimental-features = provenance` as in Determinate.
//!
//! With the feature, ekabuildd:
//! - offers the `provenance` worker feature, and, when a client negotiates
//!   it, reads the provenance sent with `AddToStore`, `AddToStoreNar` and
//!   (with `versionedAddToStoreMultiple`) `AddMultipleToStore`, and sends
//!   the recorded one with every path info;
//! - records a `build` record for the outputs of local builds
//!   (`host-name`, `build-provenance-tags`), whose `next` is the
//!   derivation's provenance;
//! - records a `copied` record for a path substituted from a binary cache
//!   (`from`: the cache's URI; `next`: the narinfo's `Provenance`).
//!
//! The recorded provenance is also served (`Provenance:` narinfo line) by
//! the HTTP cache endpoint and published by `ekabuild push`, feature or
//! not: it is only there if it was recorded.
//!
//! Recording is best effort: a failure is logged and never fails the
//! operation, since the record is metadata nobody's correctness depends on.

use ekabuild_build::local::BuildProvenance;
use ekabuild_config::DaemonSettings;
use ekabuild_core::{StorePath, UnkeyedValidPathInfo};

use crate::state::Daemon;

/// Determinate's experimental feature.
pub(crate) const XP_PROVENANCE: &str = "provenance";

/// Whether `experimental-features` (daemon-wide) has `provenance`.
pub(crate) fn enabled(daemon: &Daemon) -> bool {
    crate::build_ops::xp_names(&daemon.settings).contains(XP_PROVENANCE)
}

/// What local builds record, or `None` without the feature.
pub(crate) fn build_settings(daemon: &Daemon) -> Option<BuildProvenance> {
    if !enabled(daemon) {
        return None;
    }
    Some(build_provenance(&daemon.settings))
}

fn build_provenance(s: &DaemonSettings) -> BuildProvenance {
    let host = s
        .other
        .get("host-name")
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .or_else(|| {
            let u = rustix::system::uname();
            let n = u.nodename().to_string_lossy().into_owned();
            (!n.is_empty()).then_some(n)
        });
    BuildProvenance {
        build_host: host,
        // Determinate refuses a bad value at startup and a bad tag name
        // fails the build; here it is a warning and no tags.
        tags: ekabuild_core::provenance::parse_tags(
            s.other
                .get("build-provenance-tags")
                .map_or("", String::as_str),
        )
        .unwrap_or_else(|e| {
            tracing::warn!("{e}; recording builds without tags");
            std::collections::BTreeMap::new()
        }),
    }
}

/// Records provenance for registered paths (each keeps a provenance it
/// already has). Logs failures.
pub(crate) fn record(daemon: &Daemon, entries: Vec<(StorePath, String)>) {
    if entries.is_empty() {
        return;
    }
    if let Err(e) = daemon.store.record_provenance(&entries) {
        tracing::warn!("recording the provenance of {} path(s): {e}", entries.len());
    }
}

/// Sets `info.provenance` to the recorded provenance of `path`. A failed
/// read is logged and leaves it unset.
pub(crate) fn fill(daemon: &Daemon, path: &StorePath, info: &mut UnkeyedValidPathInfo) {
    match daemon.store.path_provenance(path) {
        Ok(p) => info.provenance = p,
        Err(e) => tracing::warn!("reading the provenance of '{path}': {e}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn build_settings_from_config() {
        let mut s = DaemonSettings::default();
        s.set("host-name", "builder-1").unwrap();
        s.set("build-provenance-tags", r#"{"ci": "1", "team": "core"}"#)
            .unwrap();
        let p = build_provenance(&s);
        assert_eq!(p.build_host.as_deref(), Some("builder-1"));
        assert_eq!(p.tags.len(), 2);
        assert_eq!(p.tags["team"], "core");
        let p = build_provenance(&DaemonSettings::default());
        assert!(p.build_host.is_some());
        assert!(p.tags.is_empty());
    }
}

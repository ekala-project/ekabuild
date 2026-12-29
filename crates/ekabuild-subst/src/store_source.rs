//! Stores other than binary caches used as substituters: `ssh-ng://`,
//! `ssh://`, `daemon`/`unix://…` and local stores at another root
//! (`/root`, `local?root=…`).
//!
//! Upstream substitutes from any `Store`
//! (`nix:src/libstore/build/store-object-substitution-goal.cc`): it asks
//! the substituter for the path's `ValidPathInfo` (`queryPathInfo`),
//! applies the same trust check as for a binary cache
//! (`!sub->config.isTrusted && pathInfoIsUntrusted(info)`), substitutes the
//! references first, and then copies the NAR (`copyStorePath`, which calls
//! `narFromPath`). Such a store's settings are `StoreConfig`'s defaults
//! (`nix:src/libstore/include/nix/store/store-api.hh`): `priority` 0,
//! `want-mass-query` false, `trusted` false, unless the URI sets them; it
//! has no `nix-cache-info`, and its store dir is ours unless `?store=` says
//! otherwise.
//!
//! This crate does not open such stores itself (that needs the protocol
//! clients and the ssh transport of `ekabuild-peer`): a
//! [`StoreConnector`] given to [`SubstShared`](crate::SubstShared) maps a
//! store URI to a [`StoreSource`]. The cache layer turns the source's path
//! info into a [`NarInfo`](crate::NarInfo) (uncompressed, with a synthetic
//! `URL`), so the rest of substitution (priorities, trust checks,
//! references first, shared downloads, verification, sinks) is the binary
//! caches'.

use std::fmt;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_core::{DrvOutput, StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo};
use futures::future::BoxFuture;
use tokio::sync::mpsc;

/// An error from a [`StoreSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSourceError {
    /// The message, naming the store.
    pub message: String,
    /// The store could not be reached at all (spawning, connecting, the
    /// handshake): the substituter is disabled for a while, as upstream's
    /// `RemoteStore` fails fast after a failed connection
    /// (`nix:src/libstore/remote-store.cc`, "opening a connection to
    /// remote store '…' previously failed").
    pub connect: bool,
}

impl StoreSourceError {
    /// An error of an operation.
    pub fn op(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            connect: false,
        }
    }

    /// The store could not be reached.
    pub fn connect(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            connect: true,
        }
    }
}

impl fmt::Display for StoreSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreSourceError {}

/// A store that substitutes: path infos and NARs.
pub trait StoreSource: Send + Sync + fmt::Debug {
    /// `queryPathInfo`: `None` if the path is not valid there.
    fn query_path_info<'a>(
        &'a self,
        path: &'a StorePath,
    ) -> BoxFuture<'a, Result<Option<UnkeyedValidPathInfo>, StoreSourceError>>;

    /// `narFromPath`: send the path's NAR to `tx` in chunks; returns its
    /// size. A closed `tx` (the substitution was cancelled) may end it
    /// with any error.
    fn nar_from_path<'a>(
        &'a self,
        path: &'a StorePath,
        tx: &'a mpsc::Sender<io::Result<Bytes>>,
    ) -> BoxFuture<'a, Result<u64, StoreSourceError>>;

    /// `queryRealisation` (build-trace entries); `None` if the store has
    /// none or cannot say (the default).
    fn query_realisation<'a>(
        &'a self,
        _id: &'a DrvOutput,
    ) -> BoxFuture<'a, Result<Option<UnkeyedRealisation>, StoreSourceError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Opens [`StoreSource`]s for store URIs (implemented by the daemon).
pub trait StoreConnector: Send + Sync + fmt::Debug {
    /// The source for `uri` (a store URI with its parameters, less those
    /// the substituter itself reads: `priority`, `want-mass-query`,
    /// `trusted`), whose paths live in `store_dir`. Must not do I/O:
    /// connections are opened when first needed, and may be shared by
    /// every source of the same URI.
    fn open(&self, uri: &str, store_dir: &StoreDir) -> Result<Arc<dyn StoreSource>, String>;
}

/// Whether `uri` names a store rather than a binary cache, as upstream's
/// `StoreReference::parse` reads it (`nix:src/libstore/store-reference.cc`):
/// `ssh://`, `ssh-ng://`, `unix://`, `local://`, `daemon`, `local` (each
/// with or without parameters), or a path (no `://`, a `/`).
pub fn is_store_uri(uri: &str) -> bool {
    let base = uri.split('?').next().unwrap_or(uri);
    if let Some((scheme, _)) = base.split_once("://") {
        return matches!(scheme, "ssh" | "ssh-ng" | "unix" | "local");
    }
    matches!(base, "daemon" | "local") || base.contains('/')
}

/// The parameters the substituter reads from a store URI.
pub(crate) const SUBSTITUTER_PARAMS: &[&str] = &["priority", "want-mass-query", "trusted"];

/// `uri` split into the human-readable URI (`getHumanReadableURI`: without
/// parameters), the URI for the [`StoreConnector`] (without
/// [`SUBSTITUTER_PARAMS`]), and every `(name, value)` parameter, decoded.
pub(crate) fn split_store_uri(uri: &str) -> (String, String, Vec<(String, String)>) {
    let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut params = Vec::new();
    let mut kept = Vec::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let (k, v) = (percent_decode(k), percent_decode(v));
        if !SUBSTITUTER_PARAMS.contains(&k.as_str()) {
            kept.push(kv);
        }
        params.push((k, v));
    }
    let mut store = base.to_owned();
    if !kept.is_empty() {
        store.push('?');
        store.push_str(&kept.join("&"));
    }
    (base.to_owned(), store, params)
}

/// `%XX` decoding of a URI query component.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_uris() {
        for u in [
            "ssh://host",
            "ssh-ng://user@host:22?remote-store=/r",
            "unix:///run/sock",
            "daemon",
            "daemon?priority=10",
            "local",
            "local?root=/r",
            "local:///r",
            "/r",
            "/r?trusted=1",
            "./rel/store",
        ] {
            assert!(is_store_uri(u), "{u}");
        }
        for u in [
            "https://cache.nixos.org",
            "file:///srv/cache",
            "ekacas+file:///state",
            "s3://bucket",
            "auto",
            "mounted-ssh-ng://host",
        ] {
            assert!(!is_store_uri(u), "{u}");
        }
    }

    #[test]
    fn split() {
        let (shown, store, params) =
            split_store_uri("ssh-ng://localhost?priority=5&remote-store=%2Fr%3Fa%3D1&trusted=1");
        assert_eq!(shown, "ssh-ng://localhost");
        assert_eq!(store, "ssh-ng://localhost?remote-store=%2Fr%3Fa%3D1");
        assert_eq!(
            params,
            vec![
                ("priority".to_owned(), "5".to_owned()),
                ("remote-store".to_owned(), "/r?a=1".to_owned()),
                ("trusted".to_owned(), "1".to_owned()),
            ]
        );
        let (shown, store, params) = split_store_uri("daemon");
        assert_eq!((shown.as_str(), store.as_str()), ("daemon", "daemon"));
        assert!(params.is_empty());
        let (_, store, _) = split_store_uri("/r?trusted=1");
        assert_eq!(store, "/r");
    }
}

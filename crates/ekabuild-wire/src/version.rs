//! Protocol versions and worker-protocol features.
//!
//! Mirrors `WorkerProto::Version` (`nix:src/libstore/include/nix/store/worker-protocol.hh`,
//! `nix:src/libstore/worker-protocol.cc`) and `ServeProto::Version`
//! (`nix:src/libstore/include/nix/store/serve-protocol.hh`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;

/// A `major.minor` protocol version number, encoded `(major << 8) | minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VersionNumber {
    pub major: u8,
    pub minor: u8,
}

impl VersionNumber {
    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }

    /// `(major << 8) | minor`.
    pub const fn to_wire(self) -> u64 {
        ((self.major as u64) << 8) | self.minor as u64
    }

    /// Decode, ignoring bits above the low 16 (as upstream `fromWire`,
    /// which masks with `0xff00` / `0x00ff`).
    pub const fn from_wire(wire: u64) -> Self {
        Self {
            major: ((wire & 0xff00) >> 8) as u8,
            minor: (wire & 0x00ff) as u8,
        }
    }
}

impl fmt::Display for VersionNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The serve protocol's version is a bare number.
pub type ServeVersion = VersionNumber;

/// A worker protocol feature name.
pub type Feature = String;

/// `DrvOutput` is `(drvPath, outputName)` and `UnkeyedRealisation` is
/// `(outPath, sigs)`; changes `BuildResult.builtOutputs`.
pub const FEATURE_REALISATION_WITH_PATH: &str = "realisation-with-path-not-hash";
/// `CollectGarbage` carries a tagged `GCPaths`.
pub const FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS: &str = "delete-dead-specific-referrers";
/// The client must not send `SetOptions` (recursive daemons).
pub const FEATURE_DISABLE_SET_OPTIONS: &str = "disable-set-options";
/// Op 1001 `AddToStoreScanning` is allowed (recursive daemons).
pub const FEATURE_ADD_TO_STORE_SCANNING: &str = "add-to-store-scanning";
/// Op 1000 `SubmitOutput` is allowed (`builder-rpc-v0` daemons).
pub const FEATURE_SUBMIT_OUTPUT: &str = "submit-output";
/// Op 49 `AddTempRoots` may be used.
pub const FEATURE_ADD_TEMP_ROOTS: &str = "addTempRoots";
/// Op 50 `QueryPathInfos` may be used (Determinate Nix,
/// `det:src/libstore/daemon.cc:1007-1035`; not in upstream 2.37).
pub const FEATURE_QUERY_PATH_INFOS: &str = "queryPathInfos";
/// Op 48 `QueryActiveBuilds` may be used (Determinate Nix,
/// `det:src/libstore/daemon.cc:1185-1192`; not in upstream 2.37).
pub const FEATURE_QUERY_ACTIVE_BUILDS: &str = "queryActiveBuilds";
/// Determinate Nix (`det:src/libstore/worker-protocol.cc:443,460`,
/// `daemon.cc:526,1086`; `research/upstream/determinate-nix.md` §2.1):
/// one more string, a provenance JSON or `""`, at the end of every
/// `UnkeyedValidPathInfo`, after the arguments of `AddToStore` (≥ 1.25) and
/// after `ca` in `AddToStoreNar`. Provenance is unsigned metadata
/// (`ekabuild_core::provenance`). ekabuildd offers it only with
/// `experimental-features = provenance`, as Determinate's daemon.
pub const FEATURE_PROVENANCE: &str = "provenance";
/// Determinate Nix (`det:src/libstore/daemon.cc:623`): the `ValidPathInfo`s
/// inside the framed stream of `AddMultipleToStore` are encoded at the
/// negotiated version and features (so with provenance when that is
/// negotiated) instead of the fixed 1.16.
pub const FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE: &str = "versionedAddToStoreMultiple";
/// Determinate Nix (`det:src/libstore/remote-store.cc:119-125`,
/// `worker-protocol-connection.cc:274-281`, `daemon.cc:1306,1356`): the
/// client sends a W3C `traceparent` string (possibly empty) once after the
/// feature exchange, before the post-handshake fields, and once after every
/// opcode, before the operation's arguments.
pub const FEATURE_OPEN_TELEMETRY: &str = "open-telemetry";
/// Determinate Nix (`det:src/libstore/daemon.cc:203-220`): the daemon may
/// send named activities as `STDERR_START_ACTIVITY_STRINGLY`
/// ([`crate::worker::StderrCode::StartActivityStringly`]).
pub const FEATURE_NAMED_ACTIVITIES: &str = "named-activities";
/// Determinate Nix (`det:src/libstore/daemon.cc:49-75,241-258`): the daemon
/// may send `STDERR_RESULT_STRINGLY`, and fields may carry tag 2 (a JSON
/// string).
pub const FEATURE_STRINGLY_RESULTS: &str = "stringly-results";

/// ekabuild extension, client side only: "treat this connection as
/// untrusted". Lowering one's own privilege is always safe, so the server
/// honours it from any peer. `ekabuildd --stdio --force-untrusted` sends it
/// when splicing to a daemon socket, in place of upstream's in-process
/// proxy (`nix:src/nix/unix/daemon.cc`, `runDaemon`). Never advertised by
/// the server, so it is not part of the negotiated set.
pub const FEATURE_EKABUILD_FORCE_UNTRUSTED: &str = "ekabuild-force-untrusted";

/// ekabuild extension: the private CAS operations between ekabuildd peers
/// (`docs/m5-design.md` §2.4; [`crate::cas`]): opcodes `0x6b00`–`0x6b05`
/// ([`Op::CasMissing`](crate::worker::Op::CasMissing) …), which a C++
/// client never sends. Offered by ekabuild's remote-build client and
/// advertised by ekabuildd; stock daemons ignore it (the negotiated set is
/// the intersection).
pub const FEATURE_EKABUILD_CAS: &str = "ekabuild-cas-1";

/// ekabuild extension: the streamed, resumable CAS transfers
/// `CasPushStream` and `CasFetchStream` (`docs/m6-design.md` §6;
/// [`crate::cas`]), opcodes `0x6b06`–`0x6b07`. Only meaningful with
/// [`FEATURE_EKABUILD_CAS`]; a peer without it gets `CasPushPack` and
/// `CasFetch` instead.
pub const FEATURE_EKABUILD_CAS_STREAM: &str = "ekabuild-cas-stream-1";

/// ekabuild extension: durable commit acknowledgements in `CasPushStream`
/// (concern 167 (b); [`crate::cas`], "Commit acknowledgements"). With it,
/// the receiver of a pushed stream sends, after each window it committed
/// **durably**, a `STDERR_RESULT` of type
/// [`RESULT_CAS_COMMIT`](crate::cas::RESULT_CAS_COMMIT) while the body is
/// still arriving, and the sender never queries or re-sends acknowledged
/// records after a cut. No new opcode and no change to any body: without
/// it on either side the stream runs as `ekabuild-cas-stream-1` alone
/// (windows are still committed durably, only not acknowledged). Only
/// meaningful with [`FEATURE_EKABUILD_CAS_STREAM`].
pub const FEATURE_EKABUILD_CAS_STREAM_ACK: &str = "ekabuild-cas-stream-ack-1";

/// ekabuild extension: on-demand byte deltas, `CasDeltas`
/// (`docs/m6-design.md` §7, M6c; [`crate::cas`]), opcode `0x6b08`: the
/// holder of a target blob computes (or serves cached) a `delta.v1` from a
/// base blob the asker holds. Only meaningful with [`FEATURE_EKABUILD_CAS`];
/// without it the asker fetches chunks.
pub const FEATURE_EKABUILD_CAS_DELTA: &str = "ekabuild-cas-delta-1";

/// ekabuild extension: single-round-trip CAS sync
/// (`research/cas/single-round-trip-sync.md`; [`crate::cas`]): `CasSync`
/// (pull: wanted paths plus have hints, answered by one stream of based
/// manifests, deltas and objects in reference order) and `CasStage` (push:
/// based manifests and objects in one stream, answered per path), opcodes
/// `0x6b09`–`0x6b0a`; and the `CASRoot` of each added path in
/// `InventorySince` and `InventoryWatch` answers when asked. Only
/// meaningful with [`FEATURE_EKABUILD_CAS`] and
/// [`FEATURE_EKABUILD_CAS_STREAM`]; without it on either side the
/// `CasManifests`/`CasDeltas`/`CasFetchStream` and
/// `CasMissing`/`CasPushStream`/`CasAdoptPaths` sequences run unchanged.
pub const FEATURE_EKABUILD_CAS_SYNC: &str = "ekabuild-cas-sync-1";

/// ekabuild extension: the peer operations between ekabuildd peers
/// (`docs/m6-design.md` §2.3; [`crate::peer`]): `PeerHello`, `Ping` and
/// `InventoryWatch`, opcodes `0x6b10`–`0x6b12`. Independent of
/// [`FEATURE_EKABUILD_CAS`].
pub const FEATURE_EKABUILD_PEER: &str = "ekabuild-peer-1";

/// ekabuild extension (experimental, `docs/m7-design.md` §7 item 5):
/// tree uploads that send only the objects the daemon lacks
/// ([`crate::trees`]): `TreesMissing`, `TreesPush`, `TreesAdd`. Offered by
/// ekabuildd only with the experimental feature `ekabuild-trees`; open to
/// untrusted clients (the added paths are content-addressed).
pub const FEATURE_EKABUILD_TREES: &str = "ekabuild-trees-1";

/// ekabuild extension: builder slot reservations across orchestrators
/// (`docs/m7-design.md` §5.2, M7d WP13; [`crate::peer`]): `ReserveSlot`,
/// `ReserveCancel`, `ReserveStatus`, `ReserveBind`, opcodes
/// `0x6b40`–`0x6b43` (the design's `0x6b30`–`0x6b32` went to
/// [`FEATURE_EKABUILD_TREES`]). Same framing and trust rule as
/// [`FEATURE_EKABUILD_PEER`]. Offered by ekabuildd only with
/// `peer-reservations = on`, on both sides.
pub const FEATURE_EKABUILD_RESERVE: &str = "ekabuild-reserve-1";

/// The version at which features are exchanged in the handshake.
pub const FEATURES_SINCE: VersionNumber = VersionNumber::new(1, 38);

/// A negotiated worker protocol version: number plus feature set
/// (`WorkerProto::Version`).
///
/// Ordering is partial, as upstream: `a <= b` iff `a.number <= b.number`
/// and `a.features ⊆ b.features`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkerVersion {
    pub number: VersionNumber,
    pub features: BTreeSet<Feature>,
}

impl WorkerVersion {
    /// A version with no features.
    pub fn new(major: u8, minor: u8) -> Self {
        Self {
            number: VersionNumber::new(major, minor),
            features: BTreeSet::new(),
        }
    }

    /// Add features.
    pub fn with_features<I, S>(mut self, features: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.features.extend(features.into_iter().map(Into::into));
        self
    }

    /// Whether the number is at least `major.minor` (features ignored,
    /// which is what upstream's `version >= Version{.number = {..}}` means).
    pub fn at_least(&self, major: u8, minor: u8) -> bool {
        self.number >= VersionNumber::new(major, minor)
    }

    /// Whether `feature` was negotiated.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.contains(feature)
    }

    /// `WorkerProto::latest`: 1.38 with the features a normal 2.37 daemon
    /// advertises.
    pub fn latest() -> Self {
        Self::new(1, 38).with_features([
            FEATURE_REALISATION_WITH_PATH,
            FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS,
            FEATURE_ADD_TEMP_ROOTS,
        ])
    }

    /// `WorkerProto::minimum`: 1.18.
    pub fn minimum() -> Self {
        Self::new(1, 18)
    }

    /// `WorkerProto::builderRpcV0`: the fixed set for `builder-rpc-v0`
    /// sockets (observable by derivations, so never changes).
    pub fn builder_rpc_v0() -> Self {
        Self::new(1, 38).with_features([
            FEATURE_REALISATION_WITH_PATH,
            FEATURE_DISABLE_SET_OPTIONS,
            FEATURE_ADD_TO_STORE_SCANNING,
            FEATURE_SUBMIT_OUTPUT,
        ])
    }
}

impl PartialOrd for WorkerVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let num = self.number.cmp(&other.number);
        let this_sub = self.features.is_subset(&other.features);
        let other_sub = other.features.is_subset(&self.features);
        if num == Ordering::Equal && this_sub && other_sub {
            Some(Ordering::Equal)
        } else if num != Ordering::Greater && this_sub {
            Some(Ordering::Less)
        } else if num != Ordering::Less && other_sub {
            Some(Ordering::Greater)
        } else {
            None
        }
    }
}

impl fmt::Display for WorkerVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.number)?;
        if !self.features.is_empty() {
            let fs: Vec<&str> = self.features.iter().map(String::as_str).collect();
            write!(f, " [{}]", fs.join(", "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(minor: u8, fs: &[&str]) -> WorkerVersion {
        WorkerVersion::new(1, minor).with_features(fs.iter().copied())
    }

    #[test]
    fn wire() {
        assert_eq!(VersionNumber::new(1, 38).to_wire(), 0x126);
        assert_eq!(
            VersionNumber::from_wire(0x1_0126),
            VersionNumber::new(1, 38)
        );
    }

    #[test]
    fn partial_order() {
        // Mirrors upstream `WorkerProtoVersion` unit tests.
        assert!(v(20, &["a", "b"]) < v(30, &["a", "b"]));
        assert!(v(30, &["a"]) < v(30, &["a", "b"]));
        assert_eq!(v(20, &["a", "c"]).partial_cmp(&v(20, &["a", "b"])), None);
        assert_eq!(v(30, &["a"]).partial_cmp(&v(20, &["a", "b"])), None);
        assert!(v(20, &[]) < v(30, &["a"]));
        assert!(WorkerVersion::minimum() < WorkerVersion::latest());
    }
}

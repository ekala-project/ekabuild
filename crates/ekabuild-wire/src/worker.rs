//! Worker protocol (`unix://`, `daemon`, `ssh-ng://`): constants, opcodes,
//! handshake and worker-only types.
//!
//! Mirrors `nix:src/libstore/include/nix/store/worker-protocol.hh`,
//! `nix:src/libstore/worker-protocol.cc` and
//! `nix:src/libstore/worker-protocol-connection.cc`.

use std::collections::BTreeSet;
use std::io::{Read, Write};

use crate::codec::{WireContext, WireDecode, WireEncode, WireOptional};
use crate::error::{Result, WireError};
use crate::primitives::{
    read_strings, read_u8, read_u32, write_bool, write_string, write_strings, write_u64,
};
use crate::version::{FEATURES_SINCE, VersionNumber, WorkerVersion};

/// Sent by the client first (`"cxin"` little-endian).
pub const WORKER_MAGIC_1: u64 = 0x6e69_7863;
/// Sent by the daemon in reply (`"oixd"` little-endian).
pub const WORKER_MAGIC_2: u64 = 0x6478_696f;

/// The protocol version a 2.37 daemon advertises. (Upstream's unused
/// `PROTOCOL_VERSION` macro says 1.39; the code uses 1.38.)
pub const PROTOCOL_VERSION: VersionNumber = VersionNumber::new(1, 38);
/// The oldest negotiated version either side accepts.
pub const MINIMUM_PROTOCOL_VERSION: VersionNumber = VersionNumber::new(1, 18);
/// The oldest daemon version a client will handshake with (it then rejects
/// anything below [`MINIMUM_PROTOCOL_VERSION`]).
pub const MINIMUM_HANDSHAKE_VERSION: VersionNumber = VersionNumber::new(1, 10);

/// Codes for daemon-to-client messages while an operation runs
/// (`STDERR_*`, `worker-protocol.hh`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum StderrCode {
    /// A log line.
    Next = 0x6f6c_6d67,
    /// The daemon wants data from the client's source.
    Read = 0x6461_7461,
    /// Data for the client's sink.
    Write = 0x6461_7416,
    /// The operation finished; its result follows.
    Last = 0x616c_7473,
    /// The operation failed; an error follows.
    Error = 0x6378_7470,
    StartActivity = 0x5354_5254,
    StopActivity = 0x5354_4f50,
    Result = 0x5253_4c54,
    /// Determinate Nix: a named activity (`STDERR_START_ACTIVITY_STRINGLY`,
    /// `det:src/libstore/daemon.cc:203-220`), sent only with the
    /// `named-activities` feature.
    StartActivityStringly = 0x5354_524e,
    /// Determinate Nix: a result with named fields (`STDERR_RESULT_STRINGLY`,
    /// `det:src/libstore/daemon.cc:241-258`), sent only with the
    /// `stringly-results` feature.
    ResultStringly = 0x5253_4c4e,
}

impl StderrCode {
    pub const ALL: [Self; 10] = [
        Self::Next,
        Self::Read,
        Self::Write,
        Self::Last,
        Self::Error,
        Self::StartActivity,
        Self::StopActivity,
        Self::Result,
        Self::StartActivityStringly,
        Self::ResultStringly,
    ];

    pub fn from_u64(n: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|c| *c as u64 == n)
    }
}

/// Whether and how an opcode is served by a 2.37 daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpStatus {
    /// Served and used by current clients.
    Live,
    /// Still served, but current clients no longer send it (or only to old
    /// daemons).
    Obsolete,
    /// Served only on special sockets or with experimental features.
    Experimental,
    /// Removed upstream; the daemon answers `invalid operation`.
    Removed,
    /// Number reserved by a fork or pending PR; not served by 2.37.
    Reserved,
    /// ekabuild's private range (`0x6b00+`), served only to peers that
    /// negotiated [`FEATURE_EKABUILD_CAS`](crate::version::FEATURE_EKABUILD_CAS).
    Private,
}

macro_rules! ops {
    ($($(#[$m:meta])* $name:ident = $n:literal, $status:ident;)+) => {
        /// Worker protocol opcodes (`WorkerProto::Op`), including removed
        /// and reserved numbers.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u64)]
        pub enum Op {
            $($(#[$m])* $name = $n,)+
        }

        impl Op {
            /// Every known opcode.
            pub const ALL: &'static [Op] = &[$(Op::$name,)+];

            /// The opcode with number `n`, if any.
            pub fn from_u64(n: u64) -> Option<Self> {
                match n {
                    $($n => Some(Op::$name),)+
                    _ => None,
                }
            }

            /// Upstream status of this opcode.
            pub fn status(self) -> OpStatus {
                match self {
                    $(Op::$name => OpStatus::$status,)+
                }
            }

            /// The enum name, as upstream spells it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Op::$name => stringify!($name),)+
                }
            }
        }
    };
}

ops! {
    IsValidPath = 1, Live;
    HasSubstitutes = 3, Removed;
    QueryPathHash = 4, Removed;
    QueryReferences = 5, Removed;
    QueryReferrers = 6, Live;
    AddToStore = 7, Live;
    /// Obsolete since 1.25; use `AddToStore`.
    AddTextToStore = 8, Obsolete;
    BuildPaths = 9, Live;
    EnsurePath = 10, Live;
    AddTempRoot = 11, Live;
    AddIndirectRoot = 12, Live;
    /// A no-op that only acknowledges.
    SyncWithGC = 13, Obsolete;
    FindRoots = 14, Live;
    ExportPath = 16, Removed;
    QueryDeriver = 18, Obsolete;
    SetOptions = 19, Live;
    CollectGarbage = 20, Live;
    /// Still served; unused by the 2.37 client.
    QuerySubstitutablePathInfo = 21, Obsolete;
    QueryDerivationOutputs = 22, Obsolete;
    QueryAllValidPaths = 23, Live;
    QueryFailedPaths = 24, Removed;
    ClearFailedPaths = 25, Removed;
    QueryPathInfo = 26, Live;
    ImportPaths = 27, Removed;
    QueryDerivationOutputNames = 28, Obsolete;
    QueryPathFromHashPart = 29, Live;
    QuerySubstitutablePathInfos = 30, Live;
    QueryValidPaths = 31, Live;
    QuerySubstitutablePaths = 32, Live;
    QueryValidDerivers = 33, Live;
    OptimiseStore = 34, Live;
    VerifyStore = 35, Live;
    BuildDerivation = 36, Live;
    AddSignatures = 37, Live;
    NarFromPath = 38, Live;
    AddToStoreNar = 39, Live;
    QueryMissing = 40, Live;
    QueryDerivationOutputMap = 41, Live;
    /// Requires `ca-derivations` on the daemon.
    RegisterDrvOutput = 42, Live;
    QueryRealisation = 43, Live;
    AddMultipleToStore = 44, Live;
    AddBuildLog = 45, Live;
    BuildPathsWithResults = 46, Live;
    AddPermRoot = 47, Live;
    /// Reserved for NixOS/nix PR 15979 (also used by Determinate Nix).
    QueryActiveBuilds = 48, Reserved;
    /// Requires the `addTempRoots` feature.
    AddTempRoots = 49, Live;
    /// Reserved for DeterminateSystems/nix-src PR 539.
    QueryPathInfos = 50, Reserved;
    /// `builder-rpc-v0` sockets only.
    SubmitOutput = 1000, Experimental;
    /// Recursive-nix sockets only.
    AddToStoreScanning = 1001, Experimental;
    /// ekabuild `ekabuild-cas-1`: which of some objects are missing.
    CasMissing = 0x6b00, Private;
    /// ekabuild `ekabuild-cas-1`: ingest a published pack.
    CasPushPack = 0x6b01, Private;
    /// ekabuild `ekabuild-cas-1`: make paths valid from their manifests.
    CasAdoptPaths = 0x6b02, Private;
    /// ekabuild `ekabuild-cas-1`: manifests of valid paths.
    CasManifests = 0x6b03, Private;
    /// ekabuild `ekabuild-cas-1`: a pack of some objects.
    CasFetch = 0x6b04, Private;
    /// ekabuild `ekabuild-cas-1`: the valid-path journal since a point.
    InventorySince = 0x6b05, Private;
    /// ekabuild `ekabuild-cas-stream-1`: ingest a record stream, committing
    /// windows as it arrives.
    CasPushStream = 0x6b06, Private;
    /// ekabuild `ekabuild-cas-stream-1`: some objects as a record stream
    /// after `STDERR_LAST`.
    CasFetchStream = 0x6b07, Private;
    /// ekabuild `ekabuild-cas-delta-1`: on-demand byte deltas between
    /// blobs (`docs/m6-design.md` §7).
    CasDeltas = 0x6b08, Private;
    /// ekabuild `ekabuild-cas-sync-1`: wanted paths and have hints, answered
    /// by one stream of based manifests, deltas and objects after
    /// `STDERR_LAST` (`research/cas/single-round-trip-sync.md` §3).
    CasSync = 0x6b09, Private;
    /// ekabuild `ekabuild-cas-sync-1`: a pushed stream of based manifests
    /// and objects, answered per path: adopted, refused or the missing
    /// objects (§4).
    CasStage = 0x6b0a, Private;
    /// ekabuild `ekabuild-peer-1`: exchange node information.
    PeerHello = 0x6b10, Private;
    /// ekabuild `ekabuild-peer-1`: the daemon's load now.
    Ping = 0x6b11, Private;
    /// ekabuild `ekabuild-peer-1`: the inventory journal, pushed as it
    /// changes, after `STDERR_LAST`.
    InventoryWatch = 0x6b12, Private;
    /// ekabuild `ekabuild-peer-1`: present an orchestrator's grant to read
    /// some paths here (`docs/m6-design.md` §4.2).
    PeerGrant = 0x6b13, Private;
    /// ekabuild `ekabuild-peer-1`: fetch some paths directly from another
    /// peer under a grant.
    PeerFetch = 0x6b14, Private;
    /// ekabuild `ekabuild-peer-1`: redeem a lease ticket's secret
    /// (`docs/m6-design.md` §3.1).
    LeaseRedeem = 0x6b20, Private;
    /// ekabuild `ekabuild-peer-1`: a lease's state, expiry and usage, as
    /// its lender sees them (§3.2).
    LeaseStatus = 0x6b21, Private;
    /// ekabuild `ekabuild-peer-1`: `ekabuild lease` (issue, accept, list,
    /// revoke, drain); trusted socket clients only.
    LeaseAdmin = 0x6b22, Private;
    /// ekabuild `ekabuild-peer-1`: a dial-in builder joins, drains or
    /// leaves its orchestrator (`docs/m8-dialin-design.md` §4).
    DialinJoin = 0x6b23, Private;
    /// ekabuild `ekabuild-peer-1`: `ekabuild dialin` (tokens, join, leave,
    /// status); trusted socket clients only.
    DialinAdmin = 0x6b24, Private;
    /// ekabuild `ekabuild-trees-1` (experimental): which objects of a tree
    /// the store lacks ([`crate::trees`]).
    TreesMissing = 0x6b30, Private;
    /// ekabuild `ekabuild-trees-1`: push a tree's missing objects (a record
    /// stream, as `CasPushStream`).
    TreesPush = 0x6b31, Private;
    /// ekabuild `ekabuild-trees-1`: add paths from tree roots in the CAS,
    /// hashed by the daemon.
    TreesAdd = 0x6b32, Private;
    /// ekabuild `ekabuild-reserve-1`: reserve a build slot
    /// (`docs/m7-design.md` §5.2, [`crate::peer::ReserveRequest`]).
    ReserveSlot = 0x6b40, Private;
    /// ekabuild `ekabuild-reserve-1`: withdraw a reservation.
    ReserveCancel = 0x6b41, Private;
    /// ekabuild `ekabuild-reserve-1`: a reservation's state (waiting for a
    /// change up to a bound), and the per-orchestrator shares.
    ReserveStatus = 0x6b42, Private;
    /// ekabuild `ekabuild-reserve-1`: bind the session's next build to a
    /// granted reservation (late binding).
    ReserveBind = 0x6b43, Private;
}

impl Op {
    /// Read an opcode (`readInt`, so values above `u32::MAX` are rejected).
    /// Unknown numbers yield [`WireError::InvalidTag`] (upstream: `invalid
    /// operation N`).
    pub fn read<R: Read + ?Sized>(r: &mut R) -> Result<Self> {
        let n = read_u32(r)?.into();
        Self::from_u64(n).ok_or(WireError::InvalidTag {
            what: "operation",
            value: n,
        })
    }

    pub fn write<W: Write + ?Sized>(self, w: &mut W) -> Result<()> {
        write_u64(w, self as u64)
    }
}

/// How to build (`BuildMode`, `worker-protocol.cc`): `u64` 0, 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BuildMode {
    #[default]
    Normal,
    Repair,
    Check,
}

impl WireEncode for BuildMode {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_u64(
            w,
            match self {
                Self::Normal => 0,
                Self::Repair => 1,
                Self::Check => 2,
            },
        )
    }
}

impl WireDecode for BuildMode {
    fn decode<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Self> {
        match read_u8(r)? {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Repair),
            2 => Ok(Self::Check),
            n => Err(WireError::InvalidTag {
                what: "build mode",
                value: n.into(),
            }),
        }
    }
}

/// Whether the daemon trusts the client (`TrustedFlag`). On the wire as
/// `Option<TrustedFlag>`: `u64` 0 unknown, 1 trusted, 2 not trusted
/// (`worker-protocol.cc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustedFlag {
    Trusted,
    NotTrusted,
}

impl WireOptional for TrustedFlag {
    fn encode_opt<W: Write + ?Sized>(
        value: Option<&Self>,
        _: &WireContext,
        w: &mut W,
    ) -> Result<()> {
        write_u64(
            w,
            match value {
                None => 0,
                Some(Self::Trusted) => 1,
                Some(Self::NotTrusted) => 2,
            },
        )
    }

    fn decode_opt<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Option<Self>> {
        match read_u8(r)? {
            0 => Ok(None),
            1 => Ok(Some(Self::Trusted)),
            2 => Ok(Some(Self::NotTrusted)),
            n => Err(WireError::InvalidTag {
                what: "trusted status",
                value: n.into(),
            }),
        }
    }
}

/// Garbage collector action (`GCAction`, `worker-protocol.cc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GcAction {
    ReturnLive,
    ReturnDead,
    DeleteDead,
    DeleteSpecific,
}

impl WireEncode for GcAction {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_u64(w, *self as u64)
    }
}

impl WireDecode for GcAction {
    fn decode<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Self> {
        match read_u32(r)? {
            0 => Ok(Self::ReturnLive),
            1 => Ok(Self::ReturnDead),
            2 => Ok(Self::DeleteDead),
            3 => Ok(Self::DeleteSpecific),
            n => Err(WireError::InvalidTag {
                what: "GC action",
                value: n.into(),
            }),
        }
    }
}

/// What the daemon tells the client after the version handshake
/// (`WorkerProto::ClientHandshakeInfo`, `worker-protocol.cc`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ClientHandshakeInfo {
    /// The daemon's Nix version string (sent from 1.33; required then).
    pub daemon_nix_version: Option<String>,
    /// Whether the daemon trusts the client (sent from 1.35).
    pub remote_trusts_us: Option<TrustedFlag>,
}

impl WireEncode for ClientHandshakeInfo {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let v = ctx
            .worker_version()
            .ok_or_else(|| ctx.unsupported("ClientHandshakeInfo"))?;
        if v.at_least(1, 33) {
            let s = self.daemon_nix_version.as_deref().ok_or_else(|| {
                WireError::invalid(
                    "ClientHandshakeInfo",
                    "daemon Nix version required at >= 1.33",
                )
            })?;
            write_string(w, s)?;
        }
        if v.at_least(1, 35) {
            self.remote_trusts_us.encode(ctx, w)?;
        }
        Ok(())
    }
}

impl WireDecode for ClientHandshakeInfo {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let v = ctx
            .worker_version()
            .ok_or_else(|| ctx.unsupported("ClientHandshakeInfo"))?;
        let mut res = Self::default();
        if v.at_least(1, 33) {
            res.daemon_nix_version = Some(ctx.read_string(r)?);
        }
        if v.at_least(1, 35) {
            res.remote_trusts_us = Option::<TrustedFlag>::decode(ctx, r)?;
        }
        Ok(res)
    }
}

/// Max length of a feature name read during the handshake.
const MAX_FEATURE_LEN: u64 = 1024;

fn read_features<R: Read + ?Sized>(r: &mut R) -> Result<BTreeSet<String>> {
    Ok(read_strings(r, MAX_FEATURE_LEN)?.into_iter().collect())
}

fn write_features<W: Write + ?Sized>(w: &mut W, fs: &BTreeSet<String>) -> Result<()> {
    write_strings(w, fs.iter().map(String::as_str))
}

fn read_magic<R: Read + ?Sized>(r: &mut R, expected: u64) -> Result<()> {
    let got = read_u32(r)?.into();
    if got != expected {
        return Err(WireError::BadMagic { expected, got });
    }
    Ok(())
}

/// Client side of the version handshake
/// (`WorkerProto::BasicClientConnection::handshake`).
///
/// Returns the negotiated version: `min` of both numbers, and (from 1.38)
/// the intersection of both feature sets. Rejects a daemon whose major
/// version isn't 1 or which is older than 1.10; checking the negotiated
/// version against [`MINIMUM_PROTOCOL_VERSION`] is left to the caller, as
/// upstream.
pub fn client_handshake<R, W>(r: &mut R, w: &mut W, local: &WorkerVersion) -> Result<WorkerVersion>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    write_u64(w, WORKER_MAGIC_1)?;
    write_u64(w, local.number.to_wire())?;
    w.flush()?;

    read_magic(r, WORKER_MAGIC_2)?;
    let daemon = VersionNumber::from_wire(read_u32(r)?.into());
    if daemon.major != PROTOCOL_VERSION.major {
        return Err(WireError::UnsupportedVersion {
            major: daemon.major,
            minor: daemon.minor,
            reason: "Nix daemon protocol version not supported",
        });
    }
    if daemon < MINIMUM_HANDSHAKE_VERSION {
        return Err(WireError::UnsupportedVersion {
            major: daemon.major,
            minor: daemon.minor,
            reason: "the Nix daemon version is too old",
        });
    }
    let number = daemon.min(local.number);
    let mut daemon_features = BTreeSet::new();
    if number >= FEATURES_SINCE {
        write_features(w, &local.features)?;
        w.flush()?;
        daemon_features = read_features(r)?;
    }
    Ok(WorkerVersion {
        number,
        features: daemon_features
            .intersection(&local.features)
            .cloned()
            .collect(),
    })
}

/// Daemon side of the version handshake
/// (`WorkerProto::BasicServerConnection::handshake`). The client sends its
/// feature set first.
pub fn server_handshake<R, W>(r: &mut R, w: &mut W, local: &WorkerVersion) -> Result<WorkerVersion>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    read_magic(r, WORKER_MAGIC_1)?;
    write_u64(w, WORKER_MAGIC_2)?;
    write_u64(w, local.number.to_wire())?;
    w.flush()?;
    let client = VersionNumber::from_wire(read_u32(r)?.into());
    let number = client.min(local.number);
    let mut client_features = BTreeSet::new();
    if number >= FEATURES_SINCE {
        client_features = read_features(r)?;
        write_features(w, &local.features)?;
        w.flush()?;
    }
    Ok(WorkerVersion {
        number,
        features: client_features
            .intersection(&local.features)
            .cloned()
            .collect(),
    })
}

/// Client side of the post-handshake
/// (`BasicClientConnection::postHandshake`): sends the obsolete CPU
/// affinity (≥ 1.14) and reserve-space (≥ 1.11) fields, then reads the
/// [`ClientHandshakeInfo`].
pub fn client_post_handshake<R, W>(
    ctx: &WireContext,
    r: &mut R,
    w: &mut W,
) -> Result<ClientHandshakeInfo>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    let v = ctx
        .worker_version()
        .ok_or_else(|| ctx.unsupported("post-handshake"))?;
    if v.at_least(1, 14) {
        write_u64(w, 0)?;
    }
    if v.at_least(1, 11) {
        write_bool(w, false)?;
    }
    w.flush()?;
    ClientHandshakeInfo::decode(ctx, r)
}

/// Daemon side of the post-handshake
/// (`BasicServerConnection::postHandshake`): reads and ignores the
/// obsolete fields, then sends `info`.
pub fn server_post_handshake<R, W>(
    ctx: &WireContext,
    r: &mut R,
    w: &mut W,
    info: &ClientHandshakeInfo,
) -> Result<()>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    let v = ctx
        .worker_version()
        .ok_or_else(|| ctx.unsupported("post-handshake"))?;
    if v.at_least(1, 14) && read_u32(r)? != 0 {
        read_u32(r)?;
    }
    if v.at_least(1, 11) {
        read_u32(r)?;
    }
    info.encode(ctx, w)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcodes() {
        assert_eq!(Op::from_u64(49), Some(Op::AddTempRoots));
        assert_eq!(Op::QueryActiveBuilds as u64, 48);
        assert_eq!(Op::QueryPathInfos.status(), OpStatus::Reserved);
        assert_eq!(Op::from_u64(2), None);
        assert_eq!(Op::from_u64(17), None);
        for op in Op::ALL {
            assert_eq!(Op::from_u64(*op as u64), Some(*op));
        }
        let mut b = Vec::new();
        write_u64(&mut b, 1 << 33).unwrap();
        assert!(Op::read(&mut b.as_slice()).is_err());
        assert_eq!(StderrCode::from_u64(0x616c_7473), Some(StderrCode::Last));
        assert_eq!(Op::from_u64(0x6b05), Some(Op::InventorySince));
        assert_eq!(Op::from_u64(0x6b07), Some(Op::CasFetchStream));
        assert_eq!(Op::from_u64(0x6b12), Some(Op::InventoryWatch));
        assert_eq!(Op::from_u64(0x6b40), Some(Op::ReserveSlot));
        assert_eq!(Op::from_u64(0x6b43), Some(Op::ReserveBind));
        assert_eq!(Op::Ping.status(), OpStatus::Private);
        assert_eq!(Op::CasMissing.status(), OpStatus::Private);
    }

    #[test]
    fn feature_negotiation() {
        // Mirrors upstream `WorkerProtoTest.handshake_features`.
        let client = WorkerVersion::new(1, 123).with_features(["bar", "aap", "mies", "xyzzy"]);
        let daemon = WorkerVersion::new(1, 200).with_features(["foo", "bar", "xyzzy"]);
        let mut c2d = Vec::new();
        // Client output is needed by the daemon before the daemon's reply
        // exists, so pre-compute the client's messages.
        write_u64(&mut c2d, WORKER_MAGIC_1).unwrap();
        write_u64(&mut c2d, client.number.to_wire()).unwrap();
        write_features(&mut c2d, &client.features).unwrap();
        let mut d2c = Vec::new();
        let d = server_handshake(&mut c2d.as_slice(), &mut d2c, &daemon).unwrap();
        let mut c_out = Vec::new();
        let c = client_handshake(&mut d2c.as_slice(), &mut c_out, &client).unwrap();
        assert_eq!(c_out, c2d);
        assert_eq!(c, d);
        assert_eq!(
            c,
            WorkerVersion::new(1, 123).with_features(["bar", "xyzzy"])
        );
    }

    #[test]
    fn post_handshake() {
        for minor in [30u8, 33, 35] {
            let ctx = WireContext::worker(WorkerVersion::new(1, minor));
            let info = ClientHandshakeInfo {
                daemon_nix_version: (minor >= 33).then(|| "2.37.0".to_owned()),
                remote_trusts_us: (minor >= 35).then_some(TrustedFlag::Trusted),
            };
            let mut c2d = Vec::new();
            let mut d2c = Vec::new();
            ClientHandshakeInfo::default()
                .encode(&WireContext::worker(WorkerVersion::new(1, 30)), &mut d2c)
                .unwrap();
            assert!(d2c.is_empty());
            write_u64(&mut c2d, 0).unwrap();
            write_u64(&mut c2d, 0).unwrap();
            server_post_handshake(&ctx, &mut c2d.as_slice(), &mut d2c, &info).unwrap();
            let mut sent = Vec::new();
            let got = client_post_handshake(&ctx, &mut d2c.as_slice(), &mut sent).unwrap();
            assert_eq!(got, info);
            assert_eq!(sent, c2d);
        }
    }
}

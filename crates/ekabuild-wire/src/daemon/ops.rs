//! Typed worker-protocol requests and responses, with their encodings.
//!
//! Each [`Request`] variant is one opcode's arguments as the daemon reads
//! them in `performOp` (`nix:src/libstore/daemon.cc:317-1133`); each
//! [`Response`] is what it writes after `STDERR_LAST`. Requests decode
//! asynchronously from the socket ([`Request::read`]) by reading each
//! argument's raw bytes by [`Shape`](crate::aio::Shape) and decoding them
//! with the synchronous codecs; they encode synchronously
//! ([`Request::write`]), which is what a client (and the tests) need.
//! Responses encode and decode synchronously.
//!
//! Streamed payloads (framed dumps, raw NARs) are not part of the request
//! value: see [`super::Payload`].
//!
//! [`op_info`] documents, per opcode, the version gates, the trust
//! requirement and the streaming behaviour.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use ekabuild_core::hash::HashFormat;
use ekabuild_core::{
    BuildResult, ContentAddress, ContentAddressMethod, DerivedPath, DrvOutput, Hash, HashAlgo,
    KeyedBuildResult, Realisation, Signature, SingleDerivedPath, StorePath, UnkeyedRealisation,
    UnkeyedValidPathInfo, ValidPathInfo,
};
use tokio::io::AsyncRead;

use crate::aio::{self, ReadLimits, Shape, shapes};
use crate::codec::{WireContext, WireDecode, WireEncode};
use crate::error::{Result, WireError};
use crate::primitives::{
    FramedReader, read_bool, read_i64, read_num_max, read_u8, read_u32, read_u64, write_bool,
    write_framed, write_i64, write_string, write_strings, write_u64,
};
use crate::version::{
    FEATURE_ADD_TO_STORE_SCANNING, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS, FEATURE_EKABUILD_CAS,
    FEATURE_EKABUILD_CAS_DELTA, FEATURE_EKABUILD_CAS_STREAM, FEATURE_EKABUILD_CAS_SYNC,
    FEATURE_EKABUILD_PEER, FEATURE_EKABUILD_RESERVE, FEATURE_EKABUILD_TREES, FEATURE_PROVENANCE,
    FEATURE_QUERY_ACTIVE_BUILDS, FEATURE_QUERY_PATH_INFOS, VersionNumber, WorkerVersion,
};
use crate::worker::{BuildMode, GcAction, Op};
use ekabuild_core::provenance;

use super::logger::{OpError, Verbosity, magenta};

// ---------------------------------------------------------------------------
// Op metadata
// ---------------------------------------------------------------------------

/// Who may run an operation, and how a refusal is reported.
///
/// "Fatal" refusals happen before `startWork`: upstream sends
/// `STDERR_ERROR` twice and closes the connection. "Recoverable" ones
/// happen after it: one `STDERR_ERROR`, and the connection stays usable
/// (`daemon.cc:1234-1266`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustRequirement {
    /// Any client.
    Any,
    /// Trusted clients only, checked before the arguments are read; fatal
    /// (`AddPermRoot`, `daemon.cc:739-742`).
    TrustedFatal,
    /// Trusted clients only, checked after `startWork`; recoverable
    /// (`AddBuildLog`, `daemon.cc:1066-1067`; `QueryActiveBuilds`, our
    /// choice: Determinate Nix doesn't check, but argv can leak secrets).
    TrustedRecoverable,
    /// `repair` (or `BuildMode::Repair`) needs a trusted client; fatal
    /// (`AddToStore` ≥ 1.25, `AddToStoreNar`, `AddMultipleToStore`,
    /// `BuildPaths`, `BuildPathsWithResults`). For untrusted clients
    /// `dontCheckSigs` is silently cleared and `ultimate` forced off.
    RepairFatal,
    /// `repair` needs a trusted client; recoverable (`VerifyStore`,
    /// `daemon.cc:948-949`).
    RepairRecoverable,
    /// The handler decides, using [`super::OpContext::trusted`]
    /// (`BuildDerivation`: input-addressed derivations need trust,
    /// `daemon.cc:686-703`; `FindRoots`: censored for untrusted clients,
    /// `:776`).
    Handler,
}

/// Streamed input following the arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputStream {
    None,
    /// A framed stream (`FramedSource`).
    Framed,
    /// `AddToStore`: framed from 1.25, a raw NAR before.
    AddToStore,
    /// `AddToStoreNar`: framed from 1.23, pulled with `STDERR_READ` in
    /// 1.21–1.22, a raw NAR before 1.21 (`daemon.cc:995-1023`).
    AddToStoreNar,
}

/// Static facts about an opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpInfo {
    pub op: Op,
    /// Whether this daemon serves it at all. Unserved opcodes get the fatal
    /// `invalid operation` (`daemon.cc:1129-1130`).
    pub served: bool,
    /// Feature that must have been negotiated, if any. Without it the
    /// opcode is treated as unknown.
    pub feature: Option<&'static str>,
    /// The oldest negotiated version at which the 2.37 client sends it, if
    /// gated (`remote-store.cc`); the daemon accepts it at any version, as
    /// upstream, adapting the encodings.
    pub client_since: Option<VersionNumber>,
    pub trust: TrustRequirement,
    /// Arguments are read after `startWork`, so decoding errors are
    /// recoverable (`RegisterDrvOutput`, `QueryRealisation`,
    /// `daemon.cc:1039-1053`).
    pub decode_after_start_work: bool,
    pub input: InputStream,
    /// `NarFromPath`: `STDERR_LAST` comes first, then the raw NAR; any error
    /// is fatal (`daemon.cc:966-972`).
    pub nar_after_last: bool,
}

/// Facts about `op` (see [`OpInfo`]).
pub fn op_info(op: Op) -> OpInfo {
    use crate::worker::OpStatus;
    let mut info = OpInfo {
        op,
        served: !matches!(op.status(), OpStatus::Removed | OpStatus::Experimental),
        feature: None,
        client_since: None,
        trust: TrustRequirement::Any,
        decode_after_start_work: false,
        input: InputStream::None,
        nar_after_last: false,
    };
    let v = VersionNumber::new;
    match op {
        Op::AddToStore => {
            info.trust = TrustRequirement::RepairFatal;
            info.input = InputStream::AddToStore;
        }
        Op::AddTextToStore => {}
        Op::AddToStoreNar => {
            info.trust = TrustRequirement::RepairFatal;
            info.input = InputStream::AddToStoreNar;
        }
        Op::AddMultipleToStore => {
            info.trust = TrustRequirement::RepairFatal;
            info.input = InputStream::Framed;
            info.client_since = Some(v(1, 32));
        }
        Op::BuildPaths => info.trust = TrustRequirement::RepairFatal,
        Op::BuildPathsWithResults => {
            info.trust = TrustRequirement::RepairFatal;
            info.client_since = Some(v(1, 34));
        }
        Op::BuildDerivation | Op::FindRoots => info.trust = TrustRequirement::Handler,
        Op::AddPermRoot => info.trust = TrustRequirement::TrustedFatal,
        Op::AddBuildLog => {
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        Op::VerifyStore => info.trust = TrustRequirement::RepairRecoverable,
        Op::RegisterDrvOutput | Op::QueryRealisation => info.decode_after_start_work = true,
        Op::NarFromPath => info.nar_after_last = true,
        Op::QueryValidPaths => info.client_since = Some(v(1, 12)),
        Op::QueryMissing => info.client_since = Some(v(1, 19)),
        Op::QueryDerivationOutputMap => info.client_since = Some(v(1, 22)),
        // The client sends it only with the `addTempRoots` feature, but
        // upstream accepts it without checking.
        Op::AddTempRoots => info.client_since = Some(v(1, 38)),
        Op::QueryActiveBuilds => {
            info.served = true;
            info.feature = Some(FEATURE_QUERY_ACTIVE_BUILDS);
            info.trust = TrustRequirement::TrustedRecoverable;
        }
        Op::QueryPathInfos => {
            info.served = true;
            info.feature = Some(FEATURE_QUERY_PATH_INFOS);
        }
        // Recursive-nix / builder-rpc-v0 sockets only (`daemon.cc:348-357`):
        // [`serve_connection`](super::serve_connection) serves them
        // according to [`super::Recursion`].
        Op::SubmitOutput => info.served = false,
        Op::AddToStoreScanning => {
            info.served = false;
            info.feature = Some(FEATURE_ADD_TO_STORE_SCANNING);
            info.input = InputStream::Framed;
        }
        // ekabuild's private range (`docs/m5-design.md` §2.4): only with
        // `ekabuild-cas-1`, only for trusted clients (they reveal which
        // objects the store holds and add paths without signatures, as
        // `AddMultipleToStore` with `dontCheckSigs` does). The request body
        // is a framed stream; the response a framed stream after
        // `STDERR_LAST` ([`crate::cas`]).
        Op::CasMissing
        | Op::CasPushPack
        | Op::CasAdoptPaths
        | Op::CasManifests
        | Op::CasFetch
        | Op::InventorySince => {
            info.feature = Some(FEATURE_EKABUILD_CAS);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // Streamed, resumable transfers (`docs/m6-design.md` §6): the same
        // rules, under their own feature. `CasFetchStream`'s response is a
        // record stream after `STDERR_LAST` ([`crate::cas::streams_response`]).
        Op::CasPushStream | Op::CasFetchStream => {
            info.feature = Some(FEATURE_EKABUILD_CAS_STREAM);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // On-demand deltas (`docs/m6-design.md` §7): the same rules, under
        // their own feature.
        Op::CasDeltas => {
            info.feature = Some(FEATURE_EKABUILD_CAS_DELTA);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // Single-round-trip sync (`research/cas/single-round-trip-sync.md`):
        // the same rules, under their own feature. `CasSync`'s response is
        // a stream after `STDERR_LAST`; `CasStage`'s request body is.
        Op::CasSync | Op::CasStage => {
            info.feature = Some(FEATURE_EKABUILD_CAS_SYNC);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // The peer operations (`docs/m6-design.md` §2.3): the same framing
        // and trust rule, under their own feature. A handler that knows
        // its client is a peer may authorise them for an untrusted session
        // ([`super::OpHandler::authorize`]). `InventoryWatch`'s response
        // is a record stream after `STDERR_LAST`.
        Op::PeerHello
        | Op::Ping
        | Op::InventoryWatch
        | Op::PeerGrant
        | Op::PeerFetch
        | Op::LeaseRedeem
        | Op::LeaseStatus
        | Op::LeaseAdmin
        | Op::DialinJoin
        | Op::DialinAdmin => {
            info.feature = Some(FEATURE_EKABUILD_PEER);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // Experimental tree uploads (`docs/m7-design.md` §7 item 5,
        // [`crate::trees`]): trusted clients only (Decision 42 (f),
        // concern 212: `TreesMissing` answers per CAS object and
        // `TreesPush` commits without a quota). Untrusted clients use
        // `AddToStore`.
        Op::TreesMissing | Op::TreesPush | Op::TreesAdd => {
            info.feature = Some(FEATURE_EKABUILD_TREES);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        // Reservations (`docs/m7-design.md` §5.2): as the peer operations.
        Op::ReserveSlot | Op::ReserveCancel | Op::ReserveStatus | Op::ReserveBind => {
            info.feature = Some(FEATURE_EKABUILD_RESERVE);
            info.trust = TrustRequirement::TrustedRecoverable;
            info.input = InputStream::Framed;
        }
        _ => {}
    }
    info
}

/// Whether `op` is in ekabuild's private range ([`crate::cas`]).
pub fn is_private_op(op: Op) -> bool {
    op.status() == crate::worker::OpStatus::Private
}

/// Frame size of private responses.
const PRIVATE_FRAME: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Argument types
// ---------------------------------------------------------------------------

/// Client settings sent with `SetOptions` (`ClientSettings`,
/// `daemon.cc:198-315`; read at `:836-860`; written by
/// `remote-store.cc:131-165`).
///
/// The override map is raw: applying the trusted/untrusted rules is the
/// handler's job.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientSettings {
    pub keep_failed: bool,
    pub keep_going: bool,
    pub try_fallback: bool,
    pub verbosity: Verbosity,
    pub max_build_jobs: u32,
    pub max_silent_time: u32,
    pub verbose_build: bool,
    pub build_cores: u32,
    pub use_substitutes: bool,
    /// Setting name to value. On the wire, a repeated name keeps its first
    /// value (`std::map::emplace`).
    pub overrides: BTreeMap<String, String>,
}

/// Shape of the `SetOptions` arguments.
const SET_OPTIONS: Shape = Shape::Tuple(&[
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    shapes::STR_MAP,
]);

impl WireEncode for ClientSettings {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_bool(w, self.keep_failed)?;
        write_bool(w, self.keep_going)?;
        write_bool(w, self.try_fallback)?;
        write_u64(w, self.verbosity as u64)?;
        write_u64(w, self.max_build_jobs.into())?;
        write_u64(w, self.max_silent_time.into())?;
        write_u64(w, 1)?; // obsolete useBuildHook
        // `verboseBuild` as a verbosity: lvlError if verbose, else lvlVomit.
        write_u64(
            w,
            if self.verbose_build {
                Verbosity::Error as u64
            } else {
                Verbosity::Vomit as u64
            },
        )?;
        write_u64(w, 0)?; // obsolete logType
        write_u64(w, 0)?; // obsolete printBuildTrace
        write_u64(w, self.build_cores.into())?;
        write_bool(w, self.use_substitutes)?;
        write_u64(w, self.overrides.len() as u64)?;
        for (k, v) in &self.overrides {
            write_string(w, k)?;
            write_string(w, v)?;
        }
        Ok(())
    }
}

/// Fields are read with `readInt`: any `u32` is accepted, non-zero is true.
impl WireDecode for ClientSettings {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let mut s = Self {
            keep_failed: read_u32(r)? != 0,
            keep_going: read_u32(r)? != 0,
            try_fallback: read_u32(r)? != 0,
            verbosity: Verbosity::from_u64_clamped(read_u32(r)?.into()),
            max_build_jobs: read_u32(r)?,
            max_silent_time: read_u32(r)?,
            ..Self::default()
        };
        read_u32(r)?; // obsolete useBuildHook
        s.verbose_build = read_u32(r)? == 0;
        read_u32(r)?; // obsolete logType
        read_u32(r)?; // obsolete printBuildTrace
        s.build_cores = read_u32(r)?;
        s.use_substitutes = read_u32(r)? != 0;
        let n = read_u32(r)?;
        for _ in 0..n {
            let k = ctx.read_string(r)?;
            let v = ctx.read_string(r)?;
            s.overrides.entry(k).or_insert(v);
        }
        Ok(s)
    }
}

/// Which paths the garbage collector considers (`GCOptions::GCPaths`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcPaths {
    WholeStore,
    Specific {
        paths: BTreeSet<StorePath>,
        delete_referrers: bool,
    },
}

/// `CollectGarbage` arguments (`daemon.cc:794-812`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcOptions {
    pub action: GcAction,
    pub paths: GcPaths,
    pub ignore_liveness: bool,
    pub max_freed: u64,
}

/// With `delete-dead-specific-referrers`: action, tagged `GCPaths`
/// (`worker-protocol.cc:589-631`). Without: action and a path set, where an
/// empty set with an action other than `DeleteSpecific` means the whole
/// store. Then `ignoreLiveness`, `maxFreed` and three obsolete `readInt`s.
impl WireEncode for GcOptions {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        self.action.encode(ctx, w)?;
        if has_feature(ctx, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS) {
            match &self.paths {
                GcPaths::WholeStore => write_u64(w, 1)?,
                GcPaths::Specific {
                    paths,
                    delete_referrers,
                } => {
                    write_u64(w, 0)?;
                    paths.encode(ctx, w)?;
                    write_bool(w, *delete_referrers)?;
                }
            }
        } else {
            match &self.paths {
                GcPaths::WholeStore => BTreeSet::<StorePath>::new().encode(ctx, w)?,
                GcPaths::Specific {
                    paths,
                    delete_referrers: false,
                } => paths.encode(ctx, w)?,
                GcPaths::Specific { .. } => {
                    return Err(ctx.unsupported("GCPaths with deleteReferrers"));
                }
            }
        }
        write_bool(w, self.ignore_liveness)?;
        write_u64(w, self.max_freed)?;
        for _ in 0..3 {
            write_u64(w, 0)?;
        }
        Ok(())
    }
}

impl WireDecode for GcOptions {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let action = GcAction::decode(ctx, r)?;
        let paths = if has_feature(ctx, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS) {
            match read_u8(r)? {
                0 => GcPaths::Specific {
                    paths: BTreeSet::decode(ctx, r)?,
                    delete_referrers: read_bool(r)?,
                },
                1 => GcPaths::WholeStore,
                n => {
                    return Err(WireError::InvalidTag {
                        what: "whole store indicator",
                        value: n.into(),
                    });
                }
            }
        } else {
            let paths = BTreeSet::decode(ctx, r)?;
            if action != GcAction::DeleteSpecific && paths.is_empty() {
                GcPaths::WholeStore
            } else {
                GcPaths::Specific {
                    paths,
                    delete_referrers: false,
                }
            }
        };
        let ignore_liveness = read_bool(r)?;
        let max_freed = read_u64(r)?;
        for _ in 0..3 {
            read_u32(r)?;
        }
        Ok(Self {
            action,
            paths,
            ignore_liveness,
            max_freed,
        })
    }
}

/// `CollectGarbage` result (`GCResults`): `paths` are full path strings,
/// possibly not store paths.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GcResults {
    pub paths: BTreeSet<String>,
    pub bytes_freed: u64,
}

/// What a substituter knows about a path (`SubstitutablePathInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstitutablePathInfo {
    pub deriver: Option<StorePath>,
    pub references: BTreeSet<StorePath>,
    pub download_size: u64,
    pub nar_size: u64,
}

impl WireEncode for SubstitutablePathInfo {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        self.deriver.encode(ctx, w)?;
        self.references.encode(ctx, w)?;
        write_u64(w, self.download_size)?;
        write_u64(w, self.nar_size)
    }
}

impl WireDecode for SubstitutablePathInfo {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Ok(Self {
            deriver: Option::decode(ctx, r)?,
            references: BTreeSet::decode(ctx, r)?,
            download_size: read_u64(r)?,
            nar_size: read_u64(r)?,
        })
    }
}

/// `QueryMissing` result (`MissingPaths`, `daemon.cc:1028-1036`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MissingInfo {
    pub will_build: BTreeSet<StorePath>,
    pub will_substitute: BTreeSet<StorePath>,
    pub unknown: BTreeSet<StorePath>,
    pub download_size: u64,
    pub nar_size: u64,
}

/// `FindRoots` result: target to the links pointing at it (`Roots`).
pub type Roots = BTreeMap<StorePath, BTreeSet<String>>;

/// One output of a [`BasicDerivation`] as sent on the wire: the raw
/// `(path, hashAlgo, hash)` triple (`readOutput`,
/// `nix:src/libstore/derivation/aterm.cc:1266-1282`). Interpreting it
/// (input-addressed, fixed, floating, deferred, impure) is left to the
/// handler.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerivationOutputRaw {
    pub path: String,
    pub hash_algo: String,
    pub hash: String,
}

/// The derivation sent with `BuildDerivation` (`derivation::read`,
/// `aterm.cc:1284-1308`). The name comes from the `.drv` path; there are
/// no input derivations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BasicDerivation {
    /// Output name to raw output. On the wire a repeated name keeps its
    /// first value (`emplace`).
    pub outputs: BTreeMap<String, DerivationOutputRaw>,
    pub input_srcs: BTreeSet<StorePath>,
    pub platform: String,
    pub builder: String,
    pub args: Vec<String>,
    /// Environment; a repeated key keeps its last value. Structured attrs
    /// travel as `__json`.
    pub env: BTreeMap<String, String>,
}

const BASIC_DERIVATION: Shape = Shape::Tuple(&[
    Shape::Seq(&Shape::Tuple(&[
        Shape::Str,
        Shape::Str,
        Shape::Str,
        Shape::Str,
    ])),
    shapes::STRS,
    Shape::Str,
    Shape::Str,
    shapes::STRS,
    shapes::STR_MAP,
]);

impl WireEncode for BasicDerivation {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        write_u64(w, self.outputs.len() as u64)?;
        for (name, o) in &self.outputs {
            write_string(w, name)?;
            write_string(w, &o.path)?;
            write_string(w, &o.hash_algo)?;
            write_string(w, &o.hash)?;
        }
        self.input_srcs.encode(ctx, w)?;
        write_string(w, &self.platform)?;
        write_string(w, &self.builder)?;
        write_strings(w, self.args.iter().map(String::as_str))?;
        self.env.encode(ctx, w)
    }
}

impl WireDecode for BasicDerivation {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let mut drv = Self::default();
        let n = read_u64(r)?;
        for _ in 0..n {
            let name = ctx.read_string(r)?;
            let out = DerivationOutputRaw {
                path: ctx.read_string(r)?,
                hash_algo: ctx.read_string(r)?,
                hash: ctx.read_string(r)?,
            };
            drv.outputs.entry(name).or_insert(out);
        }
        drv.input_srcs = BTreeSet::decode(ctx, r)?;
        drv.platform = ctx.read_string(r)?;
        drv.builder = ctx.read_string(r)?;
        drv.args = Vec::decode(ctx, r)?;
        drv.env = BTreeMap::decode(ctx, r)?;
        Ok(drv)
    }
}

/// How the dump of an `AddToStore` is serialised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DumpFormat {
    /// The file's bytes.
    Flat,
    /// A NAR.
    Nar,
}

/// `AddToStore` (`daemon.cc:450-536`).
///
/// From 1.25 the client sends `name, camWithAlgo, refs, repair` and a
/// framed dump, flat for `text`/flat methods and a NAR otherwise; the reply
/// is the full `ValidPathInfo`. Before 1.25 it sends `name, fixed,
/// recursive, hashAlgo` and always a raw NAR (flat content is a single-file
/// NAR; `fixed = 0` means `sha256` + NAR); the reply is only the path, and
/// there are no references or repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddToStoreRequest {
    pub name: String,
    pub method: ContentAddressMethod,
    pub hash_algo: HashAlgo,
    pub references: BTreeSet<StorePath>,
    pub repair: bool,
    /// How the payload is serialised (always a NAR before 1.25).
    pub dump: DumpFormat,
    /// Determinate's provenance of the new path, sent after `repair` when
    /// `provenance` is negotiated (≥ 1.25; `det:src/libstore/daemon.cc:526`).
    pub provenance: Option<String>,
}

/// `AddToStoreScanning` (op 1001, recursive daemons only,
/// `daemon.cc:1081-1111`): a content-addressed dump whose references are
/// found by scanning it for the store paths the build may use. The payload
/// is framed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddToStoreScanningRequest {
    pub name: String,
    pub method: ContentAddressMethod,
    pub hash_algo: HashAlgo,
    pub dump: DumpFormat,
}

/// `SubmitOutput` (op 1000, `builder-rpc-v0` daemons only,
/// `daemon.cc:1113-1126`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitOutputRequest {
    pub path: SingleDerivedPath,
    pub output: String,
}

/// `AddTextToStore` (obsolete since 1.25, `daemon.cc:571-589`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddTextToStoreRequest {
    pub name: String,
    pub text: String,
    pub references: BTreeSet<StorePath>,
}

/// `BuildPaths` / `BuildPathsWithResults` (`daemon.cc:591-634`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPathsRequest {
    pub paths: Vec<DerivedPath>,
    pub mode: BuildMode,
}

/// `BuildDerivation` (`daemon.cc:636-709`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildDerivationRequest {
    pub drv_path: StorePath,
    pub drv: BasicDerivation,
    pub mode: BuildMode,
}

/// `QueryValidPaths` (`daemon.cc:370-386`). `substitute` is sent from
/// 1.27 and read with `readInt` (any non-zero value is true).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryValidPathsRequest {
    pub paths: BTreeSet<StorePath>,
    pub substitute: bool,
}

/// `VerifyStore` (`daemon.cc:943-952`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyStoreRequest {
    pub check_contents: bool,
    pub repair: bool,
}

/// `AddSignatures` (`daemon.cc:954-962`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddSignaturesRequest {
    pub path: StorePath,
    pub sigs: BTreeSet<Signature>,
}

/// `AddToStoreNar` (`daemon.cc:974-1026`): the path info, then `repair`
/// and `dontCheckSigs`. The NAR hash may be in any encoding
/// (`Hash::parseAny(s, SHA256)`); the client sends bare base16.
///
/// [`serve_connection`](super::serve_connection) has already applied the
/// trust rules: for untrusted clients `dont_check_sigs` and
/// `info.info.ultimate` are false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddToStoreNarRequest {
    pub info: ValidPathInfo,
    pub repair: bool,
    pub dont_check_sigs: bool,
}

const ADD_TO_STORE_NAR: Shape = Shape::Tuple(&[
    Shape::Str,
    Shape::Str,
    Shape::Str,
    shapes::STRS,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    shapes::STRS,
    Shape::Str,
    Shape::U64,
    Shape::U64,
]);
/// [`ADD_TO_STORE_NAR`] with Determinate's provenance string after `ca`.
const ADD_TO_STORE_NAR_PROV: Shape = Shape::Tuple(&[
    Shape::Str,
    Shape::Str,
    Shape::Str,
    shapes::STRS,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    shapes::STRS,
    Shape::Str,
    Shape::Str,
    Shape::U64,
    Shape::U64,
]);

impl WireEncode for AddToStoreNarRequest {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let i = &self.info.info;
        self.info.path.encode(ctx, w)?;
        i.deriver.encode(ctx, w)?;
        write_string(w, &i.nar_hash.to_string_as(HashFormat::Base16, false))?;
        i.references.encode(ctx, w)?;
        write_i64(w, i.registration_time)?;
        write_u64(w, i.nar_size)?;
        write_bool(w, i.ultimate)?;
        i.sigs.encode(ctx, w)?;
        i.ca.encode(ctx, w)?;
        if has_provenance(ctx) {
            write_string(w, provenance::to_wire(i.provenance.as_deref()))?;
        }
        write_bool(w, self.repair)?;
        write_bool(w, self.dont_check_sigs)
    }
}

impl WireDecode for AddToStoreNarRequest {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let path = StorePath::decode(ctx, r)?;
        let deriver = Option::<StorePath>::decode(ctx, r)?;
        let nar_hash = Hash::parse_any(&ctx.read_string(r)?, Some(HashAlgo::Sha256))?;
        let mut info = UnkeyedValidPathInfo::new(nar_hash);
        info.deriver = deriver;
        info.references = BTreeSet::decode(ctx, r)?;
        info.registration_time = read_i64(r)?;
        info.nar_size = read_u64(r)?;
        info.ultimate = read_bool(r)?;
        info.sigs = BTreeSet::decode(ctx, r)?;
        info.ca = Option::<ContentAddress>::decode(ctx, r)?;
        if has_provenance(ctx) {
            info.provenance = crate::types::read_provenance(ctx, r)?;
        }
        Ok(Self {
            info: ValidPathInfo { path, info },
            repair: read_bool(r)?,
            dont_check_sigs: read_bool(r)?,
        })
    }
}

/// Whether `ctx` is a worker context with Determinate's `provenance`.
fn has_provenance(ctx: &WireContext) -> bool {
    matches!(&ctx.protocol, crate::codec::Protocol::Worker(v) if v.has_feature(FEATURE_PROVENANCE))
}

/// `AddMultipleToStore` (`daemon.cc:540-569`). The framed payload holds a
/// count and, per path, a `ValidPathInfo` encoded at protocol 1.16 followed
/// by exactly `narSize` NAR bytes; see
/// [`AddMultipleToStoreReader`](super::AddMultipleToStoreReader).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddMultipleToStoreRequest {
    pub repair: bool,
    pub dont_check_sigs: bool,
}

/// `AddBuildLog` (`daemon.cc:1064-1079`): the derivation is sent as a
/// *base name*. The log follows as a framed stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddBuildLogRequest {
    pub drv_path: StorePath,
}

/// `AddPermRoot` (`daemon.cc:738-751`). Upstream applies `absPath` to
/// `gc_root` (relative to the daemon's working directory); that is the
/// handler's job, and it returns the canonical root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddPermRootRequest {
    pub path: StorePath,
    pub gc_root: String,
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// An operation's arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    IsValidPath(StorePath),
    QueryReferrers(StorePath),
    AddToStore(AddToStoreRequest),
    AddTextToStore(AddTextToStoreRequest),
    BuildPaths(BuildPathsRequest),
    EnsurePath(StorePath),
    AddTempRoot(StorePath),
    /// An absolute path (upstream applies `absPath`).
    AddIndirectRoot(String),
    SyncWithGc,
    FindRoots,
    QueryDeriver(StorePath),
    SetOptions(ClientSettings),
    CollectGarbage(GcOptions),
    QuerySubstitutablePathInfo(StorePath),
    QueryDerivationOutputs(StorePath),
    QueryAllValidPaths,
    QueryPathInfo(StorePath),
    QueryDerivationOutputNames(StorePath),
    /// Upstream requires 32 characters in the store, not on the wire.
    QueryPathFromHashPart(String),
    /// Before 1.22 a plain path set (every CA `None`).
    QuerySubstitutablePathInfos(BTreeMap<StorePath, Option<ContentAddress>>),
    QueryValidPaths(QueryValidPathsRequest),
    QuerySubstitutablePaths(BTreeSet<StorePath>),
    QueryValidDerivers(StorePath),
    OptimiseStore,
    VerifyStore(VerifyStoreRequest),
    BuildDerivation(BuildDerivationRequest),
    AddSignatures(AddSignaturesRequest),
    NarFromPath(StorePath),
    AddToStoreNar(AddToStoreNarRequest),
    QueryMissing(Vec<DerivedPath>),
    QueryDerivationOutputMap(StorePath),
    RegisterDrvOutput(Realisation),
    QueryRealisation(DrvOutput),
    AddMultipleToStore(AddMultipleToStoreRequest),
    AddBuildLog(AddBuildLogRequest),
    BuildPathsWithResults(BuildPathsRequest),
    AddPermRoot(AddPermRootRequest),
    QueryActiveBuilds,
    AddTempRoots(BTreeSet<StorePath>),
    QueryPathInfos(BTreeSet<StorePath>),
    SubmitOutput(SubmitOutputRequest),
    AddToStoreScanning(AddToStoreScanningRequest),
    /// An operation of ekabuild's private range: no arguments; its body is
    /// the framed payload ([`crate::cas`]).
    Private(Op),
}

/// A request that couldn't be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    pub error: OpError,
    /// Upstream raises this error only after `startWork`, so it is
    /// recoverable (`AddToStore` ≥ 1.25 with an unparsable method: the
    /// method is parsed inside the work block, `daemon.cc:463-470`).
    pub after_start_work: bool,
}

impl From<WireError> for RequestError {
    fn from(e: WireError) -> Self {
        Self {
            error: e.into(),
            after_start_work: false,
        }
    }
}

impl RequestError {
    fn fatal(msg: String) -> Self {
        Self {
            error: OpError::new(msg),
            after_start_work: false,
        }
    }
}

fn has_feature(ctx: &WireContext, f: &str) -> bool {
    ctx.worker_version().is_some_and(|v| v.has_feature(f))
}

fn worker_version(ctx: &WireContext) -> Result<&WorkerVersion> {
    ctx.worker_version()
        .ok_or_else(|| ctx.unsupported("worker request"))
}

/// Reads arguments by shape and decodes them with the sync codecs.
struct ArgReader<'a, R: ?Sized> {
    r: &'a mut R,
    ctx: &'a WireContext,
    limits: ReadLimits,
}

impl<R: AsyncRead + Unpin + ?Sized> ArgReader<'_, R> {
    async fn val<T: WireDecode>(&mut self, shape: &'static Shape) -> Result<T> {
        aio::read_value(self.r, self.ctx, shape, self.limits).await
    }

    async fn path(&mut self) -> Result<StorePath> {
        self.val(&shapes::STR).await
    }

    async fn paths(&mut self) -> Result<BTreeSet<StorePath>> {
        self.val(&shapes::STRS).await
    }

    async fn string(&mut self) -> Result<String> {
        aio::read_string(self.r, self.limits.max_string).await
    }

    async fn bool(&mut self) -> Result<bool> {
        aio::read_bool(self.r).await
    }

    async fn raw(&mut self, shape: &'static Shape, out: &mut Vec<u8>) -> Result<()> {
        aio::read_shaped(self.r, shape, self.limits, out).await
    }

    /// `WorkerProto::Serialise<SingleDerivedPath>`: tags (1 per `Built`
    /// level, then 0), the store path, then the output names innermost
    /// first (see the sync codec in `types.rs`).
    async fn single_derived_path(&mut self) -> Result<SingleDerivedPath> {
        let mut buf = Vec::new();
        let mut depth = 0usize;
        loop {
            let tag = aio::read_u64(self.r).await?;
            buf.extend_from_slice(&tag.to_le_bytes());
            match tag {
                0 => break,
                1 => {
                    depth += 1;
                    if depth > ekabuild_core::derived_path::MAX_NESTING {
                        return Err(ekabuild_core::derived_path::DerivedPathError::TooDeep.into());
                    }
                }
                _ => break,
            }
        }
        if buf.ends_with(&0u64.to_le_bytes()) {
            for _ in 0..=depth {
                self.raw(&shapes::STR, &mut buf).await?;
            }
        }
        self.ctx.decode_exact(&buf)
    }
}

impl Request {
    /// The opcode.
    pub fn op(&self) -> Op {
        match self {
            Self::IsValidPath(_) => Op::IsValidPath,
            Self::QueryReferrers(_) => Op::QueryReferrers,
            Self::AddToStore(_) => Op::AddToStore,
            Self::AddTextToStore(_) => Op::AddTextToStore,
            Self::BuildPaths(_) => Op::BuildPaths,
            Self::EnsurePath(_) => Op::EnsurePath,
            Self::AddTempRoot(_) => Op::AddTempRoot,
            Self::AddIndirectRoot(_) => Op::AddIndirectRoot,
            Self::SyncWithGc => Op::SyncWithGC,
            Self::FindRoots => Op::FindRoots,
            Self::QueryDeriver(_) => Op::QueryDeriver,
            Self::SetOptions(_) => Op::SetOptions,
            Self::CollectGarbage(_) => Op::CollectGarbage,
            Self::QuerySubstitutablePathInfo(_) => Op::QuerySubstitutablePathInfo,
            Self::QueryDerivationOutputs(_) => Op::QueryDerivationOutputs,
            Self::QueryAllValidPaths => Op::QueryAllValidPaths,
            Self::QueryPathInfo(_) => Op::QueryPathInfo,
            Self::QueryDerivationOutputNames(_) => Op::QueryDerivationOutputNames,
            Self::QueryPathFromHashPart(_) => Op::QueryPathFromHashPart,
            Self::QuerySubstitutablePathInfos(_) => Op::QuerySubstitutablePathInfos,
            Self::QueryValidPaths(_) => Op::QueryValidPaths,
            Self::QuerySubstitutablePaths(_) => Op::QuerySubstitutablePaths,
            Self::QueryValidDerivers(_) => Op::QueryValidDerivers,
            Self::OptimiseStore => Op::OptimiseStore,
            Self::VerifyStore(_) => Op::VerifyStore,
            Self::BuildDerivation(_) => Op::BuildDerivation,
            Self::AddSignatures(_) => Op::AddSignatures,
            Self::NarFromPath(_) => Op::NarFromPath,
            Self::AddToStoreNar(_) => Op::AddToStoreNar,
            Self::QueryMissing(_) => Op::QueryMissing,
            Self::QueryDerivationOutputMap(_) => Op::QueryDerivationOutputMap,
            Self::RegisterDrvOutput(_) => Op::RegisterDrvOutput,
            Self::QueryRealisation(_) => Op::QueryRealisation,
            Self::AddMultipleToStore(_) => Op::AddMultipleToStore,
            Self::AddBuildLog(_) => Op::AddBuildLog,
            Self::BuildPathsWithResults(_) => Op::BuildPathsWithResults,
            Self::AddPermRoot(_) => Op::AddPermRoot,
            Self::QueryActiveBuilds => Op::QueryActiveBuilds,
            Self::AddTempRoots(_) => Op::AddTempRoots,
            Self::QueryPathInfos(_) => Op::QueryPathInfos,
            Self::SubmitOutput(_) => Op::SubmitOutput,
            Self::AddToStoreScanning(_) => Op::AddToStoreScanning,
            Self::Private(op) => *op,
        }
    }

    /// Encode the opcode and arguments as a client does (payloads not
    /// included).
    pub fn write<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let v = worker_version(ctx)?;
        self.op().write(w)?;
        match self {
            Self::IsValidPath(p)
            | Self::QueryReferrers(p)
            | Self::EnsurePath(p)
            | Self::AddTempRoot(p)
            | Self::QueryDeriver(p)
            | Self::QuerySubstitutablePathInfo(p)
            | Self::QueryDerivationOutputs(p)
            | Self::QueryPathInfo(p)
            | Self::QueryDerivationOutputNames(p)
            | Self::QueryValidDerivers(p)
            | Self::NarFromPath(p)
            | Self::QueryDerivationOutputMap(p) => p.encode(ctx, w),
            Self::AddToStore(req) => {
                if v.at_least(1, 25) {
                    write_string(w, &req.name)?;
                    write_string(w, &req.method.render_with_algo(req.hash_algo))?;
                    req.references.encode(ctx, w)?;
                    write_bool(w, req.repair)?;
                    if v.has_feature(FEATURE_PROVENANCE) {
                        write_string(w, provenance::to_wire(req.provenance.as_deref()))?;
                    }
                    Ok(())
                } else {
                    let recursive = match req.method {
                        ContentAddressMethod::Flat => false,
                        ContentAddressMethod::NixArchive => true,
                        _ => return Err(ctx.unsupported("AddToStore with this method")),
                    };
                    write_string(w, &req.name)?;
                    // `remote-store.cc:389-393`: the "backwards compatibility
                    // hack" sends fixed = 0 for sha256 + NAR.
                    write_bool(w, !(req.hash_algo == HashAlgo::Sha256 && recursive))?;
                    write_bool(w, recursive)?;
                    write_string(w, req.hash_algo.name())
                }
            }
            Self::AddTextToStore(req) => {
                write_string(w, &req.name)?;
                write_string(w, &req.text)?;
                req.references.encode(ctx, w)
            }
            Self::BuildPaths(req) | Self::BuildPathsWithResults(req) => {
                req.paths.encode(ctx, w)?;
                req.mode.encode(ctx, w)
            }
            Self::AddIndirectRoot(s) | Self::QueryPathFromHashPart(s) => write_string(w, s),
            Self::SyncWithGc
            | Self::FindRoots
            | Self::QueryAllValidPaths
            | Self::OptimiseStore
            | Self::QueryActiveBuilds => Ok(()),
            Self::Private(op) if is_private_op(*op) => Ok(()),
            Self::Private(_) => Err(ctx.unsupported("a public operation as a private one")),
            Self::SetOptions(s) => s.encode(ctx, w),
            Self::CollectGarbage(o) => o.encode(ctx, w),
            Self::QuerySubstitutablePathInfos(m) => {
                if v.at_least(1, 22) {
                    m.encode(ctx, w)
                } else {
                    let keys: BTreeSet<&StorePath> = m.keys().collect();
                    keys.encode(ctx, w)
                }
            }
            Self::QueryValidPaths(req) => {
                req.paths.encode(ctx, w)?;
                if v.at_least(1, 27) {
                    write_bool(w, req.substitute)?;
                }
                Ok(())
            }
            Self::QuerySubstitutablePaths(ps)
            | Self::AddTempRoots(ps)
            | Self::QueryPathInfos(ps) => ps.encode(ctx, w),
            Self::VerifyStore(req) => {
                write_bool(w, req.check_contents)?;
                write_bool(w, req.repair)
            }
            Self::BuildDerivation(req) => {
                req.drv_path.encode(ctx, w)?;
                req.drv.encode(ctx, w)?;
                req.mode.encode(ctx, w)
            }
            Self::AddSignatures(req) => {
                req.path.encode(ctx, w)?;
                req.sigs.encode(ctx, w)
            }
            Self::AddToStoreNar(req) => req.encode(ctx, w),
            Self::QueryMissing(ps) => ps.encode(ctx, w),
            Self::RegisterDrvOutput(r) => r.encode(ctx, w),
            Self::QueryRealisation(id) => id.encode(ctx, w),
            Self::AddMultipleToStore(req) => {
                write_bool(w, req.repair)?;
                write_bool(w, req.dont_check_sigs)
            }
            Self::AddBuildLog(req) => write_string(w, req.drv_path.base_name()),
            Self::AddPermRoot(req) => {
                req.path.encode(ctx, w)?;
                write_string(w, &req.gc_root)
            }
            Self::SubmitOutput(req) => {
                req.path.encode(ctx, w)?;
                write_string(w, &req.output)
            }
            Self::AddToStoreScanning(req) => {
                write_string(w, &req.name)?;
                write_string(w, &req.method.render_with_algo(req.hash_algo))
            }
        }
    }

    /// Read the arguments of `op` (the opcode itself already read), as the
    /// daemon does. Payloads are not read.
    ///
    /// Opcodes that aren't served yield the fatal `invalid operation N`.
    pub async fn read<R: AsyncRead + Unpin + ?Sized>(
        op: Op,
        ctx: &WireContext,
        r: &mut R,
        limits: ReadLimits,
    ) -> std::result::Result<Self, RequestError> {
        let v = worker_version(ctx)?.clone();
        let mut a = ArgReader { r, ctx, limits };
        Ok(match op {
            Op::IsValidPath => Self::IsValidPath(a.path().await?),
            Op::QueryReferrers => Self::QueryReferrers(a.path().await?),
            Op::EnsurePath => Self::EnsurePath(a.path().await?),
            Op::AddTempRoot => Self::AddTempRoot(a.path().await?),
            Op::QueryDeriver => Self::QueryDeriver(a.path().await?),
            Op::QuerySubstitutablePathInfo => Self::QuerySubstitutablePathInfo(a.path().await?),
            Op::QueryDerivationOutputs => Self::QueryDerivationOutputs(a.path().await?),
            Op::QueryPathInfo => Self::QueryPathInfo(a.path().await?),
            Op::QueryDerivationOutputNames => Self::QueryDerivationOutputNames(a.path().await?),
            Op::QueryValidDerivers => Self::QueryValidDerivers(a.path().await?),
            Op::NarFromPath => Self::NarFromPath(a.path().await?),
            Op::QueryDerivationOutputMap => Self::QueryDerivationOutputMap(a.path().await?),
            Op::AddToStore => Self::AddToStore(read_add_to_store(&mut a, &v).await?),
            Op::AddTextToStore => Self::AddTextToStore(AddTextToStoreRequest {
                name: a.string().await?,
                text: a.string().await?,
                references: a.paths().await?,
            }),
            Op::BuildPaths => Self::BuildPaths(BuildPathsRequest {
                paths: a.val(&shapes::STRS).await?,
                mode: a.val(&shapes::U64).await?,
            }),
            Op::BuildPathsWithResults => Self::BuildPathsWithResults(BuildPathsRequest {
                paths: a.val(&shapes::STRS).await?,
                mode: a.val(&shapes::U64).await?,
            }),
            Op::AddIndirectRoot => Self::AddIndirectRoot(a.string().await?),
            Op::SyncWithGC => Self::SyncWithGc,
            Op::FindRoots => Self::FindRoots,
            Op::QueryAllValidPaths => Self::QueryAllValidPaths,
            Op::OptimiseStore => Self::OptimiseStore,
            Op::SetOptions => Self::SetOptions(a.val(&SET_OPTIONS).await?),
            Op::CollectGarbage => {
                let mut buf = Vec::new();
                a.raw(&shapes::U64, &mut buf).await?;
                if v.has_feature(FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS) {
                    let tag = aio::read_u64(a.r).await?;
                    buf.extend_from_slice(&tag.to_le_bytes());
                    if tag == 0 {
                        a.raw(&Shape::Tuple(&[shapes::STRS, Shape::U64]), &mut buf)
                            .await?;
                    }
                } else {
                    a.raw(&shapes::STRS, &mut buf).await?;
                }
                a.raw(&Shape::Tuple(&[Shape::U64; 5]), &mut buf).await?;
                Self::CollectGarbage(ctx.decode_exact(&buf)?)
            }
            Op::QueryPathFromHashPart => Self::QueryPathFromHashPart(a.string().await?),
            Op::QuerySubstitutablePathInfos => {
                if v.at_least(1, 22) {
                    Self::QuerySubstitutablePathInfos(a.val(&shapes::STR_MAP).await?)
                } else {
                    let ps = a.paths().await?;
                    Self::QuerySubstitutablePathInfos(ps.into_iter().map(|p| (p, None)).collect())
                }
            }
            Op::QueryValidPaths => {
                let paths = a.paths().await?;
                let substitute = v.at_least(1, 27) && aio::read_u32(a.r).await? != 0;
                Self::QueryValidPaths(QueryValidPathsRequest { paths, substitute })
            }
            Op::QuerySubstitutablePaths => Self::QuerySubstitutablePaths(a.paths().await?),
            Op::AddTempRoots => Self::AddTempRoots(a.paths().await?),
            Op::QueryPathInfos => Self::QueryPathInfos(a.paths().await?),
            Op::VerifyStore => Self::VerifyStore(VerifyStoreRequest {
                check_contents: a.bool().await?,
                repair: a.bool().await?,
            }),
            Op::BuildDerivation => Self::BuildDerivation(BuildDerivationRequest {
                drv_path: a.path().await?,
                drv: a.val(&BASIC_DERIVATION).await?,
                mode: a.val(&shapes::U64).await?,
            }),
            Op::AddSignatures => Self::AddSignatures(AddSignaturesRequest {
                path: a.path().await?,
                sigs: a.val(&shapes::STRS).await?,
            }),
            Op::AddToStoreNar => Self::AddToStoreNar(if v.has_feature(FEATURE_PROVENANCE) {
                a.val(&ADD_TO_STORE_NAR_PROV).await?
            } else {
                a.val(&ADD_TO_STORE_NAR).await?
            }),
            Op::QueryMissing => Self::QueryMissing(a.val(&shapes::STRS).await?),
            Op::RegisterDrvOutput => {
                // Without the feature upstream's decoder throws before
                // reading anything; so does ours.
                if !v.has_feature(crate::version::FEATURE_REALISATION_WITH_PATH) {
                    return Err(ctx.decode_exact::<Realisation>(&[]).err().map_or_else(
                        || RequestError::fatal("unexpected realisation".into()),
                        RequestError::from,
                    ));
                }
                Self::RegisterDrvOutput(a.val(&shapes::REALISATION).await?)
            }
            Op::QueryRealisation => {
                if !v.has_feature(crate::version::FEATURE_REALISATION_WITH_PATH) {
                    return Err(ctx.decode_exact::<DrvOutput>(&[]).err().map_or_else(
                        || RequestError::fatal("unexpected derivation output".into()),
                        RequestError::from,
                    ));
                }
                Self::QueryRealisation(a.val(&shapes::DRV_OUTPUT).await?)
            }
            Op::AddMultipleToStore => Self::AddMultipleToStore(AddMultipleToStoreRequest {
                repair: a.bool().await?,
                dont_check_sigs: a.bool().await?,
            }),
            Op::AddBuildLog => {
                let s = a.string().await?;
                Self::AddBuildLog(AddBuildLogRequest {
                    drv_path: StorePath::from_base_name(&s).map_err(WireError::from)?,
                })
            }
            Op::AddPermRoot => Self::AddPermRoot(AddPermRootRequest {
                path: a.path().await?,
                gc_root: a.string().await?,
            }),
            Op::QueryActiveBuilds => Self::QueryActiveBuilds,
            Op::CasMissing
            | Op::CasPushPack
            | Op::CasAdoptPaths
            | Op::CasManifests
            | Op::CasFetch
            | Op::InventorySince
            | Op::CasPushStream
            | Op::CasFetchStream
            | Op::CasDeltas
            | Op::CasSync
            | Op::CasStage
            | Op::PeerHello
            | Op::Ping
            | Op::InventoryWatch
            | Op::PeerGrant
            | Op::PeerFetch
            | Op::LeaseRedeem
            | Op::LeaseStatus
            | Op::LeaseAdmin
            | Op::DialinJoin
            | Op::DialinAdmin
            | Op::TreesMissing
            | Op::TreesPush
            | Op::TreesAdd
            | Op::ReserveSlot
            | Op::ReserveCancel
            | Op::ReserveStatus
            | Op::ReserveBind => Self::Private(op),
            Op::HasSubstitutes
            | Op::QueryPathHash
            | Op::QueryReferences
            | Op::ExportPath
            | Op::QueryFailedPaths
            | Op::ClearFailedPaths
            | Op::ImportPaths => return Err(RequestError::fatal(invalid_op(op as u64))),
            Op::SubmitOutput => Self::SubmitOutput(SubmitOutputRequest {
                path: a.single_derived_path().await?,
                output: a.string().await?,
            }),
            Op::AddToStoreScanning => {
                let name = a.string().await?;
                let cam = a.string().await?;
                // Parsed inside the work block (`daemon.cc:1097-1100`).
                let (method, hash_algo) =
                    ContentAddressMethod::parse_with_algo(&cam).map_err(|e| RequestError {
                        error: OpError::new(e.to_string()),
                        after_start_work: true,
                    })?;
                Self::AddToStoreScanning(AddToStoreScanningRequest {
                    name,
                    method,
                    hash_algo,
                    dump: dump_format(method),
                })
            }
        })
    }
}

/// `getFileSerialisationMethod`: how a dump for `method` is serialised.
fn dump_format(method: ContentAddressMethod) -> DumpFormat {
    match method {
        ContentAddressMethod::Text | ContentAddressMethod::Flat => DumpFormat::Flat,
        ContentAddressMethod::NixArchive | ContentAddressMethod::Git => DumpFormat::Nar,
    }
}

/// `invalid operation N` (`daemon.cc:1129-1130`).
pub fn invalid_op(n: u64) -> String {
    format!("invalid operation {}", magenta(n))
}

async fn read_add_to_store<R: AsyncRead + Unpin + ?Sized>(
    a: &mut ArgReader<'_, R>,
    v: &WorkerVersion,
) -> std::result::Result<AddToStoreRequest, RequestError> {
    if v.at_least(1, 25) {
        let name = a.string().await?;
        let cam = a.string().await?;
        let references = a.paths().await?;
        let repair = a.bool().await?;
        let provenance = if v.has_feature(FEATURE_PROVENANCE) {
            let s = a.string().await?;
            Some(provenance::parse_wire(&s).map_err(|e| RequestError {
                error: OpError::new(e.to_string()),
                after_start_work: true,
            })?)
        } else {
            None
        };
        let (method, hash_algo) =
            ContentAddressMethod::parse_with_algo(&cam).map_err(|e| RequestError {
                error: OpError::new(e.to_string()),
                after_start_work: true,
            })?;
        let dump = dump_format(method);
        Ok(AddToStoreRequest {
            name,
            method,
            hash_algo,
            references,
            repair,
            dump,
            provenance: provenance.flatten(),
        })
    } else {
        let name = a.string().await?;
        let fixed = a.bool().await?;
        let recursive = aio::read_num_max(a.r, u8::MAX.into(), "uint8_t").await?;
        let algo = a.string().await?;
        if recursive > 1 {
            return Err(RequestError::fatal(format!(
                "unsupported FileIngestionMethod with value of {}; you may need to upgrade nix-daemon",
                magenta(recursive)
            )));
        }
        let (method, algo) = if fixed {
            let m = if recursive == 1 {
                ContentAddressMethod::NixArchive
            } else {
                ContentAddressMethod::Flat
            };
            (m, algo)
        } else {
            (ContentAddressMethod::NixArchive, "sha256".to_owned())
        };
        let hash_algo: HashAlgo = algo
            .parse()
            .map_err(|e: ekabuild_core::hash::HashError| RequestError::fatal(e.to_string()))?;
        Ok(AddToStoreRequest {
            name,
            method,
            hash_algo,
            references: BTreeSet::new(),
            repair: false,
            dump: DumpFormat::Nar,
            provenance: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// An operation's result, written after `STDERR_LAST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Nothing (`SetOptions`, `AddToStoreNar`, `AddMultipleToStore`,
    /// `RegisterDrvOutput`; and `NarFromPath`, whose raw NAR is not part of
    /// the response value).
    None,
    /// `u64 1`.
    Ack,
    Bool(bool),
    Path(StorePath),
    OptPath(Option<StorePath>),
    PathSet(BTreeSet<StorePath>),
    StringSet(BTreeSet<String>),
    String(String),
    /// `AddToStore` ≥ 1.25.
    ValidPathInfo(ValidPathInfo),
    /// `QueryPathInfo`: `u64 0`, or `u64 1` + info.
    PathInfo(Option<UnkeyedValidPathInfo>),
    /// `QueryPathInfos`: count + infos; missing paths are left out.
    PathInfos(Vec<ValidPathInfo>),
    OutputMap(BTreeMap<String, Option<StorePath>>),
    /// `FindRoots`: total link count, then `(link, target)` pairs.
    Roots(Roots),
    /// `CollectGarbage`: paths, bytes freed, obsolete `0`.
    Gc(GcResults),
    /// `QuerySubstitutablePathInfo`: `u64 0`, or `u64 1` + info.
    SubstitutablePathInfo(Option<SubstitutablePathInfo>),
    /// `QuerySubstitutablePathInfos`: count + `(path, info)`.
    SubstitutablePathInfos(BTreeMap<StorePath, SubstitutablePathInfo>),
    Missing(MissingInfo),
    Realisation(Option<UnkeyedRealisation>),
    BuildResult(BuildResult),
    KeyedBuildResults(Vec<KeyedBuildResult>),
    /// ekabuild's private operations: a framed stream ([`crate::cas`]).
    Framed(Vec<u8>),
}

impl Response {
    /// Encode.
    pub fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Ack => write_u64(w, 1),
            Self::Bool(b) => write_bool(w, *b),
            Self::Path(p) => p.encode(ctx, w),
            Self::OptPath(p) => p.encode(ctx, w),
            Self::PathSet(ps) => ps.encode(ctx, w),
            Self::StringSet(s) => s.encode(ctx, w),
            Self::String(s) => write_string(w, s),
            Self::ValidPathInfo(i) => i.encode(ctx, w),
            Self::PathInfo(None) | Self::SubstitutablePathInfo(None) => write_u64(w, 0),
            Self::PathInfo(Some(i)) => {
                write_u64(w, 1)?;
                i.encode(ctx, w)
            }
            Self::SubstitutablePathInfo(Some(i)) => {
                write_u64(w, 1)?;
                i.encode(ctx, w)
            }
            Self::PathInfos(is) => is.encode(ctx, w),
            Self::OutputMap(m) => m.encode(ctx, w),
            Self::Roots(roots) => {
                let n: usize = roots.values().map(BTreeSet::len).sum();
                write_u64(w, n as u64)?;
                for (target, links) in roots {
                    for link in links {
                        write_string(w, link)?;
                        target.encode(ctx, w)?;
                    }
                }
                Ok(())
            }
            Self::Gc(res) => {
                res.paths.encode(ctx, w)?;
                write_u64(w, res.bytes_freed)?;
                write_u64(w, 0)
            }
            Self::SubstitutablePathInfos(m) => m.encode(ctx, w),
            Self::Missing(m) => {
                m.will_build.encode(ctx, w)?;
                m.will_substitute.encode(ctx, w)?;
                m.unknown.encode(ctx, w)?;
                write_u64(w, m.download_size)?;
                write_u64(w, m.nar_size)
            }
            Self::Realisation(r) => r.encode(ctx, w),
            Self::BuildResult(r) => r.encode(ctx, w),
            Self::KeyedBuildResults(rs) => rs.encode(ctx, w),
            Self::Framed(data) => write_framed(w, data, PRIVATE_FRAME),
        }
    }

    /// Read the response to `op` from a stream, as a client does after
    /// `STDERR_LAST`: the raw bytes are read by shape, then decoded with
    /// [`Response::decode`]. `NarFromPath`'s NAR is not read.
    pub async fn read<R: AsyncRead + Unpin + ?Sized>(
        op: Op,
        ctx: &WireContext,
        r: &mut R,
        limits: ReadLimits,
    ) -> Result<Self> {
        let mut buf = Vec::new();
        read_response_raw(op, ctx, r, limits, &mut buf).await?;
        let mut s = buf.as_slice();
        let res = Self::decode(op, ctx, &mut s)?;
        if !s.is_empty() {
            return Err(WireError::TrailingBytes(s.len()));
        }
        Ok(res)
    }

    /// Decode the response to `op`, as a client does.
    pub fn decode<R: Read + ?Sized>(op: Op, ctx: &WireContext, r: &mut R) -> Result<Self> {
        let v = worker_version(ctx)?;
        Ok(match op {
            Op::SetOptions
            | Op::AddToStoreNar
            | Op::AddMultipleToStore
            | Op::RegisterDrvOutput
            | Op::NarFromPath => Self::None,
            Op::BuildPaths
            | Op::EnsurePath
            | Op::AddTempRoot
            | Op::AddIndirectRoot
            | Op::SyncWithGC
            | Op::OptimiseStore
            | Op::AddSignatures
            | Op::AddBuildLog
            | Op::AddTempRoots
            | Op::SubmitOutput => {
                read_num_max(r, u32::MAX.into(), "unsigned int")?;
                Self::Ack
            }
            Op::IsValidPath | Op::VerifyStore => Self::Bool(read_bool(r)?),
            Op::AddTextToStore => Self::Path(StorePath::decode(ctx, r)?),
            Op::AddToStore if !v.at_least(1, 25) => Self::Path(StorePath::decode(ctx, r)?),
            Op::AddToStore | Op::AddToStoreScanning => {
                Self::ValidPathInfo(ValidPathInfo::decode(ctx, r)?)
            }
            Op::QueryDeriver | Op::QueryPathFromHashPart => Self::OptPath(Option::decode(ctx, r)?),
            Op::QueryReferrers
            | Op::QueryDerivationOutputs
            | Op::QueryAllValidPaths
            | Op::QueryValidPaths
            | Op::QuerySubstitutablePaths
            | Op::QueryValidDerivers => Self::PathSet(BTreeSet::decode(ctx, r)?),
            Op::QueryDerivationOutputNames => Self::StringSet(BTreeSet::decode(ctx, r)?),
            Op::AddPermRoot | Op::QueryActiveBuilds => Self::String(ctx.read_string(r)?),
            Op::QueryPathInfo => Self::PathInfo(if read_bool(r)? {
                Some(UnkeyedValidPathInfo::decode(ctx, r)?)
            } else {
                None
            }),
            Op::QueryPathInfos => Self::PathInfos(Vec::decode(ctx, r)?),
            Op::QueryDerivationOutputMap => Self::OutputMap(BTreeMap::decode(ctx, r)?),
            Op::FindRoots => {
                let n = read_u64(r)?;
                let mut roots = Roots::new();
                for _ in 0..n {
                    let link = ctx.read_string(r)?;
                    let target = StorePath::decode(ctx, r)?;
                    roots.entry(target).or_default().insert(link);
                }
                Self::Roots(roots)
            }
            Op::CollectGarbage => {
                let paths = BTreeSet::decode(ctx, r)?;
                let bytes_freed = read_u64(r)?;
                read_u64(r)?;
                Self::Gc(GcResults { paths, bytes_freed })
            }
            Op::QuerySubstitutablePathInfo => Self::SubstitutablePathInfo(if read_bool(r)? {
                Some(SubstitutablePathInfo::decode(ctx, r)?)
            } else {
                None
            }),
            Op::QuerySubstitutablePathInfos => {
                Self::SubstitutablePathInfos(BTreeMap::decode(ctx, r)?)
            }
            Op::QueryMissing => Self::Missing(MissingInfo {
                will_build: BTreeSet::decode(ctx, r)?,
                will_substitute: BTreeSet::decode(ctx, r)?,
                unknown: BTreeSet::decode(ctx, r)?,
                download_size: read_u64(r)?,
                nar_size: read_u64(r)?,
            }),
            Op::QueryRealisation => Self::Realisation(Option::decode(ctx, r)?),
            Op::BuildDerivation => Self::BuildResult(BuildResult::decode(ctx, r)?),
            Op::BuildPathsWithResults => Self::KeyedBuildResults(Vec::decode(ctx, r)?),
            Op::CasMissing
            | Op::CasPushPack
            | Op::CasAdoptPaths
            | Op::CasManifests
            | Op::CasFetch
            | Op::InventorySince
            | Op::CasPushStream
            | Op::CasFetchStream
            | Op::CasDeltas
            | Op::CasSync
            | Op::CasStage
            | Op::PeerHello
            | Op::Ping
            | Op::InventoryWatch
            | Op::PeerGrant
            | Op::PeerFetch
            | Op::LeaseRedeem
            | Op::LeaseStatus
            | Op::LeaseAdmin
            | Op::DialinJoin
            | Op::DialinAdmin
            | Op::TreesMissing
            | Op::TreesPush
            | Op::TreesAdd
            | Op::ReserveSlot
            | Op::ReserveCancel
            | Op::ReserveStatus
            | Op::ReserveBind => {
                let mut f = FramedReader::new(r, u32::MAX.into());
                Self::Framed(f.read_to_end_bounded(u64::MAX)?)
            }
            Op::HasSubstitutes
            | Op::QueryPathHash
            | Op::QueryReferences
            | Op::ExportPath
            | Op::QueryFailedPaths
            | Op::ClearFailedPaths
            | Op::ImportPaths => {
                return Err(WireError::NotSupported(format!(
                    "no response for operation {}",
                    op.name()
                )));
            }
        })
    }
}

/// `UnkeyedValidPathInfo` at worker protocol >= 1.16.
const UNKEYED_PATH_INFO: Shape = Shape::Tuple(&[
    Shape::Str,
    Shape::Str,
    shapes::STRS,
    Shape::U64,
    Shape::U64,
    Shape::U64,
    shapes::STRS,
    Shape::Str,
]);
/// [`UNKEYED_PATH_INFO`] with Determinate's provenance string.
const UNKEYED_PATH_INFO_PROV: Shape = Shape::Tuple(&[UNKEYED_PATH_INFO, Shape::Str]);
/// [`shapes::VALID_PATH_INFO_1_16`] with Determinate's provenance string.
pub(crate) const VALID_PATH_INFO_PROV: Shape =
    Shape::Tuple(&[shapes::VALID_PATH_INFO_1_16, Shape::Str]);
const SUBSTITUTABLE_PATH_INFO: Shape =
    Shape::Tuple(&[Shape::Str, shapes::STRS, Shape::U64, Shape::U64]);

/// The shape of an `UnkeyedValidPathInfo` at `v` (≥ 1.16).
fn unkeyed_path_info(v: &WorkerVersion) -> &'static Shape {
    if v.has_feature(FEATURE_PROVENANCE) {
        &UNKEYED_PATH_INFO_PROV
    } else {
        &UNKEYED_PATH_INFO
    }
}

/// `u64 tag` and, if the tag is 1, a value of `shape`.
async fn read_tagged<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    shape: &'static Shape,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> Result<()> {
    let tag = aio::read_u64(r).await?;
    out.extend_from_slice(&tag.to_le_bytes());
    if tag == 1 {
        aio::read_shaped(r, shape, limits, out).await?;
    }
    Ok(())
}

/// The raw bytes of a `BuildResult` (`worker-protocol.cc:301-404`).
async fn read_build_result_raw<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    v: &WorkerVersion,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> Result<()> {
    aio::read_shaped(r, &Shape::Tuple(&[Shape::U64, Shape::Str]), limits, out).await?;
    if v.at_least(1, 29) {
        aio::read_shaped(r, &Shape::Tuple(&[Shape::U64; 4]), limits, out).await?;
    }
    if v.at_least(1, 37) {
        read_tagged(r, &Shape::U64, limits, out).await?;
        read_tagged(r, &Shape::U64, limits, out).await?;
    }
    if v.has_feature(crate::version::FEATURE_REALISATION_WITH_PATH) {
        const OUTPUTS: Shape = Shape::Seq(&Shape::Tuple(&[Shape::Str, Shape::Str, shapes::STRS]));
        aio::read_shaped(r, &OUTPUTS, limits, out).await?;
    } else if v.at_least(1, 28) {
        aio::read_shaped(r, &shapes::STR_MAP, limits, out).await?;
    }
    Ok(())
}

async fn read_response_raw<R: AsyncRead + Unpin + ?Sized>(
    op: Op,
    ctx: &WireContext,
    r: &mut R,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> Result<()> {
    let v = worker_version(ctx)?;
    let shape: &'static Shape = match op {
        Op::SetOptions
        | Op::AddToStoreNar
        | Op::AddMultipleToStore
        | Op::RegisterDrvOutput
        | Op::NarFromPath => return Ok(()),
        Op::BuildPaths
        | Op::EnsurePath
        | Op::AddTempRoot
        | Op::AddIndirectRoot
        | Op::SyncWithGC
        | Op::OptimiseStore
        | Op::AddSignatures
        | Op::AddBuildLog
        | Op::AddTempRoots
        | Op::SubmitOutput
        | Op::IsValidPath
        | Op::VerifyStore => &Shape::U64,
        Op::AddToStoreScanning | Op::AddToStore
            if v.at_least(1, 25) && v.has_feature(FEATURE_PROVENANCE) =>
        {
            const S: Shape = Shape::Tuple(&[Shape::Str, UNKEYED_PATH_INFO_PROV]);
            &S
        }
        Op::AddToStoreScanning => {
            const S: Shape = Shape::Tuple(&[Shape::Str, UNKEYED_PATH_INFO]);
            &S
        }
        Op::AddToStore if v.at_least(1, 25) => {
            const S: Shape = Shape::Tuple(&[Shape::Str, UNKEYED_PATH_INFO]);
            &S
        }
        Op::AddTextToStore
        | Op::AddToStore
        | Op::QueryDeriver
        | Op::QueryPathFromHashPart
        | Op::AddPermRoot
        | Op::QueryActiveBuilds => &Shape::Str,
        Op::QueryReferrers
        | Op::QueryDerivationOutputs
        | Op::QueryAllValidPaths
        | Op::QueryValidPaths
        | Op::QuerySubstitutablePaths
        | Op::QueryValidDerivers
        | Op::QueryDerivationOutputNames => &shapes::STRS,
        Op::QueryPathInfo => return read_tagged(r, unkeyed_path_info(v), limits, out).await,
        Op::QueryPathInfos if v.has_feature(FEATURE_PROVENANCE) => {
            const S: Shape = Shape::Seq(&VALID_PATH_INFO_PROV);
            &S
        }
        Op::QueryPathInfos => {
            const S: Shape = Shape::Seq(&shapes::VALID_PATH_INFO_1_16);
            &S
        }
        Op::QueryDerivationOutputMap => &shapes::STR_MAP,
        Op::FindRoots => &shapes::STR_MAP,
        Op::CollectGarbage => {
            const S: Shape = Shape::Tuple(&[shapes::STRS, Shape::U64, Shape::U64]);
            &S
        }
        Op::QuerySubstitutablePathInfo => {
            return read_tagged(r, &SUBSTITUTABLE_PATH_INFO, limits, out).await;
        }
        Op::QuerySubstitutablePathInfos => {
            const S: Shape = Shape::Seq(&Shape::Tuple(&[
                Shape::Str,
                Shape::Str,
                shapes::STRS,
                Shape::U64,
                Shape::U64,
            ]));
            &S
        }
        Op::QueryMissing => {
            const S: Shape = Shape::Tuple(&[
                shapes::STRS,
                shapes::STRS,
                shapes::STRS,
                Shape::U64,
                Shape::U64,
            ]);
            &S
        }
        Op::QueryRealisation => {
            if v.has_feature(crate::version::FEATURE_REALISATION_WITH_PATH) {
                const S: Shape = Shape::Tuple(&[Shape::Str, shapes::STRS]);
                return read_tagged(r, &S, limits, out).await;
            }
            &Shape::Str
        }
        Op::BuildDerivation => return read_build_result_raw(r, v, limits, out).await,
        Op::BuildPathsWithResults => {
            let n = aio::read_u64(r).await?;
            out.extend_from_slice(&n.to_le_bytes());
            for _ in 0..n {
                aio::read_shaped(r, &Shape::Str, limits, out).await?;
                read_build_result_raw(r, v, limits, out).await?;
                if out.len() as u64 > limits.max_total {
                    return Err(WireError::ValueTooLarge {
                        len: out.len() as u64,
                        max: limits.max_total,
                    });
                }
            }
            return Ok(());
        }
        Op::CasMissing
        | Op::CasPushPack
        | Op::CasAdoptPaths
        | Op::CasManifests
        | Op::CasFetch
        | Op::InventorySince
        | Op::CasPushStream
        | Op::CasFetchStream
        | Op::CasDeltas
        | Op::CasSync
        | Op::CasStage
        | Op::PeerHello
        | Op::Ping
        | Op::InventoryWatch
        | Op::PeerGrant
        | Op::PeerFetch
        | Op::LeaseRedeem
        | Op::LeaseStatus
        | Op::LeaseAdmin
        | Op::DialinJoin
        | Op::DialinAdmin
        | Op::TreesMissing
        | Op::TreesPush
        | Op::TreesAdd
        | Op::ReserveSlot
        | Op::ReserveCancel
        | Op::ReserveStatus
        | Op::ReserveBind => return read_framed_raw(r, limits, out).await,
        Op::HasSubstitutes
        | Op::QueryPathHash
        | Op::QueryReferences
        | Op::ExportPath
        | Op::QueryFailedPaths
        | Op::ClearFailedPaths
        | Op::ImportPaths => {
            return Err(WireError::NotSupported(format!(
                "no response for operation {}",
                op.name()
            )));
        }
    };
    aio::read_shaped(r, shape, limits, out).await
}

/// A framed stream, copied verbatim (frames and terminator) to `out`, at
/// most `limits.max_total` bytes in all.
pub(crate) async fn read_framed_raw<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> Result<()> {
    loop {
        let n = aio::read_u64(r).await?;
        out.extend_from_slice(&n.to_le_bytes());
        if n == 0 {
            return Ok(());
        }
        let total = (out.len() as u64).saturating_add(n);
        if total > limits.max_total {
            return Err(WireError::ValueTooLarge {
                len: total,
                max: limits.max_total,
            });
        }
        let start = out.len();
        out.resize(start + n as usize, 0);
        tokio::io::AsyncReadExt::read_exact(r, &mut out[start..])
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => WireError::Truncated,
                _ => WireError::Io(e),
            })?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_table() {
        assert!(!op_info(Op::ImportPaths).served);
        assert!(!op_info(Op::SubmitOutput).served);
        assert!(op_info(Op::QueryPathInfos).served);
        assert_eq!(
            op_info(Op::AddPermRoot).trust,
            TrustRequirement::TrustedFatal
        );
        assert!(op_info(Op::QueryRealisation).decode_after_start_work);
        assert!(op_info(Op::NarFromPath).nar_after_last);
    }
}

//! The [`OpHandler`] trait: one async method per operation.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use ekabuild_core::{
    BuildResult, ContentAddress, DerivedPath, DrvOutput, KeyedBuildResult, Realisation, StoreDir,
    StorePath, UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};

use crate::codec::WireContext;
use crate::version::WorkerVersion;
use crate::worker::Op;

use super::logger::{Logger, OpError};
use super::ops::{
    AddBuildLogRequest, AddMultipleToStoreRequest, AddPermRootRequest, AddSignaturesRequest,
    AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest, AddToStoreScanningRequest,
    BuildDerivationRequest, BuildPathsRequest, ClientSettings, GcOptions, GcResults, MissingInfo,
    QueryValidPathsRequest, Roots, SubmitOutputRequest, SubstitutablePathInfo, VerifyStoreRequest,
};
use super::payload::{NarSink, Payload};

/// What an operation returns: its result, or an error sent to the client
/// as `STDERR_ERROR`.
pub type OpResult<T> = Result<T, OpError>;

/// Per-operation context handed to every [`OpHandler`] method.
#[derive(Debug, Clone)]
pub struct OpContext {
    /// Sends `STDERR_NEXT`, activities and results to the client.
    pub logger: Logger,
    /// Negotiated version and features.
    pub version: WorkerVersion,
    /// Negotiated version, features and store dir, for encoding values.
    pub wire: WireContext,
    /// Whether the client is trusted (`TrustedFlag`), for the checks left to
    /// the handler (see [`TrustRequirement::Handler`](super::TrustRequirement::Handler)).
    pub trusted: bool,
    /// The operation being served.
    pub op: Op,
    /// The client's trace context for this operation (Determinate's
    /// `open-telemetry`): the one sent after the opcode, else the
    /// session's; `None` without the feature.
    pub trace_parent: Option<crate::trace::TraceParent>,
}

impl OpContext {
    pub fn store_dir(&self) -> &StoreDir {
        &self.wire.store_dir
    }
}

macro_rules! unsupported {
    ($op:ident) => {
        async { Err(OpError::unsupported(Op::$op)) }
    };
}

/// The store side of a worker-protocol session: one method per operation
/// (`performOp`, `nix:src/libstore/daemon.cc:317-1133`).
///
/// [`serve_connection`](super::serve_connection) decodes each request,
/// applies the checks upstream makes in the daemon itself (trust, protocol
/// sanity), opens the stderr phase, calls the method, and frames its result:
/// `Ok` becomes `STDERR_LAST` plus the encoded response, `Err` a single
/// `STDERR_ERROR` after which the connection stays usable.
///
/// Every method has a default that fails with "operation X is not
/// supported by this store", except [`set_options`](Self::set_options)
/// and [`sync_with_gc`](Self::sync_with_gc), which succeed. One handler
/// serves one connection, so per-session state (temp roots, client
/// settings) can live in `self`.
///
/// Methods that take a [`Payload`] may read as much of it as they need;
/// the rest is skipped afterwards.
pub trait OpHandler: Send {
    /// `IsValidPath` (1).
    fn is_valid_path(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<bool>> + Send {
        let _ = (cx, path);
        unsupported!(IsValidPath)
    }

    /// `QueryReferrers` (6).
    fn query_referrers(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryReferrers)
    }

    /// `AddToStore` (7). The payload is the dump ([`AddToStoreRequest::dump`]).
    /// Before 1.25 only the returned path is sent to the client.
    fn add_to_store(
        &mut self,
        cx: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<ValidPathInfo>> + Send {
        let _ = (cx, req, payload);
        unsupported!(AddToStore)
    }

    /// `AddTextToStore` (8, obsolete).
    fn add_text_to_store(
        &mut self,
        cx: &OpContext,
        req: AddTextToStoreRequest,
    ) -> impl Future<Output = OpResult<StorePath>> + Send {
        let _ = (cx, req);
        unsupported!(AddTextToStore)
    }

    /// `BuildPaths` (9). Build failures are errors.
    fn build_paths(
        &mut self,
        cx: &OpContext,
        req: BuildPathsRequest,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req);
        unsupported!(BuildPaths)
    }

    /// `EnsurePath` (10).
    fn ensure_path(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, path);
        unsupported!(EnsurePath)
    }

    /// `AddTempRoot` (11).
    fn add_temp_root(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, path);
        unsupported!(AddTempRoot)
    }

    /// `AddIndirectRoot` (12). Upstream applies `absPath` first.
    fn add_indirect_root(
        &mut self,
        cx: &OpContext,
        path: String,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, path);
        unsupported!(AddIndirectRoot)
    }

    /// `SyncWithGC` (13, obsolete no-op).
    fn sync_with_gc(&mut self, cx: &OpContext) -> impl Future<Output = OpResult<()>> + Send {
        let _ = cx;
        async { Ok(()) }
    }

    /// `FindRoots` (14). Censor runtime and temp roots for untrusted
    /// clients (`findRoots(!trusted)`).
    fn find_roots(&mut self, cx: &OpContext) -> impl Future<Output = OpResult<Roots>> + Send {
        let _ = cx;
        unsupported!(FindRoots)
    }

    /// `QueryDeriver` (18, obsolete).
    fn query_deriver(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<Option<StorePath>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryDeriver)
    }

    /// `SetOptions` (19). The override map is raw; applying the
    /// trusted/untrusted rules (`daemon.cc:222-315`) is the handler's job.
    /// On success the logger's verbosity becomes the client's (unless
    /// disabled in the [`ServerConfig`](super::ServerConfig)).
    fn set_options(
        &mut self,
        cx: &OpContext,
        settings: ClientSettings,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, settings);
        async { Ok(()) }
    }

    /// `CollectGarbage` (20). `ignore_liveness` has already been refused.
    fn collect_garbage(
        &mut self,
        cx: &OpContext,
        options: GcOptions,
    ) -> impl Future<Output = OpResult<GcResults>> + Send {
        let _ = (cx, options);
        unsupported!(CollectGarbage)
    }

    /// `QuerySubstitutablePathInfo` (21, legacy).
    fn query_substitutable_path_info(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<Option<SubstitutablePathInfo>>> + Send {
        let _ = (cx, path);
        unsupported!(QuerySubstitutablePathInfo)
    }

    /// `QueryDerivationOutputs` (22, obsolete).
    fn query_derivation_outputs(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryDerivationOutputs)
    }

    /// `QueryAllValidPaths` (23).
    fn query_all_valid_paths(
        &mut self,
        cx: &OpContext,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = cx;
        unsupported!(QueryAllValidPaths)
    }

    /// `QueryPathInfo` (26): `None` for an invalid path (upstream catches
    /// `InvalidPath`, `daemon.cc:912-924`).
    fn query_path_info(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<Option<UnkeyedValidPathInfo>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryPathInfo)
    }

    /// `QueryDerivationOutputNames` (28, obsolete).
    fn query_derivation_output_names(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<BTreeSet<String>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryDerivationOutputNames)
    }

    /// `QueryPathFromHashPart` (29).
    fn query_path_from_hash_part(
        &mut self,
        cx: &OpContext,
        hash_part: String,
    ) -> impl Future<Output = OpResult<Option<StorePath>>> + Send {
        let _ = (cx, hash_part);
        unsupported!(QueryPathFromHashPart)
    }

    /// `QuerySubstitutablePathInfos` (30).
    fn query_substitutable_path_infos(
        &mut self,
        cx: &OpContext,
        paths: BTreeMap<StorePath, Option<ContentAddress>>,
    ) -> impl Future<Output = OpResult<BTreeMap<StorePath, SubstitutablePathInfo>>> + Send {
        let _ = (cx, paths);
        unsupported!(QuerySubstitutablePathInfos)
    }

    /// `QueryValidPaths` (31).
    fn query_valid_paths(
        &mut self,
        cx: &OpContext,
        req: QueryValidPathsRequest,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = (cx, req);
        unsupported!(QueryValidPaths)
    }

    /// `QuerySubstitutablePaths` (32).
    fn query_substitutable_paths(
        &mut self,
        cx: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = (cx, paths);
        unsupported!(QuerySubstitutablePaths)
    }

    /// `QueryValidDerivers` (33).
    fn query_valid_derivers(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<BTreeSet<StorePath>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryValidDerivers)
    }

    /// `OptimiseStore` (34).
    fn optimise_store(&mut self, cx: &OpContext) -> impl Future<Output = OpResult<()>> + Send {
        let _ = cx;
        unsupported!(OptimiseStore)
    }

    /// `VerifyStore` (35): whether errors were found. An untrusted
    /// `repair` has already been refused.
    fn verify_store(
        &mut self,
        cx: &OpContext,
        req: VerifyStoreRequest,
    ) -> impl Future<Output = OpResult<bool>> + Send {
        let _ = (cx, req);
        unsupported!(VerifyStore)
    }

    /// `BuildDerivation` (36). Untrusted clients may only build
    /// content-addressed derivations, whose `drv_path` upstream recomputes
    /// (`daemon.cc:686-703`); that check is the handler's.
    fn build_derivation(
        &mut self,
        cx: &OpContext,
        req: BuildDerivationRequest,
    ) -> impl Future<Output = OpResult<BuildResult>> + Send {
        let _ = (cx, req);
        unsupported!(BuildDerivation)
    }

    /// `AddSignatures` (37).
    fn add_signatures(
        &mut self,
        cx: &OpContext,
        req: AddSignaturesRequest,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req);
        unsupported!(AddSignatures)
    }

    /// `NarFromPath` (38): write the NAR to `sink`. Called after
    /// `STDERR_LAST` has been sent, so any error is fatal: it is sent twice
    /// and the connection closes (`daemon.cc:966-972`). Check validity
    /// before writing anything.
    fn nar_from_path(
        &mut self,
        cx: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, path, sink);
        unsupported!(NarFromPath)
    }

    /// `AddToStoreNar` (39). The payload is the NAR.
    fn add_to_store_nar(
        &mut self,
        cx: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req, payload);
        unsupported!(AddToStoreNar)
    }

    /// `QueryMissing` (40).
    fn query_missing(
        &mut self,
        cx: &OpContext,
        targets: Vec<DerivedPath>,
    ) -> impl Future<Output = OpResult<MissingInfo>> + Send {
        let _ = (cx, targets);
        unsupported!(QueryMissing)
    }

    /// `QueryDerivationOutputMap` (41).
    fn query_derivation_output_map(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> impl Future<Output = OpResult<BTreeMap<String, Option<StorePath>>>> + Send {
        let _ = (cx, path);
        unsupported!(QueryDerivationOutputMap)
    }

    /// `RegisterDrvOutput` (42). Signatures are always checked, trusted or
    /// not (`daemon.cc:1040-1046`).
    fn register_drv_output(
        &mut self,
        cx: &OpContext,
        realisation: Realisation,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, realisation);
        unsupported!(RegisterDrvOutput)
    }

    /// `QueryRealisation` (43).
    fn query_realisation(
        &mut self,
        cx: &OpContext,
        id: DrvOutput,
    ) -> impl Future<Output = OpResult<Option<UnkeyedRealisation>>> + Send {
        let _ = (cx, id);
        unsupported!(QueryRealisation)
    }

    /// `AddMultipleToStore` (44). Read the payload with
    /// [`AddMultipleToStoreReader`](super::AddMultipleToStoreReader).
    fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req, payload);
        unsupported!(AddMultipleToStore)
    }

    /// `AddBuildLog` (45). The payload is the log. Only called for trusted
    /// clients.
    fn add_build_log(
        &mut self,
        cx: &OpContext,
        req: AddBuildLogRequest,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req, payload);
        unsupported!(AddBuildLog)
    }

    /// `BuildPathsWithResults` (46).
    fn build_paths_with_results(
        &mut self,
        cx: &OpContext,
        req: BuildPathsRequest,
    ) -> impl Future<Output = OpResult<Vec<KeyedBuildResult>>> + Send {
        let _ = (cx, req);
        unsupported!(BuildPathsWithResults)
    }

    /// `AddPermRoot` (47): returns the canonical root path. Only called for
    /// trusted clients.
    fn add_perm_root(
        &mut self,
        cx: &OpContext,
        req: AddPermRootRequest,
    ) -> impl Future<Output = OpResult<String>> + Send {
        let _ = (cx, req);
        unsupported!(AddPermRoot)
    }

    /// `QueryActiveBuilds` (48, Determinate Nix): a JSON array of active
    /// builds. Only called for trusted clients that negotiated
    /// `queryActiveBuilds`.
    fn query_active_builds(
        &mut self,
        cx: &OpContext,
    ) -> impl Future<Output = OpResult<String>> + Send {
        let _ = cx;
        unsupported!(QueryActiveBuilds)
    }

    /// `AddTempRoots` (49).
    fn add_temp_roots(
        &mut self,
        cx: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, paths);
        unsupported!(AddTempRoots)
    }

    /// `QueryPathInfos` (50, Determinate Nix): infos of the valid paths
    /// among `paths`. Only called when `queryPathInfos` was negotiated.
    fn query_path_infos(
        &mut self,
        cx: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> impl Future<Output = OpResult<Vec<ValidPathInfo>>> + Send {
        let _ = (cx, paths);
        unsupported!(QueryPathInfos)
    }

    /// `SubmitOutput` (1000): only on `builder-rpc-v0` sockets
    /// ([`Recursion::Submitted`](super::Recursion::Submitted)).
    fn submit_output(
        &mut self,
        cx: &OpContext,
        req: SubmitOutputRequest,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, req);
        unsupported!(SubmitOutput)
    }

    /// `AddToStoreScanning` (1001): only on recursive sockets. The payload
    /// is the framed dump.
    fn add_to_store_scanning(
        &mut self,
        cx: &OpContext,
        req: AddToStoreScanningRequest,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<ValidPathInfo>> + Send {
        let _ = (cx, req, payload);
        unsupported!(AddToStoreScanning)
    }

    /// Authorise the operation `cx.op` for this client, after
    /// `startWork` and before anything else is decided about it (for
    /// ekabuildd's peer sessions, `docs/m6-design.md` §8.2):
    ///
    /// - `None` (the default): the usual trust rules only;
    /// - `Some(Ok(()))`: allowed; this also lifts the trusted-only rule of
    ///   ekabuild's private operations (and only that: every other rule
    ///   still sees an untrusted client);
    /// - `Some(Err(e))`: refused with `e`, a recoverable error (the
    ///   request's payload is consumed first).
    ///
    /// Not called for operations refused before `startWork` (unknown or
    /// unserved opcodes, `AddPermRoot` from an untrusted client).
    fn authorize(&mut self, cx: &OpContext) -> Option<Result<(), OpError>> {
        let _ = cx;
        None
    }

    /// An operation of ekabuild's private range (`ekabuild-cas-1`,
    /// [`crate::cas`]): `payload` is the framed request body; the result
    /// is the response body. Only called for clients that negotiated the
    /// feature and are trusted or were authorised
    /// ([`OpHandler::authorize`]).
    fn private_op(
        &mut self,
        cx: &OpContext,
        op: Op,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<Vec<u8>>> + Send {
        let _ = (cx, payload);
        async move { Err(OpError::unsupported(op)) }
    }

    /// A private operation whose response is a record stream sent after
    /// `STDERR_LAST` ([`crate::cas::streams_response`]): `body` is the
    /// request body, already checked ([`crate::cas::check_stream_request`]);
    /// write the entries to `out` (the caller finishes it). As with
    /// `NarFromPath`, an error here is fatal: report soft failures in the
    /// stream (absent objects).
    fn private_stream(
        &mut self,
        cx: &OpContext,
        op: Op,
        body: Vec<u8>,
        out: &mut crate::cas::StreamWriter<NarSink>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let _ = (cx, body, out);
        async move { Err(OpError::unsupported(op)) }
    }
}

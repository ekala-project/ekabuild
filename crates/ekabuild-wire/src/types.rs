//! Wire encodings of the core domain types.
//!
//! Each impl cites the upstream serialiser it mirrors. Protocol-dependent
//! types match on [`Protocol`]; asking for an encoding upstream doesn't have
//! (e.g. a `DrvOutput` without the `realisation-with-path-not-hash`
//! feature) is an error, never a silent fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use ekabuild_core::hash::HashAlgo;
use ekabuild_core::provenance;
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildOutcome, BuildResult, BuildStatus, BuildSuccess,
    BuildSuccessStatus, BuildTimings, ContentAddress, DerivedPath, DrvOutput, Hash,
    KeyedBuildResult, Realisation, Signature, SingleDerivedPath, StorePath, StorePathWithOutputs,
    UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo, hash::HashFormat,
};

use crate::codec::{Protocol, WireContext, WireDecode, WireEncode, WireOptional};
use crate::error::{Result, WireError};
use crate::primitives::{
    read_bool, read_bytes, read_i64, read_num_max, read_u8, read_u64, write_bool, write_i64,
    write_string, write_u64,
};
use crate::version::{FEATURE_PROVENANCE, FEATURE_REALISATION_WITH_PATH, VersionNumber};

// ---------------------------------------------------------------------------
// Common protocol (`nix:src/libstore/common-protocol.cc`)
// ---------------------------------------------------------------------------

fn read_store_path_str<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<String> {
    let max = ctx.max_store_path_len();
    String::from_utf8(read_bytes(r, max)?).map_err(|_| WireError::InvalidUtf8)
}

/// `CommonProto::Serialise<StorePath>`: the full path string, read with
/// `parseStorePathCanonical` and a length cap of `maxCanonicalStorePathLen`.
impl WireEncode for StorePath {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, &ctx.store_dir.display(self))
    }
}

impl WireDecode for StorePath {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let s = read_store_path_str(ctx, r)?;
        Ok(ctx.store_dir.parse_path(&s)?)
    }
}

/// `CommonProto::Serialise<std::optional<StorePath>>`: `""` for none.
impl WireOptional for StorePath {
    fn encode_opt<W: Write + ?Sized>(
        value: Option<&Self>,
        ctx: &WireContext,
        w: &mut W,
    ) -> Result<()> {
        match value {
            Some(p) => p.encode(ctx, w),
            None => write_string(w, ""),
        }
    }

    fn decode_opt<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Option<Self>> {
        let s = read_store_path_str(ctx, r)?;
        if s.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ctx.store_dir.parse_path(&s)?))
        }
    }
}

/// `CommonProto::Serialise<ContentAddress>`: `renderContentAddress`.
impl WireEncode for ContentAddress {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, &self.to_string())
    }
}

impl WireDecode for ContentAddress {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Ok(ContentAddress::parse(&ctx.read_string(r)?)?)
    }
}

/// `CommonProto::Serialise<std::optional<ContentAddress>>`: `""` for none.
impl WireOptional for ContentAddress {
    fn encode_opt<W: Write + ?Sized>(
        value: Option<&Self>,
        ctx: &WireContext,
        w: &mut W,
    ) -> Result<()> {
        match value {
            Some(ca) => ca.encode(ctx, w),
            None => write_string(w, ""),
        }
    }

    fn decode_opt<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Option<Self>> {
        Ok(ContentAddress::parse_opt(&ctx.read_string(r)?)?)
    }
}

/// `CommonProto::Serialise<Signature>`: `<key>:<base64>`.
impl WireEncode for Signature {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, &self.to_string())
    }
}

impl WireDecode for Signature {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Ok(Signature::parse(&ctx.read_string(r)?)?)
    }
}

/// Wire value of each status (`buildResultStatusTable`,
/// `common-protocol.cc`). `HashMismatch` is sent as `OutputRejected`.
const STATUS_TABLE: [BuildStatus; 15] = {
    use BuildFailureStatus as F;
    use BuildStatus::{Failure, Success};
    use BuildSuccessStatus as S;
    [
        Success(S::Built),
        Success(S::Substituted),
        Success(S::AlreadyValid),
        Failure(F::PermanentFailure),
        Failure(F::InputRejected),
        Failure(F::OutputRejected),
        Failure(F::TransientFailure),
        Failure(F::CachedFailure),
        Failure(F::TimedOut),
        Failure(F::MiscFailure),
        Failure(F::DependencyFailed),
        Failure(F::LogLimitExceeded),
        Failure(F::NotDeterministic),
        Success(S::ResolvesToAlreadyValid),
        Failure(F::NoSubstituters),
    ]
};

/// `CommonProto::Serialise<BuildResultStatus>`.
impl WireEncode for BuildStatus {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        let s = match self {
            BuildStatus::Failure(BuildFailureStatus::HashMismatch) => {
                BuildStatus::Failure(BuildFailureStatus::OutputRejected)
            }
            s => *s,
        };
        let idx = STATUS_TABLE
            .iter()
            .position(|x| *x == s)
            .ok_or_else(|| WireError::invalid("build status", format!("{s:?}")))?;
        write_u64(w, idx as u64)
    }
}

impl WireDecode for BuildStatus {
    fn decode<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Self> {
        let raw = read_u8(r)?;
        STATUS_TABLE
            .get(usize::from(raw))
            .copied()
            .ok_or(WireError::InvalidTag {
                what: "BuildResult status",
                value: raw.into(),
            })
    }
}

// ---------------------------------------------------------------------------
// Derived paths (`nix:src/libstore/worker-protocol.cc`)
// ---------------------------------------------------------------------------

fn worker_only<'a>(ctx: &'a WireContext, what: &str) -> Result<&'a crate::WorkerVersion> {
    ctx.worker_version().ok_or_else(|| ctx.unsupported(what))
}

/// `WorkerProto::Serialise<DerivedPath>`: from 1.30 the legacy string
/// (`drv!outs`, bare paths opaque); before, `StorePathWithOutputs`
/// (`path!o1,o2`, a bare `.drv` means all outputs).
impl WireEncode for DerivedPath {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let v = worker_only(ctx, "DerivedPath")?;
        let s = if v.at_least(1, 30) {
            self.render_legacy(&ctx.store_dir)
        } else {
            StorePathWithOutputs::try_from_derived_path(self)?.render(&ctx.store_dir)
        };
        write_string(w, &s)
    }
}

impl WireDecode for DerivedPath {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let v = worker_only(ctx, "DerivedPath")?;
        let s = ctx.read_string(r)?;
        if v.at_least(1, 30) {
            Ok(DerivedPath::parse_legacy(&ctx.store_dir, &s)?)
        } else {
            Ok(StorePathWithOutputs::parse(&ctx.store_dir, &s)?.to_derived_path())
        }
    }
}

/// `WorkerProto::Serialise<SingleDerivedPath>` (ops 1000/1001): tag 0 +
/// store path, or tag 1 + inner path + output name. Nesting is limited to
/// [`ekabuild_core::derived_path::MAX_NESTING`].
impl WireEncode for SingleDerivedPath {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        worker_only(ctx, "SingleDerivedPath")?;
        // Iterative: collect outputs outermost-first, then emit tags.
        let mut outputs = Vec::new();
        let mut cur = self;
        while let SingleDerivedPath::Built { drv_path, output } = cur {
            outputs.push(output);
            cur = drv_path;
        }
        for _ in &outputs {
            write_u64(w, 1)?;
        }
        write_u64(w, 0)?;
        if let SingleDerivedPath::Opaque(p) = cur {
            p.encode(ctx, w)?;
        }
        for o in outputs.iter().rev() {
            write_string(w, o)?;
        }
        Ok(())
    }
}

impl WireDecode for SingleDerivedPath {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        worker_only(ctx, "SingleDerivedPath")?;
        let mut depth = 0usize;
        loop {
            match read_u8(r)? {
                0 => break,
                1 => {
                    depth += 1;
                    if depth > ekabuild_core::derived_path::MAX_NESTING {
                        return Err(ekabuild_core::derived_path::DerivedPathError::TooDeep.into());
                    }
                }
                n => {
                    return Err(WireError::InvalidTag {
                        what: "single derived path tag",
                        value: n.into(),
                    });
                }
            }
        }
        let mut p = SingleDerivedPath::Opaque(StorePath::decode(ctx, r)?);
        for _ in 0..depth {
            p = SingleDerivedPath::Built {
                drv_path: Box::new(p),
                output: ctx.read_string(r)?,
            };
        }
        Ok(p)
    }
}

// ---------------------------------------------------------------------------
// Realisations
// ---------------------------------------------------------------------------

/// Checks that realisations can be sent: worker needs the
/// `realisation-with-path-not-hash` feature, serve needs 2.8.
fn require_realisations(ctx: &WireContext, what: &str) -> Result<()> {
    match &ctx.protocol {
        Protocol::Worker(v) if v.has_feature(FEATURE_REALISATION_WITH_PATH) => Ok(()),
        Protocol::Worker(_) => Err(WireError::NotSupported(format!(
            "the daemon is missing the '{FEATURE_REALISATION_WITH_PATH}' protocol feature, \
             needed for {what}"
        ))),
        Protocol::Serve(v) if *v >= VersionNumber::new(2, 8) => Ok(()),
        _ => Err(ctx.unsupported(what)),
    }
}

/// `{Worker,Serve}Proto::Serialise<DrvOutput>`: drv path + output name.
impl WireEncode for DrvOutput {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        require_realisations(ctx, "DrvOutput")?;
        self.drv_path.encode(ctx, w)?;
        write_string(w, &self.output_name)
    }
}

impl WireDecode for DrvOutput {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        require_realisations(ctx, "DrvOutput")?;
        Ok(DrvOutput {
            drv_path: StorePath::decode(ctx, r)?,
            output_name: ctx.read_string(r)?,
        })
    }
}

/// `{Worker,Serve}Proto::Serialise<UnkeyedRealisation>`: out path + set of
/// signatures.
impl WireEncode for UnkeyedRealisation {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        require_realisations(ctx, "UnkeyedRealisation")?;
        self.out_path.encode(ctx, w)?;
        self.signatures.encode(ctx, w)
    }
}

impl WireDecode for UnkeyedRealisation {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        require_realisations(ctx, "UnkeyedRealisation")?;
        Ok(UnkeyedRealisation {
            out_path: StorePath::decode(ctx, r)?,
            signatures: BTreeSet::decode(ctx, r)?,
        })
    }
}

/// `WorkerProto::Serialise<std::optional<UnkeyedRealisation>>` (worker
/// only): tag 0 / 1 + value. Without the feature, upstream's reader
/// consumes one string and returns none; that hack is mirrored.
impl WireOptional for UnkeyedRealisation {
    fn encode_opt<W: Write + ?Sized>(
        value: Option<&Self>,
        ctx: &WireContext,
        w: &mut W,
    ) -> Result<()> {
        worker_only(ctx, "optional UnkeyedRealisation")?;
        match value {
            None => write_u64(w, 0),
            Some(v) => {
                write_u64(w, 1)?;
                v.encode(ctx, w)
            }
        }
    }

    fn decode_opt<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Option<Self>> {
        let v = worker_only(ctx, "optional UnkeyedRealisation")?;
        if !v.has_feature(FEATURE_REALISATION_WITH_PATH) {
            ctx.read_string(r)?;
            return Ok(None);
        }
        match read_u8(r)? {
            0 => Ok(None),
            1 => Ok(Some(UnkeyedRealisation::decode(ctx, r)?)),
            n => Err(WireError::InvalidTag {
                what: "optional build trace tag",
                value: n.into(),
            }),
        }
    }
}

/// `{Worker,Serve}Proto::Serialise<Realisation>`: `DrvOutput` then
/// `UnkeyedRealisation`.
impl WireEncode for Realisation {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        self.id.encode(ctx, w)?;
        self.value.encode(ctx, w)
    }
}

impl WireDecode for Realisation {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Ok(Realisation {
            id: DrvOutput::decode(ctx, r)?,
            value: UnkeyedRealisation::decode(ctx, r)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Build results (`worker-protocol.cc`, `serve-protocol.cc`)
// ---------------------------------------------------------------------------

/// The dummy key upstream uses for legacy `builtOutputs` maps:
/// `Hash::dummy` (SHA-256, all zero) in prefixed base16, `!`, output name.
fn legacy_output_id(output_name: &str) -> String {
    format!("sha256:{}!{output_name}", "0".repeat(64))
}

fn write_legacy_built_outputs<W: Write + ?Sized>(
    ctx: &WireContext,
    w: &mut W,
    outputs: &BTreeMap<String, UnkeyedRealisation>,
) -> Result<()> {
    let mut sm = BTreeMap::new();
    for (name, real) in outputs {
        let id = legacy_output_id(name);
        // `nlohmann::json::dump()` of `{"id": .., "outPath": ..}`: compact,
        // keys sorted. Built by hand so key order doesn't depend on
        // serde_json's `preserve_order` feature.
        let value = format!(
            "{{\"id\":{},\"outPath\":{}}}",
            serde_json::Value::from(id.as_str()),
            serde_json::Value::from(real.out_path.base_name())
        );
        sm.insert(id, value);
    }
    sm.encode(ctx, w)
}

fn read_legacy_built_outputs<R: Read + ?Sized>(
    ctx: &WireContext,
    r: &mut R,
) -> Result<BTreeMap<String, UnkeyedRealisation>> {
    let sm = BTreeMap::<String, String>::decode(ctx, r)?;
    let mut out = BTreeMap::new();
    for (id, json) in sm {
        let (_, name) = id.split_once('!').ok_or_else(|| {
            WireError::invalid("derivation output id", format!("missing '!' in {id}"))
        })?;
        let v: serde_json::Value = serde_json::from_str(&json)
            .map_err(|e| WireError::invalid("realisation JSON", e.to_string()))?;
        let out_path = v
            .as_object()
            .and_then(|o| o.get("outPath"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| WireError::invalid("realisation JSON", "missing string 'outPath'"))?;
        out.insert(
            name.to_owned(),
            UnkeyedRealisation::new(StorePath::from_base_name(out_path)?),
        );
    }
    Ok(out)
}

fn write_opt_micros<W: Write + ?Sized>(w: &mut W, v: Option<i64>) -> Result<()> {
    match v {
        None => write_u64(w, 0),
        Some(us) => {
            write_u64(w, 1)?;
            write_i64(w, us)
        }
    }
}

/// `WorkerProto::Serialise<std::optional<std::chrono::microseconds>>`.
fn read_opt_micros<R: Read + ?Sized>(r: &mut R) -> Result<Option<i64>> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => Ok(Some(read_i64(r)?)),
        n => Err(WireError::InvalidTag {
            what: "optional tag",
            value: n.into(),
        }),
    }
}

/// Version gates of the `BuildResult` encoding, per protocol.
struct BuildResultLayout {
    timings: bool,
    cpu: bool,
    structured_outputs: bool,
    legacy_outputs: bool,
}

fn build_result_layout(ctx: &WireContext) -> Result<BuildResultLayout> {
    match &ctx.protocol {
        Protocol::Worker(v) => {
            let structured = v.has_feature(FEATURE_REALISATION_WITH_PATH);
            Ok(BuildResultLayout {
                timings: v.at_least(1, 29),
                cpu: v.at_least(1, 37),
                structured_outputs: structured,
                legacy_outputs: !structured && v.at_least(1, 28),
            })
        }
        Protocol::Serve(v) => {
            let structured = *v >= VersionNumber::new(2, 8);
            Ok(BuildResultLayout {
                timings: *v >= VersionNumber::new(2, 3),
                cpu: false,
                structured_outputs: structured,
                legacy_outputs: !structured && *v >= VersionNumber::new(2, 6),
            })
        }
        Protocol::Common => Err(ctx.unsupported("BuildResult")),
    }
}

/// `{Worker,Serve}Proto::Serialise<BuildResult>`: status, error message;
/// timings (worker ≥ 1.29, serve ≥ 2.3); CPU times (worker ≥ 1.37);
/// `builtOutputs` as a map of output name to `UnkeyedRealisation` (worker
/// with `realisation-with-path-not-hash`, serve ≥ 2.8), or the legacy JSON
/// string map with a dummy hash key (worker ≥ 1.28, serve ≥ 2.6).
/// Failures send an empty map.
impl WireEncode for BuildResult {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let layout = build_result_layout(ctx)?;
        let empty = BTreeMap::new();
        let (msg, non_det, outputs) = match &self.outcome {
            BuildOutcome::Success(s) => ("", false, &s.built_outputs),
            BuildOutcome::Failure(f) => (f.msg.as_str(), f.is_non_deterministic, &empty),
        };
        self.status().encode(ctx, w)?;
        write_string(w, msg)?;
        let t = &self.timings;
        if layout.timings {
            write_u64(w, t.times_built.into())?;
            write_bool(w, non_det)?;
            write_i64(w, t.start_time)?;
            write_i64(w, t.stop_time)?;
        }
        if layout.cpu {
            write_opt_micros(w, t.cpu_user)?;
            write_opt_micros(w, t.cpu_system)?;
        }
        if layout.structured_outputs {
            outputs.encode(ctx, w)?;
        } else if layout.legacy_outputs {
            write_legacy_built_outputs(ctx, w, outputs)?;
        }
        Ok(())
    }
}

impl WireDecode for BuildResult {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let layout = build_result_layout(ctx)?;
        let status = BuildStatus::decode(ctx, r)?;
        // The tail of the builder's log: not necessarily UTF-8.
        let msg = ctx.read_text(r)?;
        let mut timings = BuildTimings::default();
        let mut non_det = false;
        if layout.timings {
            timings.times_built = read_num_max(r, u32::MAX.into(), "unsigned int")? as u32;
            non_det = read_bool(r)?;
            timings.start_time = read_i64(r)?;
            timings.stop_time = read_i64(r)?;
        }
        if layout.cpu {
            timings.cpu_user = read_opt_micros(r)?;
            timings.cpu_system = read_opt_micros(r)?;
        }
        let built_outputs = if layout.structured_outputs {
            BTreeMap::decode(ctx, r)?
        } else if layout.legacy_outputs {
            read_legacy_built_outputs(ctx, r)?
        } else {
            BTreeMap::new()
        };
        let outcome = match status {
            BuildStatus::Success(status) => BuildOutcome::Success(BuildSuccess {
                status,
                built_outputs,
            }),
            BuildStatus::Failure(status) => BuildOutcome::Failure(BuildFailure {
                status,
                msg,
                is_non_deterministic: non_det,
            }),
        };
        Ok(BuildResult { outcome, timings })
    }
}

/// `WorkerProto::Serialise<KeyedBuildResult>`: `DerivedPath` then
/// `BuildResult`.
impl WireEncode for KeyedBuildResult {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        worker_only(ctx, "KeyedBuildResult")?;
        self.path.encode(ctx, w)?;
        self.result.encode(ctx, w)
    }
}

impl WireDecode for KeyedBuildResult {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        worker_only(ctx, "KeyedBuildResult")?;
        Ok(KeyedBuildResult {
            path: DerivedPath::decode(ctx, r)?,
            result: BuildResult::decode(ctx, r)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Path info (`worker-protocol.cc`, `serve-protocol.cc`)
// ---------------------------------------------------------------------------

/// Worker: `deriver, narHash (base16, no prefix), references,
/// registrationTime, narSize`, and from 1.16 `ultimate, sigs, ca`.
///
/// Serve: `deriver, references, downloadSize (= narSize), narSize`, and
/// from 2.4 `narHash (nix32, prefixed), ca, sigs`. Fields the serve
/// protocol doesn't carry decode as defaults (NAR hash: `Hash::dummy`).
impl WireEncode for UnkeyedValidPathInfo {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        match &ctx.protocol {
            Protocol::Worker(v) => {
                self.deriver.encode(ctx, w)?;
                write_string(w, &self.nar_hash.to_string_as(HashFormat::Base16, false))?;
                self.references.encode(ctx, w)?;
                write_i64(w, self.registration_time)?;
                write_u64(w, self.nar_size)?;
                if v.at_least(1, 16) {
                    write_bool(w, self.ultimate)?;
                    self.sigs.encode(ctx, w)?;
                    self.ca.encode(ctx, w)?;
                }
                if v.has_feature(FEATURE_PROVENANCE) {
                    write_string(w, provenance::to_wire(self.provenance.as_deref()))?;
                }
                Ok(())
            }
            Protocol::Serve(v) => {
                self.deriver.encode(ctx, w)?;
                self.references.encode(ctx, w)?;
                write_u64(w, self.nar_size)?;
                write_u64(w, self.nar_size)?;
                if *v >= VersionNumber::new(2, 4) {
                    write_string(w, &self.nar_hash.to_string_as(HashFormat::Nix32, true))?;
                    self.ca.encode(ctx, w)?;
                    self.sigs.encode(ctx, w)?;
                }
                Ok(())
            }
            Protocol::Common => Err(ctx.unsupported("UnkeyedValidPathInfo")),
        }
    }
}

impl WireDecode for UnkeyedValidPathInfo {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        match &ctx.protocol {
            Protocol::Worker(v) => {
                let deriver = Option::<StorePath>::decode(ctx, r)?;
                let nar_hash = Hash::parse_any(&ctx.read_string(r)?, Some(HashAlgo::Sha256))?;
                let mut info = UnkeyedValidPathInfo::new(nar_hash);
                info.deriver = deriver;
                info.references = BTreeSet::decode(ctx, r)?;
                info.registration_time = read_i64(r)?;
                info.nar_size = read_u64(r)?;
                if v.at_least(1, 16) {
                    info.ultimate = read_bool(r)?;
                    info.sigs = BTreeSet::decode(ctx, r)?;
                    info.ca = Option::<ContentAddress>::decode(ctx, r)?;
                }
                if v.has_feature(FEATURE_PROVENANCE) {
                    info.provenance = read_provenance(ctx, r)?;
                }
                Ok(info)
            }
            Protocol::Serve(v) => {
                let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
                info.deriver = Option::<StorePath>::decode(ctx, r)?;
                info.references = BTreeSet::decode(ctx, r)?;
                read_i64(r)?; // download size, unused
                info.nar_size = read_i64(r)? as u64;
                if *v >= VersionNumber::new(2, 4) {
                    let s = ctx.read_string(r)?;
                    if !s.is_empty() {
                        info.nar_hash = Hash::parse_any_prefixed(&s)?;
                    }
                    info.ca = Option::<ContentAddress>::decode(ctx, r)?;
                    info.sigs = BTreeSet::decode(ctx, r)?;
                }
                Ok(info)
            }
            Protocol::Common => Err(ctx.unsupported("UnkeyedValidPathInfo")),
        }
    }
}

/// The provenance string of a path info (with the `provenance` feature):
/// `""` is none, anything else must be JSON.
pub(crate) fn read_provenance<R: Read + ?Sized>(
    ctx: &WireContext,
    r: &mut R,
) -> Result<Option<String>> {
    let s = ctx.read_string(r)?;
    provenance::parse_wire(&s).map_err(|e| WireError::invalid("provenance", e.to_string()))
}

/// `WorkerProto::Serialise<ValidPathInfo>`: path then
/// `UnkeyedValidPathInfo`.
impl WireEncode for ValidPathInfo {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        worker_only(ctx, "ValidPathInfo")?;
        self.path.encode(ctx, w)?;
        self.info.encode(ctx, w)
    }
}

impl WireDecode for ValidPathInfo {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        worker_only(ctx, "ValidPathInfo")?;
        Ok(ValidPathInfo {
            path: StorePath::decode(ctx, r)?,
            info: UnkeyedValidPathInfo::decode(ctx, r)?,
        })
    }
}

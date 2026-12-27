//! What one backend did with one probe, and the comparison of two backends.

use std::collections::BTreeMap;

use ekabuild_core::build_result::{
    BuildFailureStatus, BuildOutcome, BuildStatus, BuildSuccessStatus, KeyedBuildResult,
};
use ekabuild_core::content_address::ContentAddress;
use ekabuild_core::hash::HashFormat;
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::StoreDir;
use serde::{Deserialize, Serialize};

/// The marker of ekabuildd's build stub (`ekabuildd/src/session.rs`
/// `BUILD_STUB`): a result carrying it means "builds unsupported", not a
/// divergence.
pub const UNSUPPORTED_MARKER: &str = "not implemented yet (M3)";

/// A probe's metadata from the corpus `manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeMeta {
    /// Compare NAR hashes and sizes of the outputs.
    pub deterministic: bool,
    /// The status the reference backend must report.
    pub expect: String,
    /// `SetOptions` overrides.
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    /// Compare the build log lines.
    #[serde(default)]
    pub compare_log: bool,
}

/// A store object's metadata, as compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathInfoRecord {
    /// SRI.
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: Vec<String>,
    pub ca: Option<String>,
    pub deriver: Option<String>,
    pub ultimate: bool,
    pub sigs: Vec<String>,
}

impl PathInfoRecord {
    pub fn new(info: &UnkeyedValidPathInfo) -> Self {
        Self {
            nar_hash: info.nar_hash.to_string_as(HashFormat::Sri, true),
            nar_size: info.nar_size,
            references: info.references.iter().map(|p| p.to_string()).collect(),
            ca: info.ca.as_ref().map(ContentAddress::to_string),
            deriver: info.deriver.as_ref().map(|p| p.to_string()),
            ultimate: info.ultimate,
            sigs: info.sigs.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// One built output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputRecord {
    /// Store path base name.
    pub path: String,
    pub signatures: Vec<String>,
    /// `QueryPathInfo` of the output; `None` if the daemon says invalid.
    pub info: Option<PathInfoRecord>,
}

/// One `KeyedBuildResult`, without the wall-clock fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultRecord {
    /// The derived path, rendered (`drv^*`).
    pub path: String,
    /// Upstream's status name (`Built`, `PermanentFailure`, …).
    pub status: String,
    pub error_msg: Option<String>,
    pub is_non_deterministic: bool,
    pub times_built: u32,
    /// `startTime <= stopTime` (when both are set).
    pub times_ordered: bool,
    /// Whether CPU times were reported (values are not compared).
    pub has_cpu_times: bool,
    pub outputs: BTreeMap<String, OutputRecord>,
}

impl ResultRecord {
    /// From a wire result; output infos are filled in later.
    pub fn new(r: &KeyedBuildResult, store_dir: &StoreDir) -> Self {
        let t = &r.result.timings;
        let mut rec = Self {
            path: r.path.render_with(store_dir),
            status: status_name(r.result.status()).to_owned(),
            error_msg: None,
            is_non_deterministic: false,
            times_built: t.times_built,
            times_ordered: t.start_time <= t.stop_time,
            has_cpu_times: t.cpu_user.is_some() || t.cpu_system.is_some(),
            outputs: BTreeMap::new(),
        };
        match &r.result.outcome {
            BuildOutcome::Success(s) => {
                for (name, real) in &s.built_outputs {
                    rec.outputs.insert(
                        name.clone(),
                        OutputRecord {
                            path: real.out_path.to_string(),
                            signatures: real.signatures.iter().map(|s| s.to_string()).collect(),
                            info: None,
                        },
                    );
                }
            }
            BuildOutcome::Failure(f) => {
                rec.error_msg = Some(f.msg.clone());
                rec.is_non_deterministic = f.is_non_deterministic;
            }
        }
        rec
    }
}

/// Everything one backend reported for one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRecord {
    /// The `.drv` path (full).
    pub drv_path: String,
    /// The operation's `STDERR_ERROR`, if it failed as a whole.
    pub op_error: Option<String>,
    pub results: Vec<ResultRecord>,
    /// `resBuildLogLine`s.
    pub build_log: Vec<String>,
}

impl ProbeRecord {
    /// The backend does not build yet (ekabuildd's M3 stub).
    pub fn is_unsupported(&self) -> bool {
        self.op_error
            .as_deref()
            .is_some_and(|e| e.contains(UNSUPPORTED_MARKER))
            || self.results.iter().any(|r| {
                r.error_msg
                    .as_deref()
                    .is_some_and(|e| e.contains(UNSUPPORTED_MARKER))
            })
    }

    /// The single result's status, or `error` / `none`.
    pub fn status(&self) -> &str {
        if self.op_error.is_some() {
            return "error";
        }
        match self.results.as_slice() {
            [r] => &r.status,
            [] => "none",
            _ => "multiple",
        }
    }
}

/// How a probe compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "verdict")]
pub enum Verdict {
    /// Identical in every compared field.
    Same,
    /// The candidate does not build yet.
    Unsupported,
    /// Differences, one line each.
    Different { differences: Vec<String> },
}

/// Compares two backends' records of one probe.
///
/// Compared: the operation error; per result the status, message,
/// `isNonDeterministic`, `timesBuilt`, the presence of CPU times, the
/// output names, paths and signatures, and of each output's info the
/// references, CA, deriver and `ultimate` flag, plus the NAR hash and size
/// when `meta.deterministic`; the build log when `meta.compareLog`. Never
/// compared: start/stop/CPU time values, registration times.
pub fn compare(meta: &ProbeMeta, reference: &ProbeRecord, candidate: &ProbeRecord) -> Verdict {
    compare_with(meta, reference, candidate, false)
}

/// The client settings a remote build honours: upstream's build options
/// for a remote builder are `maxSilentTime`, `buildTimeout`, `maxLogSize`
/// and `keepFailed` (`nix:src/libstore/legacy-ssh-store.cc`
/// `buildSettings`; `ssh-ng://` forwards overrides with `SetOptions`, but
/// a builder that does not trust the orchestrator ignores restricted ones,
/// as ekabuildd peers do, `docs/m6-design.md` §8.2). The rest, such as
/// `sandbox-build-dir`, are the builder's own.
pub const REMOTE_SETTINGS: &[&str] = &[
    "timeout",
    "max-silent-time",
    "max-build-log-size",
    "keep-failed",
];

/// The prefix upstream's build hook puts before a remote build's error
/// (`nix:src/build-remote/build-remote.cc`, "build of '%s' on '%s'
/// failed: %s"), removed from a `remote` candidate's message.
pub fn strip_remote_prefix(msg: &str) -> &str {
    let Some(rest) = msg.strip_prefix("build of '") else {
        return msg;
    };
    rest.split_once("' failed: ")
        .filter(|(head, _)| head.contains("' on '"))
        .map_or(msg, |(_, tail)| tail)
}

/// Part of ekabuild-build's refusal of a peer's fixed-output build
/// without `pasta` (`local.rs`, `fod_pasta`).
const PASTA_REFUSAL: &str = "'fod-network = pasta' needs pasta (from passt)";

/// [`compare`], where `remote` says the candidate built every probe on
/// another machine and imported the outputs (the peer difftest,
/// `docs/m6-design.md` §9.3). Then, as for upstream's build hook:
/// - imported outputs are not `ultimate` and carry the builder's
///   signatures (`sigs`, `signatures`), which are not compared
///   ("signatures normalised");
/// - a failure's message is compared without the hook's
///   [`strip_remote_prefix`];
/// - a probe whose client settings a remote build does not see (anything
///   but [`REMOTE_SETTINGS`]: the builder uses its own, e.g.
///   `sandbox-build-dir`) is [`Verdict::Unsupported`];
/// - a fixed-output probe the peer refused because it cannot run `pasta`
///   (peers' FODs require it, concern 196; Nix's build sandbox has no
///   `/dev/net/tun`) is [`Verdict::Unsupported`]: upstream has no such
///   refusal to compare with.
pub fn compare_with(
    meta: &ProbeMeta,
    reference: &ProbeRecord,
    candidate: &ProbeRecord,
    remote: bool,
) -> Verdict {
    if remote
        && meta
            .settings
            .keys()
            .any(|k| !REMOTE_SETTINGS.contains(&k.as_str()))
    {
        return Verdict::Unsupported;
    }
    if candidate.is_unsupported() {
        return Verdict::Unsupported;
    }
    if remote
        && candidate.results.iter().any(|r| {
            r.error_msg
                .as_deref()
                .is_some_and(|e| e.contains(PASTA_REFUSAL))
        })
    {
        return Verdict::Unsupported;
    }
    let mut d = Vec::new();
    let mut field = |name: &str, a: &dyn std::fmt::Debug, b: &dyn std::fmt::Debug| {
        let (a, b) = (format!("{a:?}"), format!("{b:?}"));
        if a != b {
            d.push(format!("{name}: reference {a}, candidate {b}"));
        }
    };
    field("drvPath", &reference.drv_path, &candidate.drv_path);
    field("opError", &reference.op_error, &candidate.op_error);
    field(
        "result count",
        &reference.results.len(),
        &candidate.results.len(),
    );
    for (i, (a, b)) in reference.results.iter().zip(&candidate.results).enumerate() {
        let p = |f: &str| format!("results[{i}].{f}");
        field(&p("path"), &a.path, &b.path);
        field(&p("status"), &a.status, &b.status);
        let b_msg = if remote {
            b.error_msg.as_deref().map(strip_remote_prefix)
        } else {
            b.error_msg.as_deref()
        };
        field(&p("errorMsg"), &a.error_msg.as_deref(), &b_msg);
        field(
            &p("isNonDeterministic"),
            &a.is_non_deterministic,
            &b.is_non_deterministic,
        );
        field(&p("timesBuilt"), &a.times_built, &b.times_built);
        field(&p("timesOrdered"), &a.times_ordered, &b.times_ordered);
        field(&p("hasCpuTimes"), &a.has_cpu_times, &b.has_cpu_times);
        field(
            &p("outputs"),
            &a.outputs.keys().collect::<Vec<_>>(),
            &b.outputs.keys().collect::<Vec<_>>(),
        );
        for (name, oa) in &a.outputs {
            let Some(ob) = b.outputs.get(name) else {
                continue;
            };
            let p = |f: &str| format!("results[{i}].outputs.{name}.{f}");
            field(&p("path"), &oa.path, &ob.path);
            if !remote {
                field(&p("signatures"), &oa.signatures, &ob.signatures);
            }
            match (&oa.info, &ob.info) {
                (Some(ia), Some(ib)) => {
                    field(&p("references"), &ia.references, &ib.references);
                    field(&p("ca"), &ia.ca, &ib.ca);
                    field(&p("deriver"), &ia.deriver, &ib.deriver);
                    if !remote {
                        field(&p("ultimate"), &ia.ultimate, &ib.ultimate);
                        field(&p("sigs"), &ia.sigs, &ib.sigs);
                    }
                    if meta.deterministic {
                        field(&p("narHash"), &ia.nar_hash, &ib.nar_hash);
                        field(&p("narSize"), &ia.nar_size, &ib.nar_size);
                    }
                }
                (ia, ib) => field(&p("valid"), &ia.is_some(), &ib.is_some()),
            }
        }
    }
    if meta.compare_log {
        field("buildLog", &reference.build_log, &candidate.build_log);
    }
    if d.is_empty() {
        Verdict::Same
    } else {
        Verdict::Different { differences: d }
    }
}

/// Upstream's status names (`BuildResult::statusToString`).
pub fn status_name(s: BuildStatus) -> &'static str {
    use BuildFailureStatus as F;
    use BuildSuccessStatus as S;
    match s {
        BuildStatus::Success(S::Built) => "Built",
        BuildStatus::Success(S::Substituted) => "Substituted",
        BuildStatus::Success(S::AlreadyValid) => "AlreadyValid",
        BuildStatus::Success(S::ResolvesToAlreadyValid) => "ResolvesToAlreadyValid",
        BuildStatus::Failure(F::PermanentFailure) => "PermanentFailure",
        BuildStatus::Failure(F::InputRejected) => "InputRejected",
        BuildStatus::Failure(F::OutputRejected) => "OutputRejected",
        BuildStatus::Failure(F::TransientFailure) => "TransientFailure",
        BuildStatus::Failure(F::CachedFailure) => "CachedFailure",
        BuildStatus::Failure(F::TimedOut) => "TimedOut",
        BuildStatus::Failure(F::MiscFailure) => "MiscFailure",
        BuildStatus::Failure(F::DependencyFailed) => "DependencyFailed",
        BuildStatus::Failure(F::LogLimitExceeded) => "LogLimitExceeded",
        BuildStatus::Failure(F::NotDeterministic) => "NotDeterministic",
        BuildStatus::Failure(F::NoSubstituters) => "NoSubstituters",
        BuildStatus::Failure(F::HashMismatch) => "HashMismatch",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn meta(deterministic: bool) -> ProbeMeta {
        ProbeMeta {
            deterministic,
            expect: "Built".into(),
            settings: BTreeMap::new(),
            compare_log: false,
        }
    }

    fn record(nar_hash: &str, msg: Option<&str>) -> ProbeRecord {
        let info = PathInfoRecord {
            nar_hash: nar_hash.into(),
            nar_size: 120,
            references: vec![],
            ca: None,
            deriver: Some("x.drv".into()),
            ultimate: true,
            sigs: vec![],
        };
        let mut outputs = BTreeMap::new();
        outputs.insert(
            "out".to_owned(),
            OutputRecord {
                path: "aaaa-x".into(),
                signatures: vec![],
                info: Some(info),
            },
        );
        ProbeRecord {
            drv_path: "/s/x.drv".into(),
            op_error: None,
            results: vec![ResultRecord {
                path: "/s/x.drv^*".into(),
                status: if msg.is_some() {
                    "MiscFailure".into()
                } else {
                    "Built".into()
                },
                error_msg: msg.map(str::to_owned),
                is_non_deterministic: false,
                times_built: 1,
                times_ordered: true,
                has_cpu_times: true,
                outputs: if msg.is_some() {
                    BTreeMap::new()
                } else {
                    outputs
                },
            }],
            build_log: vec!["line".into()],
        }
    }

    #[test]
    fn remote_normalisation() {
        let m = meta(true);
        let a = record("sha256-a", Some("Cannot build 'x'."));
        let mut b = a.clone();
        b.results[0].error_msg =
            Some("build of '/s/x.drv' on 'ekabuild://ab12' failed: Cannot build 'x'.".into());
        assert!(matches!(compare(&m, &a, &b), Verdict::Different { .. }));
        assert_eq!(compare_with(&m, &a, &b, true), Verdict::Same);
        let a = record("sha256-a", None);
        let mut b = a.clone();
        let info = b.results[0]
            .outputs
            .get_mut("out")
            .unwrap()
            .info
            .as_mut()
            .unwrap();
        info.ultimate = false;
        info.sigs = vec!["peer-1:AAAA".into()];
        assert!(matches!(compare(&m, &a, &b), Verdict::Different { .. }));
        assert_eq!(compare_with(&m, &a, &b, true), Verdict::Same);
        // A builder-side setting the remote build cannot see.
        let mut m2 = meta(true);
        m2.settings.insert("sandbox-build-dir".into(), "/x".into());
        assert_eq!(compare_with(&m2, &a, &b, true), Verdict::Unsupported);
        // Only the hook's own prefix goes.
        assert_eq!(
            strip_remote_prefix("build of 'x' failed: y"),
            "build of 'x' failed: y"
        );
        assert_eq!(strip_remote_prefix("hash mismatch"), "hash mismatch");
    }

    #[test]
    fn same_and_different() {
        let a = record("sha256-A", None);
        assert_eq!(compare(&meta(true), &a, &a.clone()), Verdict::Same);
        let b = record("sha256-B", None);
        let Verdict::Different { differences } = compare(&meta(true), &a, &b) else {
            panic!("expected a difference");
        };
        assert_eq!(differences.len(), 1);
        assert!(differences[0].contains("narHash"));
        // Non-deterministic probes ignore the NAR hash.
        assert_eq!(compare(&meta(false), &a, &b), Verdict::Same);
    }

    #[test]
    fn unsupported() {
        let a = record("sha256-A", None);
        let b = record("", Some("building is not implemented yet (M3)"));
        assert!(b.is_unsupported());
        assert_eq!(compare(&meta(true), &a, &b), Verdict::Unsupported);
        let c = record("", Some("builder failed"));
        assert!(matches!(
            compare(&meta(true), &a, &c),
            Verdict::Different { .. }
        ));
    }

    #[test]
    fn manifest_parses() {
        let m: BTreeMap<String, ProbeMeta> = serde_json::from_str(
            r#"{"t":{"compareLog":true,"deterministic":false,"expect":"TimedOut","settings":{"timeout":"2"}}}"#,
        )
        .unwrap();
        assert_eq!(m["t"].settings["timeout"], "2");
        assert!(m["t"].compare_log);
    }
}

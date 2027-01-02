//! Builds (M3 WP7, `docs/m3-design.md` §3, §6): the daemon-wide
//! [`Scheduler`] with the [`LocalExecutor`], and the build operations of a
//! session: `BuildPaths`, `BuildPathsWithResults`, `BuildDerivation`,
//! `EnsurePath`, `QueryActiveBuilds`.
//!
//! Upstream: `Worker::buildPaths`/`buildPathsWithResults`/`buildDerivation`
//! (`nix:src/libstore/build/entry-points.cc`), the `BuildDerivation` trust
//! rules of `nix:src/libstore/daemon.cc:636-709`, and the activities a
//! `Worker` and its goals log (`actRealise`, `actBuilds`, `actCopyPaths`,
//! `actBuild` with `resBuildLogLine`/`resSetPhase`, `actBuildWaiting`,
//! `actPostBuildHook`/`resPostBuildLogLine`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_build::local::{
    BuildHost, BuiltinSettings, FodNetwork, JobSettings, LocalConfig, LocalExecutor, SandboxMode,
    SingleUid,
};
use ekabuild_build::log::{BuildLogParser, LogFileSettings, LogLine};
use ekabuild_build::register::Signer;
use ekabuild_build::sandbox::SandboxSupport;
use ekabuild_config::{DaemonSettings, LoadedMachines, MachinesCache};
use ekabuild_core::derivation::{
    BasicDerivation, Derivation, DerivationError, DerivationOutput, ExperimentalFeatures, Masker,
    StructuredAttrs,
};
use ekabuild_core::{
    BuildFailureStatus, BuildResult, DerivedPath, Realisation, StorePath, ValidPathInfo,
};
use ekabuild_sched::{
    BuildEvent, BuildMode, BuildRequest, JobContext, Priority, Remotes, RequestEvent,
    RequestOptions, SchedConfig, Scheduler, StoreResult, StoreView, SubstFailure, SubstOutcome,
    Substitute, SystemClock, Target, TokenPool,
};
use ekabuild_store::Store;
use ekabuild_subst::SecretKey;
use ekabuild_wire::daemon::{
    ActivityId, ActivityType, Field, Logger, OpContext, OpError, ResultType, Verbosity,
};
use ekabuild_wire::worker::BuildMode as WireMode;
use futures::future::BoxFuture;

use crate::add::{self, Dump, Roots};
use crate::keys;
use crate::log::{self, Captured};
use crate::remote::RemoteBuilders;
use crate::state::{Daemon, op_err};
use crate::subst::{SubstCx, subst_key};

/// The scheduler and the executors, created once per daemon.
pub(crate) struct Builds {
    pub(crate) scheduler: Scheduler,
    pub(crate) executor: LocalExecutor,
    /// The daemon's `builders`, re-read on change and on `SIGHUP`.
    pub(crate) machines: MachinesCache,
    /// Remote machines (M5 WP6).
    pub(crate) remotes: Arc<RemoteBuilders>,
}

impl Builds {
    /// The daemon's machines (`builders` as configured), re-read if a
    /// machines file changed.
    pub(crate) fn daemon_machines(&self, d: &Daemon) -> LoadedMachines {
        self.machines
            .get(&this_system(&d.settings), &d.settings.builders)
    }
}

/// `{thisSystem}`, the default systems of a machine (`-` or empty).
pub(crate) fn this_system(s: &DaemonSettings) -> BTreeSet<String> {
    BTreeSet::from([other(s, "system")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(native_system)])
}

impl std::fmt::Debug for Builds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builds").finish_non_exhaustive()
    }
}

/// `experimental-features` of `s`, as names.
/// The named fields of Determinate's build result (`logBuildResult`,
/// `det:src/libstore/build-result.cc`), sent with `STDERR_RESULT_STRINGLY`
/// on a build's `actBuild` as it ends: `nix.build.result`, the
/// `KeyedBuildResult` as JSON (`build_result_json`, the path being the
/// derivation with all outputs, as its `reportResult`), and on a failure
/// other than `NoSubstituters`, `error.type` (the status) and
/// `error.message` (the message without ANSI escapes, `filterANSIEscapes`).
pub(crate) fn build_result_metadata(
    drv: &StorePath,
    status: &Result<ekabuild_core::BuildSuccessStatus, BuildFailureStatus>,
    result: Option<&ekabuild_core::BuildResult>,
) -> Vec<(String, Field)> {
    let fallback;
    let result = match result {
        Some(r) => r,
        None => {
            fallback = match status {
                Ok(s) => ekabuild_core::BuildResult::success(*s),
                Err(f) => ekabuild_core::BuildResult::failure(*f, ""),
            };
            &fallback
        }
    };
    let mut out = vec![(
        "nix.build.result".to_owned(),
        Field::Json(build_result_json(drv, result).to_string()),
    )];
    if let ekabuild_core::BuildOutcome::Failure(f) = &result.outcome
        && f.status != BuildFailureStatus::NoSubstituters
    {
        out.push((
            "error.type".to_owned(),
            Field::String(format!("{:?}", f.status)),
        ));
        out.push((
            "error.message".to_owned(),
            Field::String(filter_ansi_escapes(&f.msg)),
        ));
    }
    out
}

/// Upstream's JSON of a `KeyedBuildResult` for derivation `drv` (all
/// outputs), as `adl_serializer<KeyedBuildResult>::to_json`
/// (`det:src/libstore/build-result.cc`): store paths as base names,
/// realisations as `{outPath, signatures}`, signatures as `{keyName, sig}`.
/// serde_json's objects sort their keys, as nlohmann's do.
fn build_result_json(drv: &StorePath, r: &ekabuild_core::BuildResult) -> serde_json::Value {
    use serde_json::{Value, json};
    let t = &r.timings;
    let mut o = serde_json::Map::new();
    o.insert("timesBuilt".into(), json!(t.times_built));
    o.insert("startTime".into(), json!(t.start_time));
    o.insert("stopTime".into(), json!(t.stop_time));
    if let Some(u) = t.cpu_user {
        o.insert("cpuUser".into(), json!(u));
    }
    if let Some(s) = t.cpu_system {
        o.insert("cpuSystem".into(), json!(s));
    }
    match &r.outcome {
        ekabuild_core::BuildOutcome::Success(s) => {
            o.insert("success".into(), json!(true));
            o.insert("status".into(), json!(format!("{:?}", s.status)));
            let outputs: serde_json::Map<String, Value> = s
                .built_outputs
                .iter()
                .map(|(name, real)| {
                    let sigs: Vec<Value> = real
                        .signatures
                        .iter()
                        .map(|sig| {
                            let text = sig.to_string();
                            let b64 = text.split_once(':').map_or("", |(_, b)| b).to_owned();
                            json!({ "keyName": sig.key_name, "sig": b64 })
                        })
                        .collect();
                    (
                        name.clone(),
                        json!({ "outPath": real.out_path.base_name(), "signatures": sigs }),
                    )
                })
                .collect();
            o.insert("builtOutputs".into(), Value::Object(outputs));
        }
        ekabuild_core::BuildOutcome::Failure(f) => {
            o.insert("success".into(), json!(false));
            o.insert("status".into(), json!(format!("{:?}", f.status)));
            o.insert("errorMsg".into(), json!(f.msg));
            o.insert("isNonDeterministic".into(), json!(f.is_non_deterministic));
        }
    }
    o.insert(
        "path".into(),
        json!({ "drvPath": drv.base_name(), "outputs": ["*"] }),
    );
    Value::Object(o)
}

/// `filterANSIEscapes(s, true)` (`nix:src/libutil/terminal.cc`, no width
/// limit): escape sequences (`eatEscape`) and `\r`/`\a` removed, tabs
/// expanded to the next multiple of 8 columns, counted over the whole
/// string as upstream. Upstream counts East Asian wide characters as two
/// columns; here every character is one (tab stops after them differ).
fn filter_ansi_escapes(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut w = 0usize;
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\x1b' => {
                i += 1;
                if i < c.len() && c[i] == '[' {
                    i += 1;
                    while i < c.len() && ('\x30'..='\x3f').contains(&c[i]) {
                        i += 1;
                    }
                    while i < c.len() && ('\x20'..='\x2f').contains(&c[i]) {
                        i += 1;
                    }
                    if i < c.len() && ('\x40'..='\x7e').contains(&c[i]) {
                        i += 1;
                    }
                } else if i < c.len() && c[i] == ']' {
                    i += 1;
                    while i < c.len() && c[i] != '\x1b' && c[i] != '\x07' {
                        i += 1;
                    }
                    if i < c.len() {
                        let v = c[i];
                        i += 1;
                        if i < c.len() && v == '\x1b' && c[i] == '\\' {
                            i += 1;
                        }
                    }
                }
            }
            '\t' => {
                loop {
                    w += 1;
                    out.push(' ');
                    if w.is_multiple_of(8) {
                        break;
                    }
                }
                i += 1;
            }
            '\r' | '\x07' => i += 1,
            ch => {
                w += 1;
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

pub(crate) fn xp_names(s: &DaemonSettings) -> BTreeSet<String> {
    s.other
        .get("experimental-features")
        .map(|v| v.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

pub(crate) fn xp_of(s: &DaemonSettings) -> ExperimentalFeatures {
    let names = xp_names(s);
    ExperimentalFeatures::from_names(names.iter().map(String::as_str))
}

fn other<'a>(s: &'a DaemonSettings, name: &str) -> Option<&'a str> {
    s.other.get(name).map(String::as_str)
}

fn other_bool(s: &DaemonSettings, name: &str, default: bool) -> bool {
    match other(s, name).map(str::trim) {
        Some("true") => true,
        Some("false") => false,
        _ => default,
    }
}

fn other_list(s: &DaemonSettings, name: &str) -> Option<BTreeSet<String>> {
    other(s, name).map(|v| v.split_whitespace().map(str::to_owned).collect())
}

/// `nix-system` of this build of ekabuild (`SYSTEM`).
pub(crate) fn native_system() -> String {
    ekabuild_config::host::native_system()
}

/// `filetransfer-retry-attempts` for builtins, stored under its canonical
/// name (`download-attempts` is its alias; default 5,
/// `nix:src/libstore/include/nix/store/filetransfer.hh` `tries`).
fn download_attempts(s: &DaemonSettings) -> u32 {
    other(s, "filetransfer-retry-attempts")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(5)
}

/// A helper binary: `$<env>`, else next to this executable, else `PATH`.
fn helper_binary(env: &str, name: &str) -> PathBuf {
    if let Some(p) = std::env::var_os(env).filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let p = dir.join(name);
        if p.exists() {
            return p;
        }
        // `cargo test`: the test binary is in `deps/`.
        if let Some(up) = dir.parent() {
            let p = up.join(name);
            if p.exists() {
                return p;
            }
        }
    }
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let p = std::path::Path::new(dir).join(name);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from(name)
}

/// `build-cpus`: default the number of CPUs this process may use.
fn build_cpus(s: &DaemonSettings) -> u32 {
    other(s, "build-cpus")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
                .unwrap_or(1)
        })
}

/// The daemon's signing keys (`secret-key-files`).
#[derive(Default)]
pub(crate) struct KeySigner {
    files: Vec<PathBuf>,
    store_dir: ekabuild_core::StoreDir,
}

impl KeySigner {
    pub(crate) fn load(s: &DaemonSettings, store_dir: ekabuild_core::StoreDir) -> Self {
        Self {
            files: s.secret_key_files.iter().map(PathBuf::from).collect(),
            store_dir,
        }
    }

    /// Warn (daemon log) about key files this daemon cannot use. Upstream
    /// has no such check; it is here because ekabuildd runs unprivileged
    /// (Decision 23), so a root-only key that `nix-daemon` could read now
    /// fails every build that registers outputs (concern 247).
    pub(crate) fn warn_unusable(&self) {
        for f in &self.files {
            let why = match std::fs::read_to_string(f) {
                Err(e) => strerror(&e),
                Ok(t) => match SecretKey::parse(t.trim()) {
                    Ok(_) => continue,
                    Err(e) => e.to_string(),
                },
            };
            tracing::warn!(
                "secret key file '{}' is unusable by this daemon ({why}); builds will fail \
                 to register outputs until 'secret-key-files' is fixed",
                f.display()
            );
        }
    }

    /// The keys, read now as upstream's `signPathInfo` does
    /// (`nix:src/libstore/store-api.cc`: `SecretKey(readFile(file))` for
    /// every file at every signature): an unreadable file is upstream's
    /// `SysError` `opening file "…": <strerror>`, a bad key an `Error`.
    fn keys(&self) -> Result<Vec<SecretKey>, String> {
        self.files
            .iter()
            .map(|f| {
                let shown = ekabuild_build::register::magenta(ekabuild_build::register::path_fmt(
                    f.display(),
                ));
                let text = std::fs::read_to_string(f)
                    .map_err(|e| format!("opening file {shown}: {}", strerror(&e)))?;
                SecretKey::parse(text.trim()).map_err(|e| format!("secret key file {shown}: {e}"))
            })
            .collect()
    }
}

/// The `strerror` text of an I/O error, without Rust's ` (os error N)`.
fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    match (e.raw_os_error(), s.rfind(" (os error ")) {
        (Some(_), Some(i)) => s[..i].to_owned(),
        _ => s,
    }
}

impl Signer for KeySigner {
    fn sign_path(&self, info: &mut ValidPathInfo) -> Result<(), String> {
        if self.files.is_empty() {
            return Ok(());
        }
        let fp = keys::fingerprint(&self.store_dir, info);
        for k in self.keys()? {
            info.info
                .sigs
                .insert(ekabuild_subst::signing::sign_detached(&k, fp.as_bytes()));
        }
        Ok(())
    }

    fn sign_realisation(&self, r: &mut Realisation) -> Result<(), String> {
        if self.files.is_empty() {
            return Ok(());
        }
        let fp = keys::realisation_fingerprint(&r.id, &r.value);
        for k in self.keys()? {
            r.value
                .signatures
                .insert(ekabuild_subst::signing::sign_detached(&k, fp.as_bytes()));
        }
        Ok(())
    }
}

/// The daemon as the executor's host.
struct Host {
    daemon: Arc<Daemon>,
    signer: KeySigner,
}

impl BuildHost for Host {
    fn store(&self) -> &Store {
        &self.daemon.store
    }

    fn signer(&self) -> &dyn Signer {
        &self.signer
    }
}

/// `NIX_CONFIG` for the post-build hook: the session's effective settings,
/// as upstream's `globalConfig.toKeyValue()`
/// (`nix:src/libstore/build/derivation-building-goal.cc`, `runPostBuildHook`).
pub(crate) fn hook_nix_config(s: &DaemonSettings) -> String {
    s.to_key_value()
}

/// `NIX_REMOTE` for hooks: this daemon's socket, unless the daemon's own
/// environment already points clients at a daemon.
fn hook_env(daemon: &Daemon) -> Vec<(String, String)> {
    let remote = daemon.paths.nix_remote.clone().unwrap_or_default();
    let direct = matches!(
        remote.split('?').next().unwrap_or(""),
        "" | "auto" | "local"
    ) || remote.starts_with('/');
    if direct {
        vec![(
            "NIX_REMOTE".to_owned(),
            format!("unix://{}", daemon.paths.daemon_socket.display()),
        )]
    } else {
        Vec::new()
    }
}

/// The startup kernel probe (§4.4): whether the namespace sandbox works
/// here, logged loudly when it does not (Decision 27).
fn probe_sandbox(
    helper: &std::path::Path,
    s: &DaemonSettings,
) -> (SandboxSupport, ekabuild_sandbox::probe::CgroupProbe) {
    let probe = ekabuild_sandbox::probe::KernelProbe::run(helper);
    let support = SandboxSupport::from_probe(&probe);
    let wanted = s.sandbox.as_str() != "false";
    if support.available {
        let fs_rules = other_bool(s, "sandbox-landlock-filesystem", false);
        tracing::info!(
            "namespace sandbox available (landlock: {}, cgroup delegation: {})",
            // Filesystem rules only with `sandbox-landlock-filesystem`
            // (concern 237).
            match (probe.landlock_abi, probe.landlock) {
                (Some(abi), _) if fs_rules && abi >= 6 => {
                    format!("ABI {abi}, filesystem rules and scope")
                }
                (Some(abi), _) if abi >= 6 => format!("ABI {abi}, scope"),
                (Some(abi), _) if fs_rules && abi >= 2 => {
                    format!("ABI {abi}, filesystem rules only")
                }
                (Some(abi), _) => format!("ABI {abi}, unused"),
                (None, Some(true)) => "active, no ABI".to_owned(),
                (None, Some(false)) => "inactive".to_owned(),
                (None, None) => "unknown".to_owned(),
            },
            probe.cgroup.delegated
        );
        for p in &support.problems {
            tracing::info!("sandbox: {p}");
        }
    } else {
        let fallback = other_bool(s, "sandbox-fallback", true);
        let what = if !wanted {
            "builds are unsandboxed anyway ('sandbox = false')"
        } else if fallback {
            "sandboxed builds will run WITHOUT a sandbox ('sandbox-fallback = true'); \
             set 'sandbox-fallback = false' to make them fail instead"
        } else {
            "sandboxed builds will fail ('sandbox-fallback = false')"
        };
        eprintln!(
            "warning: the namespace sandbox is NOT available on this host: {what}. Problems: {}{}",
            support.problems.join("; "),
            ekabuild_sandbox::probe::userns_hint()
        );
    }
    (support, probe.cgroup)
}

/// `fod-network` and `pasta-path` (Decision 27, M7b WP6): the `pasta` for
/// fixed-output builds, if found. Loud when `pasta` (the default since
/// 2026-12-26, or `fod-network = pasta`) cannot work here: unset, builds
/// share the host's network; set to `pasta`, each such build warns and
/// shares the host's network (or fails with `sandbox-fallback = false`);
/// peers' fixed-output builds are refused either way.
fn probe_pasta(s: &DaemonSettings, sandbox: bool) -> Option<PathBuf> {
    let mut pasta = ekabuild_sandbox::pasta::find(other(s, "pasta-path"));
    let wanted = other(s, "fod-network").map(str::trim);
    if pasta.is_some() && !ekabuild_sandbox::pasta::tun_available() {
        if wanted != Some("host") {
            eprintln!("warning: pasta was found, but /dev/net/tun is missing; it cannot run here");
        }
        pasta = None;
    }
    if let Some(v) = wanted
        && FodNetwork::parse(v).is_none()
    {
        eprintln!(
            "warning: invalid 'fod-network' value '{v}' (expected 'host' or 'pasta'); using the \
             default (pasta if found, else the host's network)"
        );
    }
    let host = wanted == Some("host");
    let explicit = wanted == Some("pasta");
    let at = || {
        other(s, "pasta-path")
            .map(|p| format!(" at '{}'", p.trim()))
            .unwrap_or_default()
    };
    match &pasta {
        Some(p) => tracing::info!("fod-network: pasta at {}", p.display()),
        None if explicit => eprintln!(
            "warning: 'fod-network = pasta', but pasta (from passt) was not found{}: fixed-output \
             builds will share the host's network ('sandbox-fallback = false': fail), and peers' \
             fixed-output builds are refused",
            at()
        ),
        None if host => {
            tracing::info!("fod-network: pasta not found; peers' fixed-output builds are refused")
        }
        None => eprintln!(
            "warning: pasta (from passt) was not found{}: fixed-output builds share the host's \
             network (the default 'fod-network' gives them their own, Decision 27), and peers' \
             fixed-output builds are refused. Install passt or set 'pasta-path', or set \
             'fod-network = host' to silence this warning",
            at()
        ),
    }
    if explicit && !sandbox {
        eprintln!(
            "warning: 'fod-network = pasta' needs the namespace sandbox, which is unavailable"
        );
    }
    pasta
}

/// Memory admission's view of the host (Decision 42 (e)): `MemAvailable`
/// from `/proc/meminfo`, and what the builds use from the builds root's
/// `memory.current` (with per-build cgroups).
#[derive(Debug)]
struct HostMemory {
    builds_root: Option<PathBuf>,
}

impl ekabuild_sched::MemoryProbe for HostMemory {
    fn available(&self) -> Option<u64> {
        let t = std::fs::read_to_string("/proc/meminfo").ok()?;
        meminfo_bytes(&t, "MemAvailable")
    }

    fn builds_using(&self) -> Option<u64> {
        let root = self.builds_root.as_ref()?;
        std::fs::read_to_string(root.join("memory.current"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }
}

/// A `/proc/meminfo` field (`<key>: <n> kB`) in bytes.
fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let v = l.strip_prefix(key)?.strip_prefix(':')?;
        let kb: u64 = v.trim().trim_end_matches("kB").trim().parse().ok()?;
        kb.checked_mul(1024)
    })
}

/// `build-memory-admission` and `build-memory-headroom` (Decision 42 (e),
/// `ekabuild_sched::pool` docs): the local pool's memory gate, or `None`
/// (the default: admission as before).
fn memory_gate(
    s: &DaemonSettings,
    cgroups: Option<&ekabuild_build::cgroup::CgroupRoot>,
) -> Option<ekabuild_sched::MemoryGate> {
    if !other_bool(s, "build-memory-admission", false) {
        return None;
    }
    let headroom =
        match other(s, "build-memory-headroom").map(ekabuild_build::cgroup::parse_memory_max) {
            None | Some(Ok(None)) => 0,
            Some(Ok(Some(n))) => n,
            Some(Err(_)) => {
                eprintln!(
                    "warning: invalid 'build-memory-headroom' '{}'; using 0",
                    other(s, "build-memory-headroom").unwrap_or_default()
                );
                0
            }
        };
    if cgroups.is_none() {
        eprintln!(
            "warning: 'build-memory-admission' learns each build's peak memory from its cgroup, \
             but builds run without cgroups ('use-cgroups'): builds without a recorded peak are \
             admitted as without it"
        );
    }
    Some(ekabuild_sched::MemoryGate {
        probe: Arc::new(HostMemory {
            builds_root: cgroups.map(|c| c.dir().to_owned()),
        }),
        headroom,
        recheck: ekabuild_sched::DEFAULT_MEMORY_RECHECK,
    })
}

/// Per-build cgroups (`use-cgroups`, design §4.4): the builds root, or
/// `None` (with one warning when they were asked for but are impossible
/// here, e.g. without systemd's `Delegate=yes`).
fn setup_cgroups(
    probe: &ekabuild_sandbox::probe::CgroupProbe,
    s: &DaemonSettings,
) -> Option<Arc<ekabuild_build::cgroup::CgroupRoot>> {
    let memory_max = other(s, "build-memory-max");
    if !other_bool(s, "use-cgroups", false) {
        if memory_max.is_some() {
            eprintln!("warning: 'build-memory-max' needs 'use-cgroups = true'; ignored");
        }
        return None;
    }
    let memory_max = match memory_max.map(ekabuild_build::cgroup::parse_memory_max) {
        None => None,
        Some(Ok(m)) => m,
        Some(Err(e)) => {
            eprintln!("warning: {e}; builds get no memory limit");
            None
        }
    };
    let own = match (&probe.path, probe.delegated) {
        (Some(p), true) => p,
        _ => {
            eprintln!(
                "warning: 'use-cgroups' is set, but builds run without cgroups: {}",
                probe
                    .detail
                    .as_deref()
                    .unwrap_or("this daemon's cgroup is not delegated")
            );
            return None;
        }
    };
    match ekabuild_build::cgroup::CgroupRoot::setup(own, memory_max) {
        Ok((root, warnings)) => {
            for w in warnings {
                eprintln!("warning: {w}");
            }
            tracing::info!("per-build cgroups in {}", root.dir().display());
            Some(Arc::new(root))
        }
        Err(e) => {
            eprintln!("warning: 'use-cgroups' is set, but builds run without cgroups: {e}");
            None
        }
    }
}

/// The build uid broker of `build-uid-broker` (M7a, `docs/m7-design.md`
/// §2.2). `inherited`: the anchor user namespace from systemd's fd store.
/// `hold`: may leave a holder of a new anchor for later daemons
/// (`build-userns-hold`). An error is fatal: `subuid` never falls back to
/// `single` silently. `state`: the ekabuild state dir, the last resort for
/// the slot locks ([`ekabuild_build::uids::lock_dir`]).
pub(crate) fn uid_broker(
    s: &DaemonSettings,
    inherited: Option<std::os::fd::OwnedFd>,
    hold: bool,
    state: &Path,
) -> Result<Arc<dyn ekabuild_build::local::UidBroker>, String> {
    use ekabuild_build::uids::{AnchorSource, NewUidMap, SubUidConfig};
    use ekabuild_sandbox::userns::{FD_NAME, IdRange};
    let b = &s.build_uids;
    match b.broker {
        ekabuild_config::UidBrokerKind::Single => {
            if inherited.is_some() {
                // Left over from `subuid`: systemd would keep it forever.
                let _ = ekabuild_sys::notify::notify_with_fds(
                    &ekabuild_sys::notify::fd_store_remove_message(FD_NAME),
                    &[],
                );
            }
            Ok(Arc::new(SingleUid))
        }
        ekabuild_config::UidBrokerKind::Subuid => {
            let range = |r: Option<(u32, u32)>| r.map(|(base, count)| IdRange { base, count });
            let mut cfg =
                SubUidConfig::new(helper_binary("EKABUILD_SANDBOX_HELPER", "ekabuild-sandbox"));
            cfg.uids = range(b.subuid_range);
            cfg.gids = range(b.subgid_range);
            cfg.slots = if b.slots == 0 {
                s.max_jobs.saturating_add(8)
            } else {
                b.slots
            };
            cfg.uid_range = other_list(s, "system-features")
                .unwrap_or_else(ekabuild_config::host::default_system_features)
                .contains("uid-range");
            cfg.socket = (!b.userns_socket.is_empty()).then(|| PathBuf::from(&b.userns_socket));
            cfg.spawn = b.userns_spawn;
            cfg.state_dir = Some(state.to_owned());
            cfg.hold = std::time::Duration::from_secs(if hold {
                b.userns_hold
                    .unwrap_or(ekabuild_config::BuildUidSettings::DEFAULT_USERNS_HOLD)
            } else {
                0
            });
            let broker = NewUidMap::open(&cfg, inherited)?;
            if broker.source() != &AnchorSource::Inherited
                && let Err(e) = broker.keep_in_fd_store()
            {
                eprintln!("warning: {e}");
            }
            let (uids, gids) = broker.ranges();
            let layout = broker.layout();
            if cfg.uid_range && layout.wide == 0 {
                eprintln!(
                    "warning: system-features lists 'uid-range', but the subordinate range \
                     {uids} has no room for a 65536-id slot after its first 65536 ids; \
                     'uid-range' builds will fail"
                );
            }
            tracing::info!(
                "per-build subuids: uids {uids}, gids {gids}, {} build slots ({} for uid-range), \
                 build user namespace from {:?}, slot locks in '{}'",
                layout.narrow,
                layout.wide,
                broker.source(),
                broker.lock_dir().display()
            );
            Ok(Arc::new(broker))
        }
    }
}

/// Create the scheduler and the executor of `daemon`.
pub(crate) fn init(daemon: &Arc<Daemon>) -> Builds {
    let s = &daemon.settings;
    let xp_names = xp_names(s);
    let xp = xp_of(s);
    let explicit_features = other_list(s, "system-features");
    let defaulted = explicit_features.is_none();
    let mut system_features =
        explicit_features.unwrap_or_else(ekabuild_config::host::default_system_features);
    if s.build_uids.broker == ekabuild_config::UidBrokerKind::Subuid {
        // M7a: a build slot's uid is not the daemon's and cannot have the
        // `kvm` group, so `/dev/kvm` must be usable by any uid.
        let usable = ekabuild_sandbox::probe::device_usable_by_any_uid(Path::new("/dev/kvm"));
        if system_features.contains("kvm") && usable != Some(true) {
            if defaulted {
                system_features.remove("kvm");
            }
            eprintln!(
                "warning: /dev/kvm is not readable and writable by every uid, so builds in \
                 per-build subuids (build-uid-broker = subuid) cannot use it{}; make it 0666 \
                 (the systemd default) to offer 'kvm'",
                if defaulted {
                    ": 'kvm' is not in the default system-features"
                } else {
                    ", although system-features lists 'kvm'"
                }
            );
        }
    } else if !defaulted && system_features.contains("uid-range") {
        eprintln!(
            "warning: system-features lists 'uid-range', but {}",
            ekabuild_build::uids::UID_RANGE_NEEDS_SUBUID
        );
    }
    // `Store::Config::getDefaultSystemFeatures` (`nix:src/libstore/store-api.cc:398-413`).
    if xp.ca_derivations {
        system_features.insert("ca-derivations".to_owned());
    }
    let recursive_nix = xp_names.contains("recursive-nix");
    if recursive_nix {
        system_features.insert(ekabuild_build::recursive::FEATURE_RECURSIVE_NIX.to_owned());
    }
    if xp.dynamic_derivations {
        system_features.insert(ekabuild_build::recursive::FEATURE_BUILDER_RPC_V0.to_owned());
    }
    let system = other(s, "system")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(native_system);
    let extra_platforms = other_list(s, "extra-platforms")
        .unwrap_or_else(ekabuild_config::host::default_extra_platforms);
    let helper = helper_binary("EKABUILD_SANDBOX_HELPER", "ekabuild-sandbox");
    let (sandbox_support, cgroup_probe) = probe_sandbox(&helper, s);
    let pasta = probe_pasta(s, sandbox_support.available);
    let config = LocalConfig {
        pasta,
        sandbox_support,
        builtins_host_paths: Vec::new(),
        cgroups: setup_cgroups(&cgroup_probe, s),
        store_dir: daemon.store_dir().clone(),
        real_store_dir: daemon.store_dir_path.clone(),
        default_build_dir: daemon.paths.state_dir.join("builds"),
        log: LogFileSettings {
            log_dir: daemon.paths.log_dir.clone(),
            keep_log: s.keep_build_log,
            compress: s.compress_build_log,
        },
        helper,
        builtins: helper_binary("EKABUILD_BUILTINS", "ekabuild-builtins"),
        system,
        extra_platforms,
        system_features,
        xp,
        configurable_impure_env: xp_names.contains("configurable-impure-env"),
        recursive_nix,
        // `external-builders` (Decision 42 (g)): daemon-wide, used only
        // with its experimental feature (checked per build, as upstream).
        external_builders: s.external_builders.clone(),
        external_builders_xp: xp_names.contains("external-builders"),
        ignored_acls: other_list(s, "ignored-acls")
            .unwrap_or_else(ekabuild_build::register::default_ignored_acls),
        hook_env: hook_env(daemon),
    };
    // Builds that become ready together are admitted in upstream's goal
    // order (e.g. the first of several targets with `-j1`).
    let pool =
        TokenPool::new(s.max_jobs, build_cpus(s)).with_settle(std::time::Duration::from_millis(50));
    pool.set_memory_gate(memory_gate(s, config.cgroups.as_deref()));
    let signer = KeySigner::load(s, daemon.store_dir().clone());
    signer.warn_unusable();
    let host = Arc::new(Host {
        daemon: Arc::clone(daemon),
        signer,
    });
    let uids = daemon
        .uid_broker
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(SingleUid));
    let executor = LocalExecutor::new(config, host, uids, pool);
    executor.set_recursive_daemon(Arc::new(crate::recursive::RecursiveServer::new(daemon)));
    let mut sc = SchedConfig::new(daemon.store_dir().clone());
    sc.xp = xp;
    sc.always_allow_substitutes = other_bool(s, "always-allow-substitutes", false);
    sc.nix_command = xp_names.contains("nix-command");
    // Each substitution holds a blocking thread (`DaemonSubst`) and needs
    // more blocking work to finish (narinfo cache, sink); unbounded, more
    // substitutions than tokio's blocking pool has threads deadlocked
    // (concern 263). Upstream runs at most `max-substitution-jobs`
    // substitution goals at once too (`nix:src/libstore/build/worker.cc`).
    sc.max_substitution_jobs = Some(s.max_substitution_jobs.max(1) as usize);
    let view = Arc::new(View {
        daemon: Arc::clone(daemon),
    });
    let remotes = RemoteBuilders::new(daemon, Arc::new(executor.clone()));
    let scheduler =
        Scheduler::with_executors(sc, view, Arc::clone(remotes.set()), Arc::new(SystemClock));
    let builds = Builds {
        scheduler,
        executor,
        machines: MachinesCache::new(),
        remotes,
    };
    // The daemon's machines, so placement sees them from the start.
    let loaded = builds.daemon_machines(daemon);
    builds.remotes.sync_daemon(&loaded);
    builds
}

// ---------------------------------------------------------------------
// The store as the scheduler sees it

struct View {
    daemon: Arc<Daemon>,
}

fn blocking<T: Send + 'static>(
    d: &Arc<Daemon>,
    f: impl FnOnce(&Daemon) -> Result<T, String> + Send + 'static,
) -> BoxFuture<'static, StoreResult<T>> {
    let d = Arc::clone(d);
    Box::pin(async move {
        tokio::task::spawn_blocking(move || f(&d))
            .await
            .map_err(|e| format!("internal error: {e}"))?
    })
}

/// `Worker::pathContentsGood`: valid, present in the store dir and hashing
/// to its registered narHash. Blocking.
fn contents_good(d: &Daemon, p: &StorePath) -> Result<bool, String> {
    let Some(rec) = d.valid_record(p).map_err(|e| e.msg)? else {
        return Ok(false);
    };
    let fs = d.store_dir_path.join(p.base_name());
    Ok(match ekabuild_store::dump_digest(&fs) {
        Ok(got) => got.hash == rec.info.info.nar_hash,
        Err(_) => false,
    })
}

/// `computeFSClosure` of a valid path over the registered references.
/// Blocking.
fn fs_closure(d: &Daemon, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![p.clone()];
    while let Some(q) = todo.pop() {
        if !seen.insert(q.clone()) {
            continue;
        }
        if let Some(rec) = d.valid_record(&q).map_err(|e| e.msg)? {
            todo.extend(
                rec.info
                    .info
                    .references
                    .into_iter()
                    .filter(|r| !seen.contains(r)),
            );
        }
    }
    Ok(seen)
}

/// `readDerivation` of a valid `.drv`, with every experimental feature
/// allowed in parsing (the client's are not known here; upstream parses
/// with the worker's settings, which include a trusted client's).
pub(crate) fn read_drv(d: &Daemon, drv_path: &StorePath) -> Result<Derivation, String> {
    ekabuild_build::local::read_derivation(
        d.store_dir(),
        &d.store_dir_path,
        drv_path,
        ExperimentalFeatures::ALL,
    )
}

impl StoreView for View {
    fn hold_root(&self, path: &StorePath) -> BoxFuture<'static, Option<ekabuild_sched::RootHold>> {
        // The daemon's registry, so a GC already running sees it (concern
        // 262; before, only a snapshot taken at the GC's start did).
        let hold = self.daemon.temp_roots.hold(path);
        Box::pin(async move {
            let hold = if hold.deleting() {
                tokio::task::spawn_blocking(move || {
                    hold.wait();
                    hold
                })
                .await
                .ok()?
            } else {
                hold
            };
            Some(Box::new(hold) as ekabuild_sched::RootHold)
        })
    }

    fn is_valid(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<bool>> {
        let p = path.clone();
        blocking(&self.daemon, move |d| d.is_valid(&p).map_err(|e| e.msg))
    }

    fn contents_good(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<bool>> {
        let p = path.clone();
        blocking(&self.daemon, move |d| contents_good(d, &p))
    }

    fn closure_to_repair(
        &self,
        drv_path: &StorePath,
        path: &StorePath,
        exclude: Vec<StorePath>,
    ) -> BoxFuture<'static, StoreResult<ekabuild_sched::store::ToRepair>> {
        let (drv_path, path) = (drv_path.clone(), path.clone());
        blocking(&self.daemon, move |d| {
            let exclude: BTreeSet<StorePath> = exclude.into_iter().collect();
            // The derivations of the input closure, by the outputs they
            // produce.
            let mut outputs_to_drv = BTreeMap::new();
            if d.is_valid(&drv_path).map_err(|e| e.msg)? {
                for i in fs_closure(d, &drv_path)? {
                    if i.is_derivation() {
                        let outs = crate::session::output_map(d, &i).map_err(|e| e.msg)?;
                        for o in outs.into_values().flatten() {
                            outputs_to_drv.insert(o, i.clone());
                        }
                    }
                }
            }
            let mut bad = Vec::new();
            for p in fs_closure(d, &path)? {
                if exclude.contains(&p) || contents_good(d, &p)? {
                    continue;
                }
                let drv = outputs_to_drv.get(&p).cloned();
                bad.push((p, drv));
            }
            Ok(bad)
        })
    }

    fn read_derivation(&self, drv_path: &StorePath) -> BoxFuture<'static, StoreResult<Derivation>> {
        let p = drv_path.clone();
        blocking(&self.daemon, move |d| {
            if !d.is_valid(&p).map_err(|e| e.msg)? {
                return Err(format!("path '{}' is not valid", d.print(&p)));
            }
            read_drv(d, &p)
        })
    }

    fn realisation(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> BoxFuture<'static, StoreResult<Option<StorePath>>> {
        let id = ekabuild_core::DrvOutput {
            drv_path: drv_path.clone(),
            output_name: output.to_owned(),
        };
        blocking(&self.daemon, move |d| {
            let r = d
                .store
                .db()
                .realisation(&id)
                .map_err(|e| e.to_string())?
                .map(|r| r.realisation.value.out_path);
            match r {
                Some(p) if d.is_valid(&p).map_err(|e| e.msg)? => Ok(Some(p)),
                Some(_) | None => Ok(None),
            }
        })
    }

    fn trace_entry(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> BoxFuture<'static, StoreResult<Option<StorePath>>> {
        let id = ekabuild_core::DrvOutput {
            drv_path: drv_path.clone(),
            output_name: output.to_owned(),
        };
        blocking(&self.daemon, move |d| {
            Ok(d.store
                .db()
                .realisation(&id)
                .map_err(|e| e.to_string())?
                .map(|r| r.realisation.value.out_path))
        })
    }

    fn register_trace_entry(
        &self,
        id: &ekabuild_core::DrvOutput,
        path: &StorePath,
    ) -> BoxFuture<'static, StoreResult<()>> {
        let r = Realisation {
            id: id.clone(),
            value: ekabuild_core::UnkeyedRealisation::new(path.clone()),
        };
        blocking(&self.daemon, move |d| {
            // An entry for another path stays (upstream throws here; the
            // output being valid is what matters to the caller).
            match d.store.db().realisation(&r.id).map_err(|e| e.to_string())? {
                Some(_) => Ok(()),
                None => d
                    .store
                    .db()
                    .register_realisation(r, BTreeSet::new(), ekabuild_db::Durability::Relaxed)
                    .map_err(|e| e.to_string()),
            }
        })
    }

    fn path_meta(
        &self,
        path: &StorePath,
    ) -> BoxFuture<'static, StoreResult<Option<ekabuild_sched::place::PathMeta>>> {
        let p = path.clone();
        blocking(&self.daemon, move |d| {
            Ok(d.valid_record(&p)
                .map_err(|e| e.msg)?
                .map(|r| ekabuild_sched::place::PathMeta {
                    nar_size: r.info.info.nar_size,
                    references: r.info.info.references,
                    samples: None,
                }))
        })
    }

    fn path_samples(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, StoreResult<ekabuild_sched::store::PathSamples>> {
        blocking(&self.daemon, move |d| {
            let got = d.store.path_samples(&paths).map_err(|e| e.to_string())?;
            Ok(got
                .into_iter()
                .map(|(p, ks)| {
                    let ks: Arc<[_]> = ks
                        .iter()
                        .map(|s| ekabuild_sched::place::ChunkSample {
                            key: *s.digest.as_bytes(),
                            stored_len: s.stored_len,
                        })
                        .collect();
                    (p, ks)
                })
                .collect())
        })
    }

    fn build_history(
        &self,
        key: ekabuild_sched::place::HistoryKey,
    ) -> BoxFuture<'static, StoreResult<ekabuild_sched::place::HistoryRows>> {
        blocking(&self.daemon, move |d| {
            let h = d
                .store
                .build_history(&key.drv, &key.family, &key.pname, &key.system)
                .map_err(|e| e.to_string())?;
            let runs = |v: Vec<(f64, String, u64)>| {
                v.into_iter()
                    .map(|(n, m, peak)| ekabuild_sched::place::PastRun::new(n, m).with_peak(peak))
                    .collect()
            };
            Ok(ekabuild_sched::place::HistoryRows {
                drv: runs(h.drv),
                family: runs(h.family),
                pname: runs(h.pname),
                sized: h.sized,
            })
        })
    }

    fn record_build(
        &self,
        r: ekabuild_sched::place::BuildRecord,
    ) -> BoxFuture<'static, StoreResult<()>> {
        blocking(&self.daemon, move |d| {
            d.store
                .record_build(&ekabuild_store::history::BuildRun {
                    drv: r.key.drv,
                    pname: r.key.pname,
                    family: r.key.family,
                    system: r.key.system,
                    machine: r.machine,
                    secs: r.secs,
                    norm: r.norm,
                    input_bytes: r.input_bytes,
                    speed: r.speed,
                    speed_samples: r.speed_samples,
                    peak_mem: r.peak_mem,
                })
                .map_err(|e| e.to_string())
        })
    }

    fn machine_speeds(&self) -> BoxFuture<'static, StoreResult<Vec<(String, f64, u32)>>> {
        blocking(&self.daemon, move |d| {
            Ok(d.store
                .machine_speeds()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|m| (m.machine, m.speed, m.samples))
                .collect())
        })
    }

    fn write_derivation(
        &self,
        drv: &BasicDerivation,
    ) -> BoxFuture<'static, StoreResult<StorePath>> {
        let drv = drv.clone();
        blocking(&self.daemon, move |d| write_derivation(d, &unresolved(drv)))
    }
}

/// A resolved derivation as a full one (no input derivations).
fn unresolved(drv: BasicDerivation) -> Derivation {
    ekabuild_core::derivation::resolution::unresolve(&drv)
}

/// `writeDerivation`: add the ATerm as a text path referencing its inputs.
pub(crate) fn write_derivation(d: &Daemon, drv: &Derivation) -> Result<StorePath, String> {
    let sd = d.store_dir();
    let path = drv.store_path(sd).map_err(|e| e.to_string())?;
    if d.is_valid(&path).map_err(|e| e.msg)? {
        return Ok(path);
    }
    let text = drv.to_aterm(sd).map_err(|e| e.to_string())?;
    let roots = d.temp_roots.session("write-derivation");
    let refs = drv.inputs.references();
    let size = text.len() as u64;
    let info = add::add_dump(
        d,
        &roots,
        &text[..],
        Dump::Flat(size),
        ekabuild_core::content_address::ContentAddressMethod::Text,
        ekabuild_core::HashAlgo::Sha256,
        &format!("{}.drv", drv.name),
        refs,
        crate::optimise::auto_optimise(&d.settings),
    )
    .map_err(|e| e.msg)?;
    Ok(info.path)
}

/// `checkInvariants` of a `.drv` being registered (`LocalStore::registerValidPaths`).
pub(crate) fn check_drv_invariants(
    d: &Daemon,
    path: &StorePath,
    text: &[u8],
    pending: &std::collections::HashMap<StorePath, Vec<u8>>,
) -> Result<std::collections::BTreeMap<String, StorePath>, OpError> {
    let sd = d.store_dir();
    let parse = |p: &StorePath, text: &[u8]| {
        let name = ekabuild_core::derivation::name_from_path(p).map_err(op_err)?;
        Derivation::parse_aterm(sd, text, name, ExperimentalFeatures::ALL)
            .map_err(|e| OpError::new(format!("error parsing derivation '{}': {e}", d.print(p))))
    };
    let drv = parse(path, text)?;
    // Input derivations added earlier in the same batch are not in the
    // store dir yet (`pending`, see `add::AddBatch`).
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        match pending.get(p) {
            Some(t) => parse(p, t).map_err(|e| DerivationError::Read(e.msg)),
            None => read_drv(d, p).map_err(DerivationError::Read),
        }
    };
    let masker = Masker {
        store_dir: sd,
        read: &read,
        cache: &d.masked_cache,
        xp: ExperimentalFeatures::ALL,
    };
    masker
        .check_invariants_at(&drv, path)
        .map_err(|e| OpError::new(e.to_string()))?;
    // Its hash as an input of later derivations (an evaluation adds them
    // inputs first), from the input hashes just computed: saves reading
    // and parsing it again from the store. A `.drv`'s path fixes its text,
    // so the entry is right even if this add fails.
    if let Ok(h) = masker.hash_input(&drv) {
        d.masked_cache.insert(path.clone(), h);
    }
    let mut outs = std::collections::BTreeMap::new();
    for (name, o) in &drv.outputs {
        if let Some(p) = o.path(sd, &drv.name, name).map_err(op_err)? {
            outs.insert(name.clone(), p);
        }
    }
    Ok(outs)
}

// ---------------------------------------------------------------------
// Substitution through the session's substituters

struct DaemonSubst {
    key: String,
    cx: SubstCx,
}

impl Substitute for DaemonSubst {
    fn key(&self) -> &str {
        &self.key
    }

    fn substitute(
        &self,
        path: &StorePath,
        repair: bool,
        ca: Option<&ekabuild_core::ContentAddress>,
    ) -> BoxFuture<'static, Result<SubstOutcome, SubstFailure>> {
        let cx = self.cx.clone();
        let p = path.clone();
        let ca = ca.cloned();
        Box::pin(async move {
            let r = tokio::task::spawn_blocking(move || {
                if repair {
                    cx.substitute_repair(&p, ca)
                } else {
                    cx.substitute_ca(&p, ca)
                }
            })
            .await
            .map_err(|e| SubstFailure {
                status: BuildFailureStatus::MiscFailure,
                msg: format!("internal error: {e}"),
            })?;
            match r {
                Ok(ekabuild_core::BuildSuccessStatus::AlreadyValid) => {
                    Ok(SubstOutcome::AlreadyValid)
                }
                Ok(_) => Ok(SubstOutcome::Substituted),
                Err((status, msg)) => Err(SubstFailure { status, msg }),
            }
        })
    }

    fn substitute_trace_entry(
        &self,
        id: &ekabuild_core::DrvOutput,
    ) -> BoxFuture<'static, Result<ekabuild_core::UnkeyedRealisation, SubstFailure>> {
        let cx = self.cx.clone();
        let id = id.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || cx.substitute_trace_entry(&id))
                .await
                .map_err(|e| SubstFailure {
                    status: BuildFailureStatus::MiscFailure,
                    msg: format!("internal error: {e}"),
                })?
                .map_err(|(status, msg)| SubstFailure { status, msg })
        })
    }

    fn query_meta(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, ekabuild_sched::place::PathMeta>, String>>
    {
        let cx = self.cx.clone();
        Box::pin(async move {
            let infos = tokio::task::spawn_blocking(move || cx.infos(paths))
                .await
                .map_err(|e| format!("internal error: {e}"))?
                .map_err(|e| e.msg)?;
            Ok(infos
                .into_iter()
                .map(|(p, i)| {
                    (
                        p,
                        ekabuild_sched::place::PathMeta {
                            nar_size: i.nar_size,
                            references: i.references,
                            samples: None,
                        },
                    )
                })
                .collect())
        })
    }
}

// ---------------------------------------------------------------------
// Requests

/// The settings of a session's build requests.
pub(crate) struct RequestCx<'a> {
    pub(crate) daemon: &'a Arc<Daemon>,
    pub(crate) roots: &'a Roots,
    pub(crate) settings: &'a Arc<DaemonSettings>,
    pub(crate) subst: SubstCx,
    /// The request comes from a running build (recursive Nix).
    pub(crate) nested: bool,
    /// The session serves a peer or lease (`crate::peer_auth`).
    pub(crate) peer: bool,
    /// The session's lease, if it serves one (CPU usage, M6b).
    pub(crate) lease: Option<Arc<crate::lease::Lent>>,
    /// The request's admission class ([`request_priority`]).
    pub(crate) priority: Priority,
}

/// The build operations [`request_priority`] tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuildOp {
    /// `BuildPaths` (9): what the evaluator's `realiseContext` sends for
    /// import-from-derivation (`nix:src/libexpr/primops.cc`, `buildPaths(…,
    /// bmNormal)`), and legacy `nix-build`.
    Paths,
    /// `BuildDerivation` (36).
    Derivation,
    /// `BuildPathsWithResults` (46): `nix build`, `nix flake check`
    /// (`nix:src/libcmd/installables.cc`); never evaluation-blocking here.
    PathsWithResults,
}

/// The admission class of a client build request: `Priority::Evaluation`
/// for one that is probably blocking an evaluation (import from
/// derivation), else `Priority::Interactive` (Decision 42 (d);
/// `research/eval-store-load.md` recommendation 10, `docs/m3-design.md`
/// §3.2). The worker protocol has no flag for it, so this is a heuristic,
/// and a conservative one. All of these must hold:
///
/// - the operation is `BuildPaths` or `BuildDerivation`. `nix build` sends
///   `BuildPathsWithResults` (protocol ≥ 1.34) and is left alone, so only
///   old clients, legacy `nix-build` and `nix develop` can be mistaken
///   for an evaluator;
/// - it names exactly one target, a derivation (`drv^outputs` or an
///   in-memory derivation): an evaluator blocks on one IFD site at a time,
///   and its context rarely holds more; a plain `nix-build` of several
///   attributes is not prioritised;
/// - the mode is `Normal` (`realiseContext` uses `bmNormal`; `--check`
///   and `--repair` are user actions);
/// - the session has done evaluation-style traffic **since its previous
///   build request** (or since it connected): an add (`AddToStore`,
///   `AddTextToStore`, `AddToStoreNar`: instantiating derivations) or a
///   validity query (`IsValidPath`, `QueryPathInfo`: `writeDerivation`'s
///   check of an existing `.drv` and `realiseContext`'s context check).
///   Requiring it again after every build keeps a session that did one
///   add from having every later build prioritised;
/// - the session is not a peer's or lease's (Decision 6: local clients
///   come first), and the request is not nested (recursive Nix is
///   admitted at once anyway).
///
/// The class applies to the request's whole closure (the IFD's inputs
/// block the evaluation too). It only orders the admission queue
/// (`ekabuild_sched::TokenPool`): classes come before the fair share
/// between requests, but a waiter is promoted one class per `aging`
/// interval (a minute), so queued interactive work waits at most that
/// long behind a stream of evaluation builds, and a request's `max-jobs`
/// cap still holds.
pub(crate) fn request_priority(
    op: BuildOp,
    targets: &[Target],
    mode: BuildMode,
    eval_traffic: bool,
    peer: bool,
) -> Priority {
    let one_drv = matches!(
        targets,
        [Target::Path(DerivedPath::Built { .. }) | Target::Derivation { .. }]
    );
    if op != BuildOp::PathsWithResults
        && one_drv
        && mode == BuildMode::Normal
        && eval_traffic
        && !peer
    {
        Priority::Evaluation
    } else {
        Priority::Interactive
    }
}

/// The remote executors of a request (`docs/m5-design.md` §1.1, D3): the
/// daemon's machines (re-synced if a machines file changed), unless a
/// trusted client replaced `builders` (an untrusted client's non-empty
/// value was already ignored with a warning by `apply_client_options`).
/// Returns warnings for the client: an invalid `builders` (nothing is
/// offloaded then; upstream's hook fails the build instead) and unusable
/// machines.
fn request_remotes(cx: &RequestCx<'_>) -> (Remotes, Vec<String>) {
    let s = cx.settings.as_ref();
    if build_hook_disabled(s) {
        return (crate::remote::scope(Some(BTreeSet::new())), Vec::new());
    }
    let builds = cx.daemon.builds();
    if s.builders == cx.daemon.settings.builders {
        let loaded = builds.daemon_machines(cx.daemon);
        let warnings = builds
            .remotes
            .sync_daemon(&loaded)
            .map(|e| format!("ignoring the invalid 'builders' setting: {e}"))
            .into_iter()
            .collect();
        return (Remotes::Daemon, warnings);
    }
    match ekabuild_config::parse_machines(&this_system(s), &s.builders) {
        Ok(ms) => {
            let (idx, warnings) = builds.remotes.client_set(&ms);
            (crate::remote::scope(Some(idx)), warnings)
        }
        Err(e) => (
            crate::remote::scope(Some(BTreeSet::new())),
            vec![format!("ignoring the invalid 'builders' setting: {e}")],
        ),
    }
}

/// An empty `build-hook` turns off offloading: upstream never starts the
/// hook then (`nix:src/libstore/build/derivation-building-goal.cc`
/// `tryBuildHook`). Its default (`nix __build-remote`) is the only hook
/// ekabuildd implements, so any other value still offloads.
fn build_hook_disabled(s: &DaemonSettings) -> bool {
    other(s, "build-hook").is_some_and(|v| v.split_whitespace().next().is_none())
}

fn job_settings(cx: &RequestCx<'_>) -> JobSettings {
    let s = cx.settings.as_ref();
    let roots = Arc::clone(cx.roots);
    let sandbox = match s.sandbox.as_str() {
        "false" => SandboxMode::Disabled,
        "relaxed" => SandboxMode::Relaxed,
        _ => SandboxMode::Enabled,
    };
    let impure_env = other(s, "impure-env")
        .map(|v| {
            v.split_whitespace()
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let diff_hook = other_bool(s, "run-diff-hook", false)
        .then(|| other(s, "diff-hook").map(PathBuf::from))
        .flatten()
        .filter(|p| !p.as_os_str().is_empty());
    let num = |name: &str| other(s, name).and_then(|v| v.trim().parse::<u64>().ok());
    let non_empty = |name: &str| {
        other(s, name)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    JobSettings {
        sandbox_paths: ekabuild_build::sandbox::parse_paths_in_chroot(
            other(s, "sandbox-paths").unwrap_or(""),
        ),
        allowed_impure_host_deps: other(s, "allowed-impure-host-deps")
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        sandbox_build_dir: non_empty("sandbox-build-dir").map(PathBuf::from),
        sandbox_dev_shm_size: non_empty("sandbox-dev-shm-size"),
        pre_build_hook: non_empty("pre-build-hook").unwrap_or_default(),
        cores: s.cores,
        keep_failed: s.keep_failed,
        build_dir: other(s, "build-dir")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        sandbox,
        // Never for peers and leases (`docs/m6-design.md` §8.4).
        sandbox_fallback: !cx.peer && other_bool(s, "sandbox-fallback", true),
        post_build_hook: s.post_build_hook.trim().to_owned(),
        diff_hook,
        impure_env,
        filter_syscalls: other_bool(s, "filter-syscalls", true),
        allow_new_privileges: other_bool(s, "allow-new-privileges", false),
        landlock_filesystem: other_bool(s, "sandbox-landlock-filesystem", false),
        nix_config: hook_nix_config(s),
        builtins: BuiltinSettings {
            hashed_mirrors: other_list(s, "hashed-mirrors")
                .map(|l| l.into_iter().collect())
                .unwrap_or_default(),
            netrc_file: Some(
                other(s, "netrc-file")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| cx.daemon.paths.conf_dir.join("netrc")),
            ),
            // Without it `builtin:fetchurl` (stdenv's bootstrap sources)
            // had no TLS roots under a cleared environment.
            ssl_cert_file: ekabuild_subst::transfer::ssl_cert_file(
                other(s, "ssl-cert-file"),
                |k| std::env::var(k).ok(),
            ),
            user_agent_suffix: other(s, "user-agent-suffix").unwrap_or("").to_owned(),
            connect_timeout_secs: s.connect_timeout,
            stalled_download_timeout_secs: num("stalled-download-timeout").unwrap_or(0),
            download_attempts: download_attempts(s),
            download_speed: num("download-speed").unwrap_or(0),
            aws_credentials: Some(ekabuild_build::local::AwsResolver(Arc::new(
                s3_fetchurl_credentials,
            ))),
        },
        roots: Some(Arc::new(move |paths: &[StorePath]| roots.add_all(paths))),
        signer: Some(Arc::new(KeySigner::load(s, cx.daemon.store_dir().clone()))),
        auto_optimise_store: crate::optimise::auto_optimise(s),
        // Peers' and leases' fixed-output builds never get the host's
        // network (`docs/m6-design.md` §8.4).
        fod_network: if cx.peer {
            FodNetwork::PastaRequired
        } else {
            other(s, "fod-network")
                .and_then(FodNetwork::parse)
                .unwrap_or_default()
        },
        peer_job: cx.peer,
        provenance: crate::provenance::build_settings(cx.daemon),
        cpu_usage: cx.lease.as_ref().map(|l| {
            let l = Arc::clone(l);
            let d = Arc::downgrade(cx.daemon);
            // Counted, and persisted at once (not only with the next
            // lease-set change, concern 179).
            Arc::new(move |usec| {
                l.add_cpu(usec);
                if let Some(d) = d.upgrade() {
                    crate::lease::persist_usage(&d, &l);
                }
            }) as ekabuild_build::local::CpuFn
        }),
    }
}

fn request(
    cx: &RequestCx<'_>,
    targets: Vec<Target>,
    mode: BuildMode,
) -> (BuildRequest, Vec<String>) {
    let s = cx.settings.as_ref();
    let substituter: Option<Arc<dyn Substitute>> = cx.subst.sub.as_ref().map(|_| {
        Arc::new(DaemonSubst {
            key: subst_key(s),
            cx: cx.subst.clone(),
        }) as Arc<dyn Substitute>
    });
    let (remotes, warnings) = request_remotes(cx);
    let options = RequestOptions {
        keep_going: s.keep_going,
        fallback: s.fallback,
        use_substitutes: s.substitute,
        max_jobs: s.max_jobs,
        cores: s.cores,
        max_silent_time: u64::try_from(s.max_silent_time).unwrap_or(0),
        build_timeout: u64::try_from(s.timeout).unwrap_or(0),
        max_log_size: s.max_build_log_size,
        log_lines: usize::try_from(s.log_lines).unwrap_or(usize::MAX),
        priority: if cx.nested {
            Priority::Interactive
        } else {
            cx.priority
        },
        remotes,
        context: Some(JobContext::new(Arc::new(job_settings(cx)))),
        nested: cx.nested,
    };
    (
        BuildRequest {
            targets,
            mode,
            options,
            substituter,
        },
        warnings,
    )
}

pub(crate) fn sched_mode(m: WireMode) -> BuildMode {
    match m {
        WireMode::Normal => BuildMode::Normal,
        WireMode::Repair => BuildMode::Repair,
        WireMode::Check => BuildMode::Check,
    }
}

/// The activities of one build in one request.
struct BuildAct {
    id: ActivityId,
    parser: BuildLogParser,
    /// Activities a builder (`actFileTransfer` only) or the executor
    /// started, by their own id.
    children: HashMap<u64, ActivityId>,
}

/// Upstream `Worker`'s counters of builds or substitutions:
/// `expected` are those known and not finished (the progress shows
/// `expected + done`).
#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    done: u64,
    expected: u64,
    running: u64,
    failed: u64,
}

impl Counts {
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::Int(self.done),
            Field::Int(self.expected + self.done),
            Field::Int(self.running),
            Field::Int(self.failed),
        ]
    }
}

/// The activities of one request (`Worker`'s `act`, `actDerivations`,
/// `actSubstitutions`, plus one per build), and the substituter's
/// (downloads, concerns 39 and 235) through a [`log::Forwarder`].
struct Activities<'a> {
    logger: &'a Logger,
    mode: BuildMode,
    store_dir: &'a ekabuild_core::StoreDir,
    top: Vec<ActivityId>,
    realise_act: ActivityId,
    builds_act: ActivityId,
    copies_act: ActivityId,
    builds: BTreeMap<StorePath, BuildAct>,
    /// Each build's whole result, until its `Finished` (concern 423).
    outcomes: BTreeMap<StorePath, ekabuild_core::BuildResult>,
    waiting: HashMap<StorePath, ActivityId>,
    /// Builds that count as expected (seen waiting or running, not
    /// finished), and those running.
    pending: BTreeSet<StorePath>,
    running: BTreeSet<StorePath>,
    /// `actBuilds` (`doneBuilds`, `expectedBuilds`, …).
    build_counts: Counts,
    /// `actCopyPaths` (`doneSubstitutions`, …).
    subst_counts: Counts,
    /// `expectedNarSize`/`doneNarSize`, `expectedDownloadSize`/
    /// `doneDownloadSize`.
    nar_size: [u64; 2],
    download_size: [u64; 2],
    fwd: log::Forwarder,
}

impl<'a> Activities<'a> {
    async fn new(
        logger: &'a Logger,
        mode: BuildMode,
        store_dir: &'a ekabuild_core::StoreDir,
    ) -> Activities<'a> {
        let realise = logger
            .start_activity(Verbosity::Error, ActivityType::REALISE, "", vec![], 0)
            .await;
        let builds = logger
            .start_activity(Verbosity::Error, ActivityType::BUILDS, "", vec![], 0)
            .await;
        let copies = logger
            .start_activity(Verbosity::Error, ActivityType::COPY_PATHS, "", vec![], 0)
            .await;
        let acts = Self {
            logger,
            mode,
            store_dir,
            top: vec![copies, builds, realise],
            realise_act: realise,
            builds_act: builds,
            copies_act: copies,
            builds: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            waiting: HashMap::new(),
            pending: BTreeSet::new(),
            running: BTreeSet::new(),
            build_counts: Counts::default(),
            subst_counts: Counts::default(),
            nar_size: [0; 2],
            download_size: [0; 2],
            fwd: log::Forwarder::new(logger),
        };
        acts.update_progress().await;
        acts
    }

    /// `Worker::updateProgress`
    /// (`nix:src/libstore/include/nix/store/build/worker.hh`): the
    /// progress of `actBuilds` and `actCopyPaths`, and the expected
    /// download and NAR sizes on `actRealise`.
    async fn update_progress(&self) {
        let l = self.logger;
        l.result(
            self.builds_act,
            ResultType::PROGRESS,
            self.build_counts.fields(),
        )
        .await;
        l.result(
            self.copies_act,
            ResultType::PROGRESS,
            self.subst_counts.fields(),
        )
        .await;
        for (ty, [expected, done]) in [
            (ActivityType::FILE_TRANSFER, self.download_size),
            (ActivityType::COPY_PATH, self.nar_size),
        ] {
            l.result(
                self.realise_act,
                ResultType::SET_EXPECTED,
                vec![Field::Int(ty.0), Field::Int(expected + done)],
            )
            .await;
        }
    }

    /// A substituter event (`log::ClientEvent`): forwarded, and counted
    /// as upstream's `StoreObjectSubstitutionGoal` does: a download is
    /// expected and running while it runs, then done (its sizes move to
    /// the done sizes) or failed.
    async fn subst_event(&mut self, ev: log::ClientEvent) {
        let Some(note) = self.fwd.handle(ev).await else {
            return;
        };
        let c = &mut self.subst_counts;
        match note {
            log::CopyNote::Started {
                nar_size,
                file_size,
            } => {
                c.expected += 1;
                c.running += 1;
                self.nar_size[0] += nar_size;
                self.download_size[0] += file_size;
            }
            log::CopyNote::Done {
                ok,
                nar_size,
                file_size,
            } => {
                c.expected = c.expected.saturating_sub(1);
                c.running = c.running.saturating_sub(1);
                self.nar_size[0] = self.nar_size[0].saturating_sub(nar_size);
                self.download_size[0] = self.download_size[0].saturating_sub(file_size);
                if ok {
                    c.done += 1;
                    self.nar_size[1] += nar_size;
                    self.download_size[1] += file_size;
                } else {
                    c.failed += 1;
                }
            }
        }
        self.update_progress().await;
    }

    /// A build becomes known (waiting or running): it counts as
    /// expected (upstream's `DerivationGoal`s count from their creation).
    async fn expect_build(&mut self, drv: &StorePath) {
        if self.pending.insert(drv.clone()) {
            self.build_counts.expected += 1;
            self.update_progress().await;
        }
    }

    /// The build ended (`DerivationBuildingGoal::init` after
    /// `tryToBuild`): its activities stop, then it counts as done
    /// (`Built`) or failed (other than `DependencyFailed`).
    async fn build_finished(
        &mut self,
        drv: &StorePath,
        status: Result<ekabuild_core::BuildSuccessStatus, BuildFailureStatus>,
    ) {
        self.stop_waiting(drv).await;
        let mut lines = Vec::new();
        if let Some(b) = self.builds.get_mut(drv) {
            b.parser.finish(&mut lines);
        }
        if self.builds.get(drv).is_none_or(|b| b.id == 0) {
            self.outcomes.remove(drv);
        }
        self.lines(drv, lines).await;
        if let Some(b) = self.builds.get(drv)
            && b.id != 0
        {
            // Determinate's `nix.build.result` (stringly-results only).
            let outcome = self.outcomes.remove(drv);
            self.logger
                .named_result(b.id, build_result_metadata(drv, &status, outcome.as_ref()))
                .await;
        }
        if let Some(b) = self.builds.remove(drv) {
            for (_, c) in b.children {
                self.logger.stop_activity(c).await;
            }
            if b.id != 0 {
                self.logger.stop_activity(b.id).await;
            }
        }
        let c = &mut self.build_counts;
        if self.running.remove(drv) {
            c.running = c.running.saturating_sub(1);
        }
        if self.pending.remove(drv) {
            c.expected = c.expected.saturating_sub(1);
        }
        match status {
            Ok(ekabuild_core::BuildSuccessStatus::Built) => c.done += 1,
            Ok(_) | Err(BuildFailureStatus::DependencyFailed) => {}
            Err(_) => c.failed += 1,
        }
        self.update_progress().await;
    }

    async fn stop_waiting(&mut self, drv: &StorePath) {
        if let Some(id) = self.waiting.remove(drv) {
            self.logger.stop_activity(id).await;
        }
    }

    async fn event(&mut self, drv: StorePath, ev: BuildEvent) {
        match ev {
            BuildEvent::Waiting(reason) => {
                self.expect_build(&drv).await;
                self.stop_waiting(&drv).await;
                // Upstream shows only lock waits (`lvlWarn`); slot waits
                // are not reported.
                let level = if reason.starts_with("waiting for lock") {
                    Verbosity::Warn
                } else {
                    Verbosity::Vomit
                };
                let id = self
                    .logger
                    .start_activity(
                        level,
                        ActivityType::BUILD_WAITING,
                        &reason,
                        vec![Field::String(self.store_dir.display(&drv))],
                        0,
                    )
                    .await;
                self.waiting.insert(drv, id);
            }
            BuildEvent::Started { machine } => {
                self.expect_build(&drv).await;
                self.stop_waiting(&drv).await;
                if let Some(old) = self.builds.remove(&drv) {
                    for (_, c) in old.children {
                        self.logger.stop_activity(c).await;
                    }
                    if old.id != 0 {
                        self.logger.stop_activity(old.id).await;
                    }
                }
                let shown = self.store_dir.display(&drv);
                let text = match self.mode {
                    BuildMode::Repair => format!("repairing outputs of '{shown}'"),
                    BuildMode::Check => format!("checking outputs of '{shown}'"),
                    BuildMode::Normal => format!("building '{shown}'"),
                };
                let id = self
                    .logger
                    .start_activity(
                        Verbosity::Info,
                        ActivityType::BUILD,
                        &text,
                        vec![
                            Field::String(shown),
                            Field::String(machine),
                            Field::Int(1),
                            Field::Int(1),
                        ],
                        0,
                    )
                    .await;
                self.builds.insert(
                    drv.clone(),
                    BuildAct {
                        id,
                        parser: BuildLogParser::new(),
                        children: HashMap::new(),
                    },
                );
                if self.running.insert(drv) {
                    self.build_counts.running += 1;
                }
                self.update_progress().await;
            }
            BuildEvent::Outcome(r) => {
                self.outcomes.insert(drv, r);
            }
            BuildEvent::Finished(status) => self.build_finished(&drv, status).await,
            BuildEvent::Log(data) => {
                let Some(b) = self.builds.get_mut(&drv) else {
                    return;
                };
                let mut lines = Vec::new();
                b.parser.feed(&data, &mut lines);
                self.lines(&drv, lines).await;
            }
            BuildEvent::Phase(p) => {
                if let Some(b) = self.builds.get(&drv) {
                    self.logger
                        .result(b.id, ResultType::SET_PHASE, vec![Field::String(p)])
                        .await;
                }
            }
            BuildEvent::Json(j) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&j) {
                    let _ = self.json(&drv, &v, true).await;
                }
            }
            // Kept by the scheduler; never reaches a request.
            BuildEvent::MemoryPeak(_) => {}
        }
    }

    /// A `resBuildLogLine`.
    async fn text_line(&self, drv: &StorePath, line: &[u8]) {
        if let Some(b) = self.builds.get(drv)
            && b.id != 0
        {
            self.logger
                .result(
                    b.id,
                    ResultType::BUILD_LOG_LINE,
                    vec![Field::String(String::from_utf8_lossy(line).into_owned())],
                )
                .await;
        }
    }

    async fn lines(&mut self, drv: &StorePath, lines: Vec<LogLine>) {
        for l in lines {
            match l {
                LogLine::Text(t) => self.text_line(drv, &t).await,
                LogLine::Json { value, line } => {
                    if self.json(drv, &value, false).await.is_err() {
                        self.text_line(drv, &line).await;
                    }
                }
                LogLine::BadJson { line, error } => {
                    self.logger
                        .log(
                            Verbosity::Error,
                            &format!("bad JSON log message from the derivation builder: {error}"),
                        )
                        .await;
                    self.text_line(drv, &line).await;
                }
            }
        }
    }

    /// `handleJSONLogMessage` (`nix:src/libutil/logging.cc:452-519`):
    /// untrusted messages (from the builder) may only start
    /// `actFileTransfer` activities. A message that cannot be handled is
    /// warned about and returned as `Err`, and the line then counts as a
    /// plain log line, as upstream.
    async fn json(
        &mut self,
        drv: &StorePath,
        v: &serde_json::Value,
        trusted: bool,
    ) -> Result<(), ()> {
        match self.json_inner(drv, v, trusted).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let source = if trusted {
                    "the executor"
                } else {
                    "the derivation builder"
                };
                self.logger
                    .warn(&format!(
                        "unable to handle a JSON message from {source}: {e}"
                    ))
                    .await;
                Err(())
            }
        }
    }

    async fn json_inner(
        &mut self,
        drv: &StorePath,
        v: &serde_json::Value,
        trusted: bool,
    ) -> Result<(), String> {
        use serde_json::Value;
        fn type_name(v: &Value) -> &'static str {
            match v {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            }
        }
        let wrong = |want: &str, got: &Value| {
            format!(
                "Expected JSON value to be of type '{want}' but it is of type '{}': {got}",
                type_name(got)
            )
        };
        let obj = v.as_object().ok_or_else(|| wrong("object", v))?;
        let at = |k: &str| {
            obj.get(k).ok_or_else(|| {
                format!("Expected JSON object to contain key '{k}' but it doesn't: {v}")
            })
        };
        let get_u = |k: &str| -> Result<u64, String> {
            let x = at(k)?;
            x.as_u64().ok_or_else(|| wrong("number", x))
        };
        let get_s = |k: &str| -> Result<&str, String> {
            let x = at(k)?;
            x.as_str().ok_or_else(|| wrong("string", x))
        };
        let fields = || -> Result<Vec<Field>, String> {
            let Some(f) = obj.get("fields") else {
                return Ok(Vec::new());
            };
            let a = f.as_array().ok_or_else(|| wrong("array", f))?;
            a.iter()
                .map(|f| match f {
                    Value::Number(n) => n
                        .as_u64()
                        .map(Field::Int)
                        .ok_or_else(|| "Unsupported type of field".to_owned()),
                    Value::String(s) => Ok(Field::String(s.clone())),
                    _ => Err("Unsupported type of field".to_owned()),
                })
                .collect()
        };
        let build_act = self.builds.get(drv).map_or(0, |b| b.id);
        match get_s("action")? {
            "start" => {
                let ty = get_u("type")?;
                if ty != 0 && !(100..=113).contains(&ty) {
                    return Err(format!("unknown activity type {ty}"));
                }
                if !(trusted || ty == ActivityType::FILE_TRANSFER.0) {
                    return Ok(());
                }
                let level = Verbosity::from_u64_clamped(get_u("level")?);
                let id = get_u("id")?;
                let fields = fields()?;
                let text = get_s("text")?.to_owned();
                // A builder's activities are children of its `actBuild`
                // (`handleJSONLogMessage`). The executor may say otherwise
                // (`parent` 0: the post-build hook's `actPostBuildHook`
                // has none, as upstream's `PostBuildHookState`).
                let parent = match obj.get("parent").and_then(serde_json::Value::as_u64) {
                    Some(0) if trusted => 0,
                    Some(p) if trusted => self
                        .builds
                        .get(drv)
                        .and_then(|b| b.children.get(&p))
                        .copied()
                        .unwrap_or(build_act),
                    _ => build_act,
                };
                let aid = self
                    .logger
                    .start_activity(level, ActivityType(ty), &text, fields, parent)
                    .await;
                self.builds
                    .entry(drv.clone())
                    .or_insert_with(|| BuildAct {
                        // An executor activity outside a running build (the
                        // post-build hook runs after the builder ended).
                        id: 0,
                        parser: BuildLogParser::new(),
                        children: HashMap::new(),
                    })
                    .children
                    .insert(id, aid);
            }
            "stop" => {
                let id = get_u("id")?;
                if let Some(aid) = self
                    .builds
                    .get_mut(drv)
                    .and_then(|b| b.children.remove(&id))
                {
                    self.logger.stop_activity(aid).await;
                }
            }
            "result" => {
                let id = get_u("id")?;
                let ty = get_u("type")?;
                if !(100..=109).contains(&ty) {
                    return Err(format!("unknown result type {ty}"));
                }
                let fields = fields()?;
                if let Some(aid) = self.builds.get(drv).and_then(|b| b.children.get(&id)) {
                    self.logger.result(*aid, ResultType(ty), fields).await;
                }
            }
            "setPhase" => {
                let p = get_s("phase")?.to_owned();
                if let Some(b) = self.builds.get(drv) {
                    self.logger
                        .result(b.id, ResultType::SET_PHASE, vec![Field::String(p)])
                        .await;
                }
            }
            "msg" => {
                let level = Verbosity::from_u64_clamped(get_u("level")?);
                let m = get_s("msg")?.to_owned();
                self.logger.log(level, &m).await;
            }
            _ => {}
        }
        Ok(())
    }

    /// Flush every build's last line and stop all activities.
    async fn finish(mut self) {
        let drvs: Vec<StorePath> = self.builds.keys().cloned().collect();
        for drv in drvs {
            let mut lines = Vec::new();
            if let Some(b) = self.builds.get_mut(&drv) {
                b.parser.finish(&mut lines);
            }
            self.lines(&drv, lines).await;
        }
        let waiting: Vec<ActivityId> = self.waiting.drain().map(|(_, id)| id).collect();
        for id in waiting {
            self.logger.stop_activity(id).await;
        }
        // Builds without a `Finished` (cancelled): stopped now.
        let stopped = !self.builds.is_empty();
        for b in std::mem::take(&mut self.builds).into_values() {
            for (_, c) in b.children {
                self.logger.stop_activity(c).await;
            }
            if b.id != 0 {
                self.logger.stop_activity(b.id).await;
            }
        }
        if stopped || !self.running.is_empty() {
            self.build_counts.running = 0;
            self.update_progress().await;
        }
        self.fwd.finish().await;
        for id in self.top {
            self.logger.stop_activity(id).await;
        }
    }
}

/// Run a request, reporting its events to the client. Returns the results
/// (`None` for cancelled goals) or the operation's error.
pub(crate) async fn run(
    cx: &RequestCx<'_>,
    op: &OpContext,
    targets: Vec<Target>,
    mode: BuildMode,
) -> Result<Vec<Option<BuildResult>>, OpError> {
    let builds = cx.daemon.builds();
    // `PathSubstitutionGoal::init`'s `addTempRoot` (upstream's worker keeps
    // it for the connection): an opaque target stays alive for this client
    // even when it was already valid and nothing else roots it (concern
    // 262: `nix-store -r P` then `nix-store -qR P` raced an auto-GC).
    let opaque: Vec<StorePath> = targets
        .iter()
        .filter_map(|t| match t {
            Target::Path(DerivedPath::Opaque(p)) => Some(p.clone()),
            _ => None,
        })
        .collect();
    if !opaque.is_empty() {
        let roots = Arc::clone(cx.roots);
        let _ = tokio::task::spawn_blocking(move || roots.add_all(&opaque)).await;
    }
    let (req, warnings) = request(cx, targets, mode);
    for w in warnings {
        op.logger.warn(&w).await;
    }
    let mut handle = builds.scheduler.submit(req);
    let mut acts = Activities::new(&op.logger, mode, cx.daemon.store_dir()).await;
    // Substitution warnings, errors and downloads, live (concerns 39,
    // 235), counted with the builds.
    let (tap, mut subst_rx) = log::Tap::attach(&cx.subst.log);
    let mut result = Err("internal error: the request ended without a result".to_owned());
    // `Worker::run`: give the store a chance to collect garbage every 10
    // seconds while the request runs (`min-free`, `crate::autogc`).
    let mut auto_gc = tokio::time::interval(std::time::Duration::from_secs(10));
    auto_gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let ev = tokio::select! {
            biased;
            Some(ev) = subst_rx.recv() => {
                acts.subst_event(ev).await;
                continue;
            }
            ev = handle.next_event() => ev,
            _ = auto_gc.tick() => {
                let (d, s) = (Arc::clone(cx.daemon), Arc::clone(cx.settings));
                let started =
                    tokio::task::spawn_blocking(move || crate::autogc::auto_gc_async(&d, &s)).await;
                if let Ok(Some(max_freed)) = started {
                    op.logger
                        .log(
                            Verbosity::Info,
                            &format!("running auto-GC to free {max_freed} bytes"),
                        )
                        .await;
                }
                continue;
            }
        };
        let Some(ev) = ev else { break };
        match ev {
            RequestEvent::Build { drv_path, event } => acts.event(drv_path, event).await,
            RequestEvent::Warning(w) => op.logger.warn(&w).await,
            RequestEvent::Error(e) => op.logger.log_error_info(Verbosity::Error, &e).await,
            RequestEvent::Finished(r) => {
                result = r;
                break;
            }
        }
    }
    tap.detach();
    while let Some(ev) = subst_rx.recv().await {
        acts.subst_event(ev).await;
    }
    acts.finish().await;
    forward_captured(op, &cx.subst.log).await;
    let results = result.map_err(OpError::new)?;
    // Keep what the client asked for alive until it is done with it.
    let mut keep: Vec<StorePath> = Vec::new();
    for r in results.iter().flatten() {
        if let ekabuild_core::BuildOutcome::Success(s) = &r.outcome {
            keep.extend(s.built_outputs.values().map(|o| o.out_path.clone()));
        }
    }
    if !keep.is_empty() {
        let roots = Arc::clone(cx.roots);
        let _ = tokio::task::spawn_blocking(move || roots.add_all(&keep)).await;
    }
    Ok(results)
}

async fn forward_captured(op: &OpContext, c: &Captured) {
    for line in log::drain(c) {
        log::send_line(&op.logger, &line).await;
    }
}

/// The targets of `BuildPaths`.
pub(crate) fn path_targets(paths: &[DerivedPath]) -> Vec<Target> {
    paths.iter().cloned().map(Target::Path).collect()
}

/// The derivations a build request names directly (its targets' own
/// derivations; dynamic-derivation outputs and opaque paths have none).
pub(crate) fn target_drvs(targets: &[Target]) -> Vec<StorePath> {
    targets
        .iter()
        .filter_map(|t| match t {
            Target::Derivation { drv_path, .. } => Some(drv_path.clone()),
            Target::Path(DerivedPath::Built {
                drv_path: ekabuild_core::SingleDerivedPath::Opaque(p),
                ..
            }) => Some(p.clone()),
            Target::Path(_) => None,
        })
        .collect()
}

/// A wire `BasicDerivation` as a core one (`derivation::read`).
pub(crate) fn basic_derivation(
    d: &Daemon,
    drv_path: &StorePath,
    w: &ekabuild_wire::daemon::BasicDerivation,
) -> Result<BasicDerivation, OpError> {
    let sd = d.store_dir();
    let name = ekabuild_core::derivation::name_from_path(drv_path)
        .map_err(op_err)?
        .to_owned();
    let xp = ExperimentalFeatures::ALL;
    let mut outputs = BTreeMap::new();
    for (oname, o) in &w.outputs {
        let out = DerivationOutput::from_raw(sd, &name, oname, &o.path, &o.hash_algo, &o.hash, xp)
            .map_err(op_err)?;
        outputs.insert(oname.clone(), out);
    }
    let mut env = BTreeMap::new();
    let mut structured_attrs = None;
    for (k, v) in &w.env {
        if k == "__json" {
            structured_attrs = Some(StructuredAttrs::parse(v.as_bytes()).map_err(op_err)?);
        } else {
            env.insert(k.as_bytes().into(), v.as_bytes().into());
        }
    }
    Ok(BasicDerivation {
        name,
        outputs,
        inputs: w.input_srcs.clone(),
        platform: w.platform.as_bytes().into(),
        builder: w.builder.as_bytes().into(),
        args: w.args.iter().map(|a| a.as_bytes().into()).collect(),
        env,
        structured_attrs,
    })
}

/// `QueryActiveBuilds` (op 48): Determinate's `ActiveBuildInfo` array,
/// for the builds running now, locally and on remote machines (ekabuild:
/// `machine`, the store URI, `null` for local builds; a remote build has no
/// local process: `mainPid` 0). `derivation` is the base name, as
/// Determinate's `to_json` writes it (`StorePath{…}` on parse). The
/// per-machine status is not here (Determinate's parser rejects elements
/// that are not builds): see `remote::STATUS_FILE`.
pub(crate) fn active_builds_json(d: &Arc<Daemon>) -> String {
    let b = d.builds();
    let uid = rustix::process::geteuid().as_raw();
    let reserved = crate::reserve::active_reservations(d);
    let remote = b.remotes.active_builds().into_iter().map(|a| {
        // ekabuild (concern 228): a build placed with a builder's grant
        // (late binding) carries it to that builder, whose own entry shows
        // the reservation's state there.
        let reservation = a.reservation.map(|t| {
            serde_json::json!({
                "token": format!("{:x}-{}", t.epoch, t.id),
                "state": "granted",
            })
        });
        serde_json::json!({
            "type": "build",
            "nixPid": std::process::id(),
            "clientPid": serde_json::Value::Null,
            "clientUid": serde_json::Value::Null,
            "mainPid": 0,
            "mainUser": {"uid": uid},
            "mainUidCount": 1,
            "cgroup": serde_json::Value::Null,
            "startTime": a.start_time,
            "derivation": a.drv_path.to_string(),
            "machine": a.machine,
            "reservation": reservation,
            "utime": serde_json::Value::Null,
            "stime": serde_json::Value::Null,
            "rss": serde_json::Value::Null,
            "processes": [],
        })
    });
    let list: Vec<serde_json::Value> = b
        .executor
        .active_builds()
        .into_iter()
        .map(|a| {
            let stats = a.cgroup.as_deref().map(ekabuild_build::cgroup::read_stats);
            serde_json::json!({
                "type": "build",
                "nixPid": std::process::id(),
                "clientPid": serde_json::Value::Null,
                "clientUid": serde_json::Value::Null,
                "mainPid": a.pid,
                "mainUser": {"uid": uid},
                "mainUidCount": 1,
                "cgroup": a.cgroup.as_ref().map(|c| {
                    format!(
                        "/{}",
                        c.strip_prefix(ekabuild_build::cgroup::CGROUP_FS)
                            .unwrap_or(c)
                            .display()
                    )
                }),
                "startTime": a.start_time,
                "derivation": a.drv_path.to_string(),
                "machine": serde_json::Value::Null,
                // ekabuild: how the build is isolated (namespaces, disabled
                // or fallback), and the host's verdict.
                "sandbox": a.sandbox.map(|s| s.as_str()),
                // ekabuild (concern 228): on a builder with
                // `peer-reservations = on`, the reservation this build runs
                // under and its orchestrator's share; `null` otherwise.
                "reservation": reserved.get(&a.drv_path),
                "utime": serde_json::Value::Null,
                "stime": serde_json::Value::Null,
                "rss": serde_json::Value::Null,
                "processes": [],
                // ekabuild: the build's cgroup stats so far (`cpu.stat`
                // microseconds, `memory.peak` bytes), with `use-cgroups`.
                "cpuUser": stats.and_then(|s| s.cpu_user_usec),
                "cpuSystem": stats.and_then(|s| s.cpu_system_usec),
                "memoryPeak": stats.and_then(|s| s.memory_peak),
            })
        })
        .chain(remote)
        .collect();
    serde_json::Value::Array(list).to_string()
}

/// The `BuildDerivation` target: trust rules of `daemon.cc:652-703`.
pub(crate) fn derivation_target(
    d: &Daemon,
    trusted: bool,
    drv_path: StorePath,
    drv: BasicDerivation,
) -> Result<Target, OpError> {
    let ty = drv.drv_type().map_err(op_err)?;
    if !(ty.is_ca() || trusted) {
        return Err(OpError::new(
            "you are not privileged to build input-addressed derivations",
        ));
    }
    // Recompute the derivation path when the client is not trusted, so a
    // build is keyed by what it really is.
    let drv_path = if trusted {
        drv_path
    } else {
        write_derivation(d, &unresolved(drv.clone())).map_err(OpError::new)?
    };
    Ok(Target::Derivation {
        drv_path,
        drv: Arc::new(drv),
    })
}

/// The daemon's AWS credentials for an `s3://` URL of `builtin:fetchurl`
/// (upstream's `preResolveAwsCredentials`: the URL's `profile` and
/// `region`; errors mean anonymous).
fn s3_fetchurl_credentials(url: &str) -> Option<ekabuild_build::local::AwsCredentials> {
    let u = ekabuild_subst::s3::S3Url::parse(url, true).ok()?;
    let c = ekabuild_subst::s3::CredentialProvider::global()
        .get_blocking(u.profile.as_deref(), u.region.as_deref())?;
    Some((c.access_key_id, c.secret_access_key, c.session_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_build_hook_disables_offloading() {
        let mut s = DaemonSettings::default();
        assert!(!build_hook_disabled(&s));
        s.set("build-hook", "/bin/hook").unwrap();
        assert!(!build_hook_disabled(&s));
        s.set("build-hook", "").unwrap();
        assert!(build_hook_disabled(&s));
    }

    #[test]
    fn download_attempts_reads_the_canonical_name_and_its_alias() {
        let mut s = DaemonSettings::default();
        assert_eq!(download_attempts(&s), 5);
        s.set("download-attempts", "2").unwrap();
        assert_eq!(download_attempts(&s), 2);
        s.set("filetransfer-retry-attempts", "0").unwrap();
        assert_eq!(download_attempts(&s), 0);
    }

    /// Decision 42 (e): `build-memory-admission` is off by default; on, it
    /// takes the headroom; `MemAvailable` is read in bytes.
    #[test]
    fn memory_admission_settings() {
        let mut s = DaemonSettings::default();
        assert!(memory_gate(&s, None).is_none());
        s.set("build-memory-admission", "true").unwrap();
        let g = memory_gate(&s, None).unwrap();
        assert_eq!(g.headroom, 0);
        s.set("build-memory-headroom", "512M").unwrap();
        assert_eq!(memory_gate(&s, None).unwrap().headroom, 512 << 20);
        s.set("build-memory-headroom", "lots").unwrap();
        assert_eq!(memory_gate(&s, None).unwrap().headroom, 0);
        s.set("build-memory-admission", "false").unwrap();
        assert!(memory_gate(&s, None).is_none());
        let t =
            "MemTotal:       32768000 kB\nMemFree:         1000 kB\nMemAvailable:   16384000 kB\n";
        assert_eq!(meminfo_bytes(t, "MemAvailable"), Some(16_384_000 * 1024));
        assert_eq!(meminfo_bytes(t, "MemTotal"), Some(32_768_000 * 1024));
        assert_eq!(meminfo_bytes(t, "Mem"), None);
        assert_eq!(meminfo_bytes("", "MemAvailable"), None);
    }

    /// Decision 42 (d): only a lone derivation build after evaluation-style
    /// traffic, by `BuildPaths`/`BuildDerivation`, in normal mode, from a
    /// local client.
    #[test]
    fn evaluation_priority_heuristic() {
        let p = |s: &str| StorePath::from_base_name(s).unwrap();
        let drv = p("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-ifd.drv");
        let built = |d: &StorePath| {
            Target::Path(DerivedPath::built(
                d.clone(),
                ekabuild_core::OutputsSpec::All,
            ))
        };
        let one = vec![built(&drv)];
        let two = vec![
            built(&drv),
            built(&p("ffffffffffffffffffffffffffffffff-b.drv")),
        ];
        let opaque = vec![Target::Path(DerivedPath::Opaque(p(
            "ffffffffffffffffffffffffffffffff-src",
        )))];
        let n = BuildMode::Normal;
        use BuildOp::*;
        use Priority::{Evaluation as E, Interactive as I};
        let cases = [
            (Paths, &one, n, true, false, E),
            (Derivation, &one, n, true, false, E),
            // No evaluation-style traffic since the last build.
            (Paths, &one, n, false, false, I),
            // `nix build`.
            (PathsWithResults, &one, n, true, false, I),
            // A plain build of many.
            (Paths, &two, n, true, false, I),
            // Not a derivation.
            (Paths, &opaque, n, true, false, I),
            (Paths, &one, BuildMode::Check, true, false, I),
            (Paths, &one, BuildMode::Repair, true, false, I),
            // A peer's or lease's session.
            (Paths, &one, n, true, true, I),
        ];
        for (i, (op, targets, mode, traffic, peer, want)) in cases.into_iter().enumerate() {
            assert_eq!(
                request_priority(op, targets, mode, traffic, peer),
                want,
                "case {i}"
            );
        }
        assert_eq!(
            request_priority(Paths, &[], n, true, false),
            Priority::Interactive
        );
    }
}

#[cfg(test)]
mod determinate_result_tests {
    use super::*;

    #[test]
    fn filters_escapes_like_upstream() {
        assert_eq!(
            filter_ansi_escapes("a\x1b[35;1mb\x1b[0m\tc\r\x07"),
            "ab      c"
        );
        // A lone ESC eats nothing else; an OSC ends at BEL or ESC \\.
        assert_eq!(filter_ansi_escapes("\x1bx"), "x");
        assert_eq!(filter_ansi_escapes("\x1b]8;;u\x07t\x1b]8;;\x1b\\e"), "te");
        // Tab stops count over the whole string.
        assert_eq!(filter_ansi_escapes("ab\ncd\te"), "ab\ncd   e");
    }

    #[test]
    fn keyed_build_result_json_as_determinate() {
        let drv = StorePath::from_base_name("7rjj86a15146cq1d9aqcjhb3xfbyy0lc-x.drv").unwrap();
        let out = StorePath::from_base_name("8rjj86a15146cq1d9aqcjhb3xfbyy0lc-x").unwrap();
        let sig = ekabuild_core::Signature::parse("k1:YWJj").unwrap();
        let mut r = ekabuild_core::BuildResult::success(ekabuild_core::BuildSuccessStatus::Built);
        if let ekabuild_core::BuildOutcome::Success(s) = &mut r.outcome {
            let mut real = ekabuild_core::UnkeyedRealisation::new(out);
            real.signatures.insert(sig);
            s.built_outputs.insert("out".into(), real);
        }
        r.timings.times_built = 1;
        r.timings.cpu_user = Some(5);
        assert_eq!(
            build_result_json(&drv, &r).to_string(),
            r#"{"builtOutputs":{"out":{"outPath":"8rjj86a15146cq1d9aqcjhb3xfbyy0lc-x","signatures":[{"keyName":"k1","sig":"YWJj"}]}},"cpuUser":5,"path":{"drvPath":"7rjj86a15146cq1d9aqcjhb3xfbyy0lc-x.drv","outputs":["*"]},"startTime":0,"status":"Built","stopTime":0,"success":true,"timesBuilt":1}"#
        );
        let f = ekabuild_core::BuildResult::failure(
            BuildFailureStatus::PermanentFailure,
            "builder for '\x1b[35;1mx\x1b[0m' failed",
        );
        let m = build_result_metadata(&drv, &Err(BuildFailureStatus::PermanentFailure), Some(&f));
        let names: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["nix.build.result", "error.type", "error.message"]);
        assert_eq!(m[2].1, Field::String("builder for 'x' failed".into()));
        let n = ekabuild_core::BuildResult::failure(BuildFailureStatus::NoSubstituters, "none");
        assert_eq!(
            build_result_metadata(&drv, &Err(BuildFailureStatus::NoSubstituters), Some(&n)).len(),
            1
        );
    }
}

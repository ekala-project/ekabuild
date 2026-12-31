//! `ekabuild-difftest`: build the same derivations with the C++ daemon of the
//! pin and with ekabuildd, each on an isolated store, and compare the
//! results (docs/m3-design.md §8 item 5).
//!
//! For each backend in turn:
//! 1. create a run directory (store, state, logs, `nix.conf`) at the *same*
//!    path, so store paths agree between backends;
//! 2. start the daemon on a socket in it;
//! 3. evaluate the corpus `manifest` and instantiate every probe's `drv`
//!    with the pinned C++ `nix-instantiate` through that daemon;
//! 4. per probe, open a worker connection, send `SetOptions` (the probe's
//!    overrides) and `BuildPathsWithResults [drv^*]`, then `QueryPathInfo`
//!    for every built output;
//! 5. stop the daemon and move the run directory aside.
//!
//! The two [`BackendReport`]s are then compared probe by probe
//! ([`record::compare`]). A candidate whose builds fail with ekabuildd's M3
//! stub is reported as unsupported, not as a divergence.

pub mod backend;
pub mod client;
pub mod nixpkgs;
pub mod ops;
pub mod peers;
pub mod record;
pub mod replay;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ekabuild_core::derived_path::{DerivedPath, OutputsSpec};
use ekabuild_core::store_path::StoreDir;
use serde::{Deserialize, Serialize};

pub use backend::{Backend, Daemon, RunDir, Tools};
pub use record::{ProbeMeta, ProbeRecord, Verdict};

/// An infrastructure error (as opposed to a difference between backends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<ekabuild_wire::WireError> for Error {
    fn from(e: ekabuild_wire::WireError) -> Self {
        Self(format!("protocol: {e}"))
    }
}

/// The probe corpus and the host tools its builders use.
#[derive(Debug, Clone)]
pub struct Corpus {
    /// The corpus expression (`conformance/difftest/default.nix`).
    pub file: PathBuf,
    /// `--argstr shell`.
    pub shell: PathBuf,
    /// `--argstr coreutils`.
    pub coreutils: PathBuf,
    /// `--argstr utilLinux`: a util-linux prefix (`unshare`, `mount`) for
    /// the nested-namespace sandbox probe (concern 237); without it the
    /// corpus leaves that probe out.
    pub util_linux: Option<PathBuf>,
    /// Only these probes (all if empty).
    pub only: Vec<String>,
    /// `--arg sandbox true`: the corpus adds the sandbox probes.
    pub sandbox: bool,
}

impl Corpus {
    fn args(&self) -> Vec<String> {
        let mut args = vec![
            self.file.to_string_lossy().into_owned(),
            "--argstr".into(),
            "shell".into(),
            self.shell.to_string_lossy().into_owned(),
            "--argstr".into(),
            "coreutils".into(),
            self.coreutils.to_string_lossy().into_owned(),
            "--arg".into(),
            "sandbox".into(),
            if self.sandbox { "true" } else { "false" }.into(),
        ];
        if let Some(u) = &self.util_linux {
            args.extend([
                "--argstr".into(),
                "utilLinux".into(),
                u.to_string_lossy().into_owned(),
            ]);
        }
        args
    }
}

/// One backend's records, by probe name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendReport {
    pub backend: String,
    pub probes: BTreeMap<String, ProbeRecord>,
    /// `ekabuild-peers`: home's per-link counters after the probes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<peers::LinkReport>,
}

/// Per-probe wall-clock bound on a build (a hung daemon must not hang the
/// run; the corpus' own timeouts are a few seconds).
const PROBE_TIMEOUT: Duration = Duration::from_secs(300);

/// Runs every probe of `corpus` on `backend` in `run`, which must not
/// exist yet. Returns the manifest and the records; the run directory is
/// left in place for the caller to move or remove.
pub fn run_backend(
    backend: Backend,
    run: &RunDir,
    tools: &Tools,
    corpus: &Corpus,
    sandbox: bool,
) -> Result<(BTreeMap<String, ProbeMeta>, BackendReport), Error> {
    let shell = sandbox.then_some(corpus.shell.as_path());
    run.create(shell)?;
    let mesh = match backend {
        Backend::EkabuildPeers => Some(peers::Mesh::start(run, tools, &corpus.shell)?),
        _ => None,
    };
    let daemon = Daemon::start(backend, run, tools)?;
    let mut res = run_probes(backend, run, tools, corpus);
    if let (Some(mesh), Ok((_, report))) = (&mesh, &mut res) {
        let built = report
            .probes
            .values()
            .flat_map(|p| &p.results)
            .map(|r| r.outputs.len() as u64)
            .sum();
        report.links = Some(mesh.links(built)?);
    }
    drop(daemon);
    drop(mesh);
    res
}

fn run_probes(
    backend: Backend,
    run: &RunDir,
    tools: &Tools,
    corpus: &Corpus,
) -> Result<(BTreeMap<String, ProbeMeta>, BackendReport), Error> {
    let mut manifest = eval_manifest(run, tools, corpus)?;
    if !corpus.only.is_empty() {
        for n in &corpus.only {
            if !manifest.contains_key(n) {
                return Err(Error::new(format!("no probe named '{n}' in the corpus")));
            }
        }
        manifest.retain(|n, _| corpus.only.contains(n));
    }
    let names: Vec<String> = manifest.keys().cloned().collect();
    let drvs = instantiate(run, tools, corpus, &names)?;

    let store_dir = StoreDir::new(&run.store().to_string_lossy());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))?;
    let mut probes = BTreeMap::new();
    for (name, drv) in names.iter().zip(drvs) {
        let meta = &manifest[name];
        eprintln!("[{}] {name}", backend.name());
        let rec = rt
            .block_on(async {
                tokio::time::timeout(
                    PROBE_TIMEOUT,
                    build_probe(&run.socket(), &store_dir, &drv, meta),
                )
                .await
            })
            .map_err(|_| {
                Error::new(format!(
                    "probe '{name}' did not finish within {} s",
                    PROBE_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| {
                Error::new(format!(
                    "probe '{name}': {e}; daemon log:\n{}",
                    backend::tail(&run.daemon_log())
                ))
            })?;
        probes.insert(name.clone(), rec);
    }
    Ok((
        manifest,
        BackendReport {
            backend: backend.name().to_owned(),
            probes,
            links: None,
        },
    ))
}

/// `nix-instantiate --eval --strict --json <corpus> -A manifest`.
fn eval_manifest(
    run: &RunDir,
    tools: &Tools,
    corpus: &Corpus,
) -> Result<BTreeMap<String, ProbeMeta>, Error> {
    let mut args = vec!["--eval".into(), "--strict".into(), "--json".into()];
    args.extend(corpus.args());
    args.extend(["-A".into(), "manifest".into()]);
    let out = nix_instantiate(run, tools, &args)?;
    serde_json::from_str(&out).map_err(|e| Error::new(format!("corpus manifest: {e}")))
}

/// Instantiates `probes.<name>.drv` for each name, in order.
fn instantiate(
    run: &RunDir,
    tools: &Tools,
    corpus: &Corpus,
    names: &[String],
) -> Result<Vec<String>, Error> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = corpus.args();
    for n in names {
        args.push("-A".into());
        args.push(format!("probes.{n}.drv"));
    }
    let out = nix_instantiate(run, tools, &args)?;
    let drvs: Vec<String> = out.lines().map(str::to_owned).collect();
    if drvs.len() != names.len() {
        return Err(Error::new(format!(
            "nix-instantiate printed {} paths for {} probes:\n{out}",
            drvs.len(),
            names.len()
        )));
    }
    Ok(drvs)
}

fn nix_instantiate(run: &RunDir, tools: &Tools, args: &[String]) -> Result<String, Error> {
    let exe = tools.nix_bin.join("nix-instantiate");
    let out = Command::new(&exe)
        .args(args)
        .env_clear()
        .envs(run.client_env(tools))
        .current_dir(&run.root)
        .output()
        .map_err(|e| Error::new(format!("running '{}': {e}", exe.display())))?;
    if !out.status.success() {
        return Err(Error::new(format!(
            "nix-instantiate {} failed ({}):\n{}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    String::from_utf8(out.stdout).map_err(|_| Error::new("nix-instantiate printed non-UTF-8"))
}

async fn build_probe(
    socket: &Path,
    store_dir: &StoreDir,
    drv: &str,
    meta: &ProbeMeta,
) -> Result<ProbeRecord, Error> {
    let drv_path = store_dir
        .parse_path(drv)
        .map_err(|e| Error::new(format!("'{drv}': {e}")))?;
    let mut c = client::Client::connect(socket, store_dir).await?;
    if let Err(e) = c
        .set_options(client::probe_settings(meta.settings.clone()))
        .await?
    {
        return Err(Error::new(format!("SetOptions failed: {e}")));
    }
    let mut stderr = client::Stderr::default();
    let res = c
        .build_paths_with_results(
            vec![DerivedPath::built(drv_path, OutputsSpec::All)],
            &mut stderr,
        )
        .await?;
    let mut rec = ProbeRecord {
        drv_path: drv.to_owned(),
        op_error: None,
        results: Vec::new(),
        build_log: stderr.build_log,
    };
    match res {
        Err(e) => rec.op_error = Some(e),
        Ok(results) => {
            for r in &results {
                let mut rr = record::ResultRecord::new(r, store_dir);
                for out in rr.outputs.values_mut() {
                    let p = ekabuild_core::store_path::StorePath::from_base_name(&out.path)
                        .map_err(|e| Error::new(format!("output '{}': {e}", out.path)))?;
                    out.info = match c.query_path_info(&p).await? {
                        Ok(i) => i.as_ref().map(record::PathInfoRecord::new),
                        Err(e) => {
                            return Err(Error::new(format!(
                                "QueryPathInfo '{}' failed: {e}",
                                out.path
                            )));
                        }
                    };
                }
                rec.results.push(rr);
            }
        }
    }
    Ok(rec)
}

/// The comparison of two backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub reference: BackendReport,
    pub candidate: BackendReport,
    /// Probe name to verdict.
    pub verdicts: BTreeMap<String, Verdict>,
    /// Probes whose reference status differs from the corpus `expect`.
    pub expectation_failures: BTreeMap<String, String>,
}

impl Report {
    /// Compares `candidate` with `reference` under `manifest`.
    pub fn new(
        manifest: &BTreeMap<String, ProbeMeta>,
        reference: BackendReport,
        candidate: BackendReport,
    ) -> Self {
        let mut verdicts = BTreeMap::new();
        let mut expectation_failures = BTreeMap::new();
        for (name, meta) in manifest {
            let (Some(a), Some(b)) = (reference.probes.get(name), candidate.probes.get(name))
            else {
                verdicts.insert(
                    name.clone(),
                    Verdict::Different {
                        differences: vec!["probe missing from a backend".into()],
                    },
                );
                continue;
            };
            if a.status() != meta.expect {
                expectation_failures.insert(
                    name.clone(),
                    format!(
                        "expected {}, the reference gave {}{}",
                        meta.expect,
                        a.status(),
                        a.op_error
                            .as_deref()
                            .or(a.results.first().and_then(|r| r.error_msg.as_deref()))
                            .map(|m| format!(": {m}"))
                            .unwrap_or_default()
                    ),
                );
            }
            let remote = candidate.backend == Backend::EkabuildPeers.name();
            verdicts.insert(name.clone(), record::compare_with(meta, a, b, remote));
        }
        Self {
            reference,
            candidate,
            verdicts,
            expectation_failures,
        }
    }

    /// Counts of (same, unsupported, different).
    pub fn counts(&self) -> (usize, usize, usize) {
        let mut c = (0, 0, 0);
        for v in self.verdicts.values() {
            match v {
                Verdict::Same => c.0 += 1,
                Verdict::Unsupported => c.1 += 1,
                Verdict::Different { .. } => c.2 += 1,
            }
        }
        c
    }

    /// A human-readable summary.
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (name, v) in &self.verdicts {
            let status = |r: &BackendReport| {
                r.probes
                    .get(name)
                    .map_or("missing".to_owned(), |p| p.status().to_owned())
            };
            let line = match v {
                Verdict::Same => format!("same         {name} ({})", status(&self.reference)),
                Verdict::Unsupported => format!("unsupported  {name}"),
                Verdict::Different { .. } => format!(
                    "DIFFERENT    {name} (reference {}, candidate {})",
                    status(&self.reference),
                    status(&self.candidate)
                ),
            };
            s.push_str(&line);
            s.push('\n');
            if let Verdict::Different { differences } = v {
                for d in differences {
                    s.push_str("    ");
                    s.push_str(d);
                    s.push('\n');
                }
            }
        }
        for (name, f) in &self.expectation_failures {
            s.push_str(&format!("CORPUS       {name}: {f}\n"));
        }
        if let Some(l) = &self.candidate.links {
            s.push_str(&format!(
                "links: {} remote builds, {} paths ({} bytes) peer to peer, {} intermediate bytes \
                 relayed through home, {} relay fallbacks, {} outputs copied home, {} unchecked \
                 imports\n",
                l.remote_builds,
                l.peer_paths,
                l.peer_bytes,
                l.relayed_bytes,
                l.relay_fallbacks,
                l.fetched_paths,
                l.unchecked_imports
            ));
        }
        let (same, unsupported, different) = self.counts();
        s.push_str(&format!(
            "{} vs {}: {same} same, {unsupported} unsupported, {different} different, {} corpus expectation failures\n",
            self.reference.backend,
            self.candidate.backend,
            self.expectation_failures.len()
        ));
        s
    }
}

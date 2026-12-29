//! The nixpkgs differential sample (docs/m3-design.md §8 item 5b, the M3b
//! exit): real nixpkgs derivations built by the C++ daemon of the pin and
//! by ekabuildd, each serving a fresh relocated ("chroot") store with the
//! logical store dir `/nix/store`, so that inputs come from a binary cache.
//!
//! Per backend, in `<work>/<backend>`:
//!
//! 1. start the daemon on a socket, serving `--store <root>/chroot` with
//!    `sandbox = true` (no fallback), the same `/bin/sh`, `cores` and
//!    `max-jobs`, and the substituters;
//! 2. instantiate every sample attribute with the pinned `nix-instantiate`
//!    through it;
//! 3. realise every input derivation output of the sample by substitution
//!    only (`max-jobs = 0` for that request), except outputs of sampled
//!    derivations;
//! 4. build the sample with substitution off (`BuildPathsWithResults`,
//!    `keep-going`), and record each output's narHash.
//!
//! The backends' narHashes are then compared per output. With
//! `--check-mismatches`, a mismatching derivation is rebuilt by the C++
//! daemon (`--check`) to tell an upstream non-determinism from an
//! ekabuild bug. With `--cache-hashes`, the narHash the cache has for each
//! output (Hydra's build) is shown too.
//!
//! A sampled derivation whose outputs became valid while its siblings'
//! inputs were substituted (a runtime dependency of another input) is not
//! built; it is reported as skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use ekabuild_core::derivation::{Derivation, ExperimentalFeatures, name_from_path};
use ekabuild_core::derived_path::{DerivedPath, OutputsSpec};
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_wire::daemon::{ClientSettings, Verbosity};
use ekabuild_wire::worker::BuildMode;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::backend::{Backend, Daemon, DaemonArgs, Tools, io, make_writable};
use crate::client::{Client, Stderr};
use crate::record::{PathInfoRecord, ResultRecord};

/// The sample and how to build it.
#[derive(Debug, Clone)]
pub struct SampleConfig {
    /// The sample expression (`conformance/difftest/nixpkgs-sample.nix`):
    /// a function of `{ nixpkgs, system }` to an attribute set with
    /// `packages` (attribute name to derivation) and
    /// `knownNonReproducible` (a list of attribute names).
    pub sample: PathBuf,
    /// The nixpkgs source tree.
    pub nixpkgs: PathBuf,
    /// Only these attributes (all if empty).
    pub only: Vec<String>,
    /// `/bin/sh` in both sandboxes (a static busybox).
    pub sandbox_shell: PathBuf,
    /// `substituters`.
    pub substituters: String,
    /// `trusted-public-keys`.
    pub trusted_public_keys: String,
    /// `max-jobs` of both daemons.
    pub max_jobs: u32,
    /// `cores` of both daemons.
    pub cores: u32,
    /// Rebuild mismatching derivations with the C++ daemon (`--check`).
    pub check_mismatches: bool,
    /// Ask the first substituter for each output's narHash.
    pub cache_hashes: bool,
    /// `NAME=VALUE` lines added to ekabuildd's `nix.conf` only (e.g.
    /// `fod-network=pasta`, Decision 27's validation).
    pub ekabuild_options: Vec<String>,
    /// Keep the stores.
    pub keep: bool,
    /// Chain mode (`--chain`, the stdenv bootstrap chain): build the whole
    /// derivation closure of the sample, substituting only the outputs of
    /// fixed-output derivations; compare every non-FOD derivation.
    pub chain: bool,
    /// Timeout of each phase (substitution, build, `--check`).
    pub phase_timeout: Duration,
    /// Chain mode: reuse a backend's store kept (`--keep`) by an earlier
    /// run of the same chain in the same work directory; outputs valid
    /// there count as built (their results are `AlreadyValid`, without
    /// timings). For resuming after an interrupted run.
    pub reuse: bool,
}

/// One built (or not) sample derivation on one backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleBuild {
    pub drv_path: String,
    /// `Built`, a failure status, `Skipped` (valid before the build) or
    /// `Missing` (no result).
    pub status: String,
    pub error_msg: Option<String>,
    /// Output name to path info.
    pub outputs: BTreeMap<String, Option<PathInfoRecord>>,
    /// Output name to store path.
    pub output_paths: BTreeMap<String, String>,
    /// Wall-clock seconds of the build (`stopTime - startTime`).
    pub seconds: i64,
    /// Chain mode: the keys of the input derivations in the chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<String>,
}

/// One backend's run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleBackendReport {
    pub backend: String,
    /// Attribute name to its build.
    pub builds: BTreeMap<String, SampleBuild>,
    /// Input outputs that were not substituted (then built with the
    /// sample, e.g. trivial builders with `allowSubstitutes = false`).
    pub input_failures: Vec<String>,
    /// Seconds spent substituting the inputs and building the sample.
    pub substitute_seconds: f64,
    pub build_seconds: f64,
    /// Chain mode: fixed-output derivations in the closure, and how many
    /// of their outputs were substituted (the others were built).
    #[serde(default)]
    pub fods: usize,
    #[serde(default)]
    pub fods_substituted: usize,
    /// Chain mode with `reuse`: derivations whose outputs were valid from
    /// the earlier run (compared, not rebuilt).
    #[serde(default)]
    pub reused: usize,
}

/// The verdict for one attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "verdict")]
pub enum SampleVerdict {
    /// Both built it, with the same narHash for every output.
    Same,
    /// Both built it; some output differs.
    Different {
        outputs: Vec<String>,
        /// The C++ daemon's `--check` rebuild: `Some(true)` if it found
        /// the build non-deterministic itself.
        cpp_check_nondeterministic: Option<bool>,
        known_non_reproducible: bool,
        /// Chain mode: derivations in this one's input closure that differ
        /// too (their outputs are inputs here, so the difference may be
        /// inherited).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        differing_inputs: Vec<String>,
    },
    /// Only one backend built it, or neither did.
    Failed { cpp: String, ekabuild: String },
    /// Not built (valid before its build on some backend).
    Skipped,
}

/// The comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleReport {
    pub cpp: SampleBackendReport,
    pub ekabuild: SampleBackendReport,
    pub verdicts: BTreeMap<String, SampleVerdict>,
    /// Output path to the cache's narHash (`--cache-hashes`).
    pub cache_hashes: BTreeMap<String, Option<String>>,
}

impl SampleReport {
    /// (same, different, failed, skipped) counts, and differences not in
    /// the known non-reproducible list.
    pub fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let mut c = (0, 0, 0, 0, 0);
        for v in self.verdicts.values() {
            match v {
                SampleVerdict::Same => c.0 += 1,
                SampleVerdict::Different {
                    known_non_reproducible,
                    ..
                } => {
                    c.1 += 1;
                    if !known_non_reproducible {
                        c.4 += 1;
                    }
                }
                SampleVerdict::Failed { .. } => c.2 += 1,
                SampleVerdict::Skipped => c.3 += 1,
            }
        }
        c
    }

    /// Whether ekabuild failed something the C++ daemon built.
    pub fn ekabuild_only_failures(&self) -> usize {
        self.verdicts
            .values()
            .filter(|v| matches!(v, SampleVerdict::Failed { cpp, ekabuild } if cpp == "Built" && ekabuild != "Built"))
            .count()
    }

    /// A human-readable summary.
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (name, v) in &self.verdicts {
            let secs = |r: &SampleBackendReport| r.builds.get(name).map_or(0, |b| b.seconds);
            match v {
                SampleVerdict::Same => s.push_str(&format!(
                    "same         {name} ({} s / {} s)\n",
                    secs(&self.cpp),
                    secs(&self.ekabuild)
                )),
                SampleVerdict::Skipped => s.push_str(&format!("skipped      {name}\n")),
                SampleVerdict::Failed { cpp, ekabuild } => {
                    s.push_str(&format!(
                        "FAILED       {name} (cpp {cpp}, ekabuild {ekabuild})\n"
                    ));
                    for (who, r) in [("cpp", &self.cpp), ("ekabuild", &self.ekabuild)] {
                        if let Some(m) = r.builds.get(name).and_then(|b| b.error_msg.as_deref()) {
                            let tail: Vec<&str> = m.lines().rev().take(6).collect();
                            for l in tail.into_iter().rev() {
                                s.push_str(&format!("    {who}: {l}\n"));
                            }
                        }
                    }
                }
                SampleVerdict::Different {
                    outputs,
                    cpp_check_nondeterministic,
                    known_non_reproducible,
                    differing_inputs,
                } => {
                    s.push_str(&format!(
                        "DIFFERENT    {name}{}{}\n",
                        match cpp_check_nondeterministic {
                            Some(true) => " (the C++ daemon is not deterministic either)",
                            Some(false) => " (the C++ daemon rebuilt it identically)",
                            None => "",
                        },
                        if *known_non_reproducible {
                            " [known non-reproducible]"
                        } else {
                            ""
                        }
                    ));
                    if !differing_inputs.is_empty() {
                        // The differing inputs that differ on their own
                        // (no differing inputs themselves).
                        let roots: Vec<&str> = differing_inputs
                            .iter()
                            .filter(|d| {
                                matches!(
                                    self.verdicts.get(*d),
                                    Some(SampleVerdict::Different { differing_inputs, .. })
                                        if differing_inputs.is_empty()
                                )
                            })
                            .map(String::as_str)
                            .collect();
                        s.push_str(&format!(
                            "    {} differing inputs; first differing: {}\n",
                            differing_inputs.len(),
                            roots.join(", ")
                        ));
                    }
                    for o in outputs {
                        let h = |r: &SampleBackendReport| {
                            r.builds
                                .get(name)
                                .and_then(|b| b.outputs.get(o).cloned().flatten())
                                .map_or("-".to_owned(), |i| i.nar_hash)
                        };
                        s.push_str(&format!(
                            "    {o}: cpp {} ekabuild {}\n",
                            h(&self.cpp),
                            h(&self.ekabuild)
                        ));
                        if let Some(p) = self
                            .cpp
                            .builds
                            .get(name)
                            .and_then(|b| b.output_paths.get(o))
                            && let Some(Some(c)) = self.cache_hashes.get(p)
                        {
                            s.push_str(&format!("    {o}: cache {c}\n"));
                        }
                    }
                }
            }
        }
        if !self.cache_hashes.is_empty() {
            let mut matched = 0;
            let mut total = 0;
            for b in self.cpp.builds.values() {
                for (o, p) in &b.output_paths {
                    if let (Some(Some(c)), Some(Some(i))) =
                        (self.cache_hashes.get(p), b.outputs.get(o))
                    {
                        total += 1;
                        matched += usize::from(*c == i.nar_hash);
                    }
                }
            }
            s.push_str(&format!(
                "cache.nixos.org has the C++ daemon's narHash for {matched} of {total} outputs\n"
            ));
        }
        for (who, r) in [("cpp", &self.cpp), ("ekabuild", &self.ekabuild)] {
            if !r.input_failures.is_empty() {
                s.push_str(&format!(
                    "{who}: {} inputs were not substituted (built with the sample, e.g. \
                     `allowSubstitutes = false`): {}\n",
                    r.input_failures.len(),
                    r.input_failures.join(", ")
                ));
            }
            if r.reused > 0 {
                s.push_str(&format!(
                    "{who}: {} derivations reused from an earlier run (not rebuilt)\n",
                    r.reused
                ));
            }
            if r.fods > 0 {
                s.push_str(&format!(
                    "{who}: {} fixed-output derivations, {} substituted, the others built\n",
                    r.fods, r.fods_substituted
                ));
            }
            s.push_str(&format!(
                "{who}: inputs substituted in {:.0} s, sample built in {:.0} s\n",
                r.substitute_seconds, r.build_seconds
            ));
        }
        let (same, different, failed, skipped, unexpected) = self.counts();
        s.push_str(&format!(
            "nixpkgs sample: {same} same, {different} different ({unexpected} not known \
             non-reproducible), {failed} failed ({} only with ekabuild), {skipped} skipped\n",
            self.ekabuild_only_failures()
        ));
        s
    }
}

/// The layout of one backend's run.
struct SampleRun {
    root: PathBuf,
}

impl SampleRun {
    fn chroot(&self) -> PathBuf {
        self.root.join("chroot")
    }
    fn socket(&self) -> PathBuf {
        self.root.join("socket")
    }
    fn real_store(&self) -> PathBuf {
        self.chroot().join("nix/store")
    }

    fn env(&self, tools: &Tools) -> Vec<(String, String)> {
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let home = self.root.join("home");
        let mut env = crate::backend::log_env();
        env.extend([
            ("PATH".into(), s(tools.nix_bin.clone())),
            ("HOME".into(), s(home.clone())),
            ("XDG_CONFIG_HOME".into(), s(home.join(".config"))),
            ("XDG_CACHE_HOME".into(), s(home.join(".cache"))),
            ("XDG_DATA_HOME".into(), s(home.join(".local/share"))),
            ("XDG_STATE_HOME".into(), s(home.join(".local/state"))),
            ("TMPDIR".into(), s(self.root.join("tmp"))),
            // The daemons' own state (not the served store's, which is
            // below the chroot).
            ("NIX_STATE_DIR".into(), s(self.root.join("state"))),
            ("NIX_LOG_DIR".into(), s(self.root.join("state/log"))),
            ("NIX_CONF_DIR".into(), s(self.root.join("etc"))),
            ("NIX_USER_CONF_FILES".into(), String::new()),
            ("NIX_DAEMON_SOCKET_PATH".into(), s(self.socket())),
            (
                "EKABUILD_STATE_DIR".into(),
                s(self.root.join("state/ekabuild")),
            ),
        ]);
        env
    }

    fn create(&self, backend: Backend, cfg: &SampleConfig) -> Result<(), Error> {
        for d in ["etc", "home", "tmp", "state", "chroot"] {
            let p = self.root.join(d);
            std::fs::create_dir_all(&p).map_err(|e| io(&p, e))?;
        }
        let mut conf = format!(
            "build-users-group =\n\
             sandbox = true\n\
             sandbox-fallback = false\n\
             sandbox-paths = /bin/sh={}\n\
             substituters = {}\n\
             trusted-public-keys = {}\n\
             trusted-users = *\n\
             experimental-features = nix-command\n\
             max-jobs = {}\n\
             cores = {}\n\
             max-substitution-jobs = 16\n",
            cfg.sandbox_shell.display(),
            cfg.substituters,
            cfg.trusted_public_keys,
            cfg.max_jobs,
            cfg.cores
        );
        if backend != Backend::Cpp {
            for o in &cfg.ekabuild_options {
                if let Some((k, v)) = o.split_once('=') {
                    conf.push_str(&format!("{} = {}\n", k.trim(), v.trim()));
                }
            }
        }
        let p = self.root.join("etc/nix.conf");
        std::fs::write(&p, conf).map_err(|e| io(&p, e))
    }

    fn start(&self, backend: Backend, tools: &Tools) -> Result<Daemon, Error> {
        let chroot = self.chroot().to_string_lossy().into_owned();
        let mut env = self.env(tools);
        let mut extra_args = Vec::new();
        match backend {
            // Its workers ignore `--store` in socket mode; `NIX_REMOTE` is
            // the default of the `store` setting.
            Backend::Cpp => env.push(("NIX_REMOTE".into(), chroot)),
            // The sample has no peers variant: `ekabuild-peers` is the
            // home daemon alone here.
            Backend::Ekabuild | Backend::EkabuildPeers => {
                extra_args = vec!["--store".into(), chroot];
            }
        }
        Daemon::spawn(
            backend,
            tools,
            &DaemonArgs {
                env,
                cwd: self.root.clone(),
                socket: self.socket(),
                log: self.root.join("daemon.log"),
                extra_args,
            },
        )
    }

    /// Runs a pinned C++ client command against the daemon.
    fn client(&self, tools: &Tools, exe: &str, args: &[String]) -> Result<String, Error> {
        let path = tools.nix_bin.join(exe);
        let mut env = self.env(tools);
        env.push((
            "NIX_REMOTE".into(),
            format!("unix://{}", self.socket().display()),
        ));
        let out = Command::new(&path)
            .args(args)
            .env_clear()
            .envs(env)
            .current_dir(&self.root)
            .output()
            .map_err(|e| Error::new(format!("running '{}': {e}", path.display())))?;
        if !out.status.success() {
            return Err(Error::new(format!(
                "{exe} {} failed ({}):\n{}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        String::from_utf8(out.stdout).map_err(|_| Error::new(format!("{exe} printed non-UTF-8")))
    }

    fn remove(&self) {
        if self.root.exists() {
            make_writable(&self.root);
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

fn sample_args(cfg: &SampleConfig) -> Vec<String> {
    vec![
        cfg.sample.to_string_lossy().into_owned(),
        "--arg".into(),
        "nixpkgs".into(),
        cfg.nixpkgs.to_string_lossy().into_owned(),
    ]
}

fn settings(max_jobs: u32, cores: u32, substitute: bool) -> ClientSettings {
    ClientSettings {
        keep_failed: false,
        keep_going: true,
        try_fallback: false,
        verbosity: Verbosity::Error,
        max_build_jobs: max_jobs,
        max_silent_time: 0,
        verbose_build: false,
        build_cores: cores,
        use_substitutes: substitute,
        overrides: BTreeMap::new(),
    }
}

/// The attributes of the sample and the known non-reproducible ones.
fn eval_names(
    run: &SampleRun,
    tools: &Tools,
    cfg: &SampleConfig,
) -> Result<(Vec<String>, BTreeSet<String>), Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Manifest {
        names: Vec<String>,
        known_non_reproducible: Vec<String>,
    }
    let mut args = vec!["--eval".into(), "--strict".into(), "--json".into()];
    args.extend(sample_args(cfg));
    args.extend(["-A".into(), "manifest".into()]);
    let out = run.client(tools, "nix-instantiate", &args)?;
    let m: Manifest =
        serde_json::from_str(&out).map_err(|e| Error::new(format!("sample manifest: {e}")))?;
    let mut names = m.names;
    if !cfg.only.is_empty() {
        for n in &cfg.only {
            if !names.contains(n) {
                return Err(Error::new(format!("no attribute '{n}' in the sample")));
            }
        }
        names.retain(|n| cfg.only.contains(n));
    }
    Ok((names, m.known_non_reproducible.into_iter().collect()))
}

async fn connect(run: &SampleRun, sd: &StoreDir, s: ClientSettings) -> Result<Client, Error> {
    let mut c = Client::connect(&run.socket(), sd).await?;
    if let Err(e) = c.set_options(s).await? {
        return Err(Error::new(format!("SetOptions failed: {e}")));
    }
    Ok(c)
}

/// Steps 1-4 for one backend. Returns the report and the drv paths.
fn run_one(
    backend: Backend,
    run: &SampleRun,
    tools: &Tools,
    cfg: &SampleConfig,
    names: &[String],
) -> Result<SampleBackendReport, Error> {
    let sd = StoreDir::default();
    let mut report = SampleBackendReport {
        backend: backend.name().to_owned(),
        ..SampleBackendReport::default()
    };
    eprintln!(
        "[{}] instantiating {} attributes",
        backend.name(),
        names.len()
    );
    let mut args = sample_args(cfg);
    for n in names {
        args.push("-A".into());
        args.push(format!("packages.{n}"));
    }
    let out = run.client(tools, "nix-instantiate", &args)?;
    let drvs: Vec<String> = out.lines().map(str::to_owned).collect();
    if drvs.len() != names.len() {
        return Err(Error::new(format!(
            "nix-instantiate printed {} paths for {} attributes",
            drvs.len(),
            names.len()
        )));
    }
    let mut parsed = BTreeMap::new();
    for (name, d) in names.iter().zip(&drvs) {
        let p = sd
            .parse_path(d.split('!').next().unwrap_or(d))
            .map_err(|e| Error::new(format!("'{d}': {e}")))?;
        let text = std::fs::read(run.real_store().join(p.base_name()))
            .map_err(|e| io(&run.real_store().join(p.base_name()), e))?;
        let drv_name = name_from_path(&p).map_err(|e| Error::new(e.to_string()))?;
        let drv = Derivation::parse_aterm(&sd, &text, drv_name, ExperimentalFeatures::ALL)
            .map_err(|e| Error::new(format!("'{d}': {e}")))?;
        parsed.insert(name.clone(), (p, drv));
    }
    if cfg.chain {
        let roots: Vec<StorePath> = parsed.values().map(|(p, _)| p.clone()).collect();
        return run_chain(backend, run, cfg, &roots, report);
    }
    let sampled: BTreeSet<StorePath> = parsed.values().map(|(p, _)| p.clone()).collect();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))?;
    rt.block_on(async {
        // Inputs, by substitution only.
        let mut inputs: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
        for (_, drv) in parsed.values() {
            for (d, node) in &drv.inputs.drvs {
                if !sampled.contains(d) {
                    inputs
                        .entry(d.clone())
                        .or_default()
                        .extend(node.outputs.iter().cloned());
                }
            }
        }
        let targets: Vec<DerivedPath> = inputs
            .into_iter()
            .map(|(d, outs)| DerivedPath::built(d, OutputsSpec::Names(outs)))
            .collect();
        eprintln!(
            "[{}] substituting {} input derivations' outputs",
            backend.name(),
            targets.len()
        );
        let t0 = Instant::now();
        let mut c = connect(run, &sd, settings(0, cfg.cores, true)).await?;
        let res = tokio::time::timeout(
            cfg.phase_timeout,
            c.build_paths_with_results(targets, &mut Stderr::default()),
        )
        .await
        .map_err(|_| Error::new("substituting the inputs timed out"))??;
        report.substitute_seconds = t0.elapsed().as_secs_f64();
        match res {
            Err(e) => report.input_failures.push(e),
            Ok(results) => {
                for r in results {
                    if matches!(
                        r.result.outcome,
                        ekabuild_core::build_result::BuildOutcome::Failure(_)
                    ) {
                        report.input_failures.push(r.path.render_with(&sd));
                    }
                }
            }
        }

        // Which sampled outputs are valid already (skipped).
        let mut to_build = Vec::new();
        let mut keys = Vec::new();
        for (name, (p, drv)) in &parsed {
            let mut valid = false;
            for (oname, o) in &drv.outputs {
                if let Ok(Some(op)) = o.path(&sd, &drv.name, oname)
                    && let Ok(Some(_)) = c.query_path_info(&op).await?
                {
                    valid = true;
                }
            }
            if valid {
                report.builds.insert(
                    name.clone(),
                    SampleBuild {
                        drv_path: sd.display(p),
                        status: "Skipped".into(),
                        ..SampleBuild::default()
                    },
                );
            } else {
                to_build.push(DerivedPath::built(p.clone(), OutputsSpec::All));
                keys.push(name.clone());
            }
        }

        eprintln!(
            "[{}] building {} derivations",
            backend.name(),
            to_build.len()
        );
        let t0 = Instant::now();
        let mut c = connect(run, &sd, settings(cfg.max_jobs, cfg.cores, false)).await?;
        let res = tokio::time::timeout(
            cfg.phase_timeout,
            c.build_paths_with_results(to_build, &mut Stderr::default()),
        )
        .await
        .map_err(|_| Error::new("building the sample timed out"))??;
        report.build_seconds = t0.elapsed().as_secs_f64();
        let results = match res {
            Ok(r) => r,
            Err(e) => {
                for name in &keys {
                    report.builds.insert(
                        name.clone(),
                        SampleBuild {
                            drv_path: sd.display(&parsed[name].0),
                            status: "Missing".into(),
                            error_msg: Some(e.clone()),
                            ..SampleBuild::default()
                        },
                    );
                }
                return Ok::<_, Error>(());
            }
        };
        let mut by_drv: BTreeMap<String, ekabuild_core::build_result::KeyedBuildResult> =
            BTreeMap::new();
        for r in results {
            by_drv.insert(r.path.render_with(&sd), r);
        }
        for name in &keys {
            let (p, _) = &parsed[name];
            let key = DerivedPath::built(p.clone(), OutputsSpec::All).render_with(&sd);
            let Some(r) = by_drv.get(&key) else {
                report.builds.insert(
                    name.clone(),
                    SampleBuild {
                        drv_path: sd.display(p),
                        status: "Missing".into(),
                        ..SampleBuild::default()
                    },
                );
                continue;
            };
            let rec = ResultRecord::new(r, &sd);
            let mut b = SampleBuild {
                drv_path: sd.display(p),
                status: rec.status.clone(),
                error_msg: rec.error_msg.clone(),
                seconds: r.result.timings.stop_time - r.result.timings.start_time,
                ..SampleBuild::default()
            };
            for (o, out) in &rec.outputs {
                let op = StorePath::from_base_name(&out.path)
                    .map_err(|e| Error::new(format!("output '{}': {e}", out.path)))?;
                b.output_paths.insert(o.clone(), sd.display(&op));
                let info = c
                    .query_path_info(&op)
                    .await?
                    .map_err(|e| Error::new(format!("QueryPathInfo: {e}")))?;
                b.outputs
                    .insert(o.clone(), info.as_ref().map(PathInfoRecord::new));
            }
            report.builds.insert(name.clone(), b);
        }
        Ok(())
    })?;
    Ok(report)
}

/// Reads and parses a derivation of the run's store.
fn read_drv(run: &SampleRun, sd: &StoreDir, p: &StorePath) -> Result<Derivation, Error> {
    let file = run.real_store().join(p.base_name());
    let text = std::fs::read(&file).map_err(|e| io(&file, e))?;
    let drv_name = name_from_path(p).map_err(|e| Error::new(e.to_string()))?;
    Derivation::parse_aterm(sd, &text, drv_name, ExperimentalFeatures::ALL)
        .map_err(|e| Error::new(format!("'{}': {e}", sd.display(p))))
}

/// The key of a chain derivation in the report: its drv base name.
fn chain_key(p: &StorePath) -> String {
    p.base_name().to_owned()
}

/// Chain mode (`--chain`) for one backend: the whole derivation closure of
/// `roots` is built with substitution off, after substituting the outputs
/// of its fixed-output derivations only (by output path, so that a missing
/// one is not built here and nothing else is substituted). FODs that were
/// not substituted are built with the chain (fetched, or built from the
/// chain's own tools). Every derivation is a target of one
/// `BuildPathsWithResults` (`keep-going`), so each gets its own result.
fn run_chain(
    backend: Backend,
    run: &SampleRun,
    cfg: &SampleConfig,
    roots: &[StorePath],
    mut report: SampleBackendReport,
) -> Result<SampleBackendReport, Error> {
    let sd = StoreDir::default();
    // The closure, by input derivations.
    let mut drvs: BTreeMap<StorePath, Derivation> = BTreeMap::new();
    let mut todo: Vec<StorePath> = roots.to_vec();
    while let Some(p) = todo.pop() {
        if drvs.contains_key(&p) {
            continue;
        }
        let drv = read_drv(run, &sd, &p)?;
        todo.extend(drv.inputs.drvs.keys().cloned());
        drvs.insert(p, drv);
    }
    let mut fod_outputs = Vec::new();
    let mut fods = BTreeSet::new();
    for (p, drv) in &drvs {
        let fixed = drv
            .drv_type()
            .map_err(|e| Error::new(format!("'{}': {e}", sd.display(p))))?
            .is_fixed();
        if fixed {
            fods.insert(p.clone());
            for (oname, o) in &drv.outputs {
                if let Ok(Some(op)) = o.path(&sd, &drv.name, oname) {
                    fod_outputs.push(op);
                }
            }
        }
    }
    report.fods = fods.len();
    eprintln!(
        "[{}] chain: {} derivations, {} fixed-output",
        backend.name(),
        drvs.len(),
        fods.len()
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))?;
    rt.block_on(async {
        eprintln!(
            "[{}] substituting {} fixed outputs",
            backend.name(),
            fod_outputs.len()
        );
        let t0 = Instant::now();
        let mut c = connect(run, &sd, settings(0, cfg.cores, true)).await?;
        let targets: Vec<DerivedPath> = fod_outputs
            .iter()
            .cloned()
            .map(DerivedPath::Opaque)
            .collect();
        let res = tokio::time::timeout(
            cfg.phase_timeout,
            c.build_paths_with_results(targets, &mut Stderr::default()),
        )
        .await
        .map_err(|_| Error::new("substituting the fixed outputs timed out"))??;
        report.substitute_seconds = t0.elapsed().as_secs_f64();
        if let Err(e) = res {
            report.input_failures.push(e);
        }
        for op in &fod_outputs {
            if let Ok(Some(_)) = c.query_path_info(op).await? {
                report.fods_substituted += 1;
            } else {
                report.input_failures.push(sd.display(op));
            }
        }

        // Everything else is built; an output valid already is skipped.
        let mut to_build = Vec::new();
        for (p, drv) in &drvs {
            if fods.contains(p) {
                continue;
            }
            let mut valid = false;
            for (oname, o) in &drv.outputs {
                if let Ok(Some(op)) = o.path(&sd, &drv.name, oname)
                    && let Ok(Some(_)) = c.query_path_info(&op).await?
                {
                    valid = true;
                }
            }
            let skipped = valid && !cfg.reuse;
            let build = SampleBuild {
                drv_path: sd.display(p),
                status: if skipped { "Skipped" } else { "Missing" }.into(),
                inputs: drv
                    .inputs
                    .drvs
                    .keys()
                    .filter(|d| !fods.contains(*d))
                    .map(chain_key)
                    .collect(),
                ..SampleBuild::default()
            };
            if !skipped {
                to_build.push(p.clone());
            }
            report.builds.insert(chain_key(p), build);
        }
        // The FODs are targets too: the ones not substituted are built
        // here (the others are already valid).
        let targets: Vec<DerivedPath> = to_build
            .iter()
            .chain(&fods)
            .map(|p| DerivedPath::built(p.clone(), OutputsSpec::All))
            .collect();
        eprintln!(
            "[{}] building {} derivations ({} targets)",
            backend.name(),
            to_build.len(),
            targets.len()
        );
        let t0 = Instant::now();
        let mut c = connect(run, &sd, settings(cfg.max_jobs, cfg.cores, false)).await?;
        let res = tokio::time::timeout(
            cfg.phase_timeout,
            c.build_paths_with_results(targets, &mut Stderr::default()),
        )
        .await
        .map_err(|_| Error::new("building the chain timed out"))??;
        report.build_seconds = t0.elapsed().as_secs_f64();
        let results = match res {
            Ok(r) => r,
            Err(e) => {
                for p in &to_build {
                    if let Some(b) = report.builds.get_mut(&chain_key(p)) {
                        b.error_msg = Some(e.clone());
                    }
                }
                return Ok::<_, Error>(());
            }
        };
        let mut by_drv: BTreeMap<String, ekabuild_core::build_result::KeyedBuildResult> =
            BTreeMap::new();
        for r in results {
            by_drv.insert(r.path.render_with(&sd), r);
        }
        for p in &to_build {
            let key = DerivedPath::built(p.clone(), OutputsSpec::All).render_with(&sd);
            let Some(r) = by_drv.get(&key) else {
                continue;
            };
            let rec = ResultRecord::new(r, &sd);
            let Some(b) = report.builds.get_mut(&chain_key(p)) else {
                continue;
            };
            b.status = rec.status.clone();
            if cfg.reuse && b.status == "AlreadyValid" {
                b.status = "Built".into();
                report.reused += 1;
            }
            b.error_msg = rec.error_msg.clone();
            b.seconds = r.result.timings.stop_time - r.result.timings.start_time;
            for (o, out) in &rec.outputs {
                let op = StorePath::from_base_name(&out.path)
                    .map_err(|e| Error::new(format!("output '{}': {e}", out.path)))?;
                b.output_paths.insert(o.clone(), sd.display(&op));
                let info = c
                    .query_path_info(&op)
                    .await?
                    .map_err(|e| Error::new(format!("QueryPathInfo: {e}")))?;
                b.outputs
                    .insert(o.clone(), info.as_ref().map(PathInfoRecord::new));
            }
        }
        Ok(())
    })?;
    Ok(report)
}

/// Whether `key` (an attribute, or in chain mode a drv base name) is in
/// the known non-reproducible list, which in chain mode may also name a
/// derivation by its name (every derivation of that name).
fn is_known(known: &BTreeSet<String>, key: &str) -> bool {
    known.contains(key)
        || key
            .strip_suffix(".drv")
            .and_then(|k| k.split_once('-'))
            .is_some_and(|(_, name)| known.contains(name))
}

/// Chain mode: for each key, every other key in its input closure.
fn input_closures(builds: &BTreeMap<String, SampleBuild>) -> BTreeMap<String, BTreeSet<String>> {
    fn visit(
        k: &str,
        builds: &BTreeMap<String, SampleBuild>,
        memo: &mut BTreeMap<String, BTreeSet<String>>,
    ) -> BTreeSet<String> {
        if let Some(c) = memo.get(k) {
            return c.clone();
        }
        let mut c = BTreeSet::new();
        for i in builds
            .get(k)
            .map(|b| b.inputs.as_slice())
            .unwrap_or_default()
        {
            c.insert(i.clone());
            c.extend(visit(i, builds, memo));
        }
        memo.insert(k.to_owned(), c.clone());
        c
    }
    let mut memo = BTreeMap::new();
    for k in builds.keys() {
        visit(k, builds, &mut memo);
    }
    memo
}

/// `--check` builds of `drvs` with the C++ daemon on its own store: which
/// ones it finds non-deterministic itself.
fn cpp_check(
    run: &SampleRun,
    tools: &Tools,
    cfg: &SampleConfig,
    drvs: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, bool>, Error> {
    let sd = StoreDir::default();
    let _daemon = run.start(Backend::Cpp, tools)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))?;
    rt.block_on(async {
        let mut c = connect(
            run,
            &sd,
            settings(cfg.max_jobs, cfg.cores, false),
        )
        .await?;
        let mut targets = Vec::new();
        for d in drvs.values() {
            let p = sd
                .parse_path(d)
                .map_err(|e| Error::new(format!("'{d}': {e}")))?;
            targets.push(DerivedPath::built(p, OutputsSpec::All));
        }
        eprintln!("[cpp] --check of {} derivations", targets.len());
        let res = tokio::time::timeout(
            cfg.phase_timeout,
            c.build_paths_with_results_mode(targets, BuildMode::Check, &mut Stderr::default()),
        )
        .await
        .map_err(|_| Error::new("--check timed out"))??
        .map_err(|e| Error::new(format!("--check: {e}")))?;
        let mut out = BTreeMap::new();
        for (name, d) in drvs {
            let key = sd
                .parse_path(d)
                .map(|p| DerivedPath::built(p, OutputsSpec::All).render_with(&sd))
                .unwrap_or_default();
            let nondet = res.iter().find(|r| r.path.render_with(&sd) == key).map(|r| {
                matches!(
                        &r.result.outcome,
                        ekabuild_core::build_result::BuildOutcome::Failure(f)
                            if f.is_non_deterministic
                                || f.status == ekabuild_core::build_result::BuildFailureStatus::NotDeterministic
                    )
            });
            if let Some(n) = nondet {
                out.insert(name.clone(), n);
            }
        }
        Ok(out)
    })
}

/// The narHash the first substituter has for `path`, via the pinned
/// `nix path-info`.
fn cache_hash(run: &SampleRun, tools: &Tools, cfg: &SampleConfig, path: &str) -> Option<String> {
    let cache = cfg.substituters.split_whitespace().next()?;
    let out = run
        .client(
            tools,
            "nix",
            &[
                "path-info".into(),
                "--json".into(),
                "--store".into(),
                cache.into(),
                path.into(),
            ],
        )
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    let entry = match &v {
        serde_json::Value::Object(m) => m.get(path).cloned(),
        serde_json::Value::Array(a) => a.first().cloned(),
        _ => None,
    }?;
    entry.get("narHash")?.as_str().map(str::to_owned)
}

/// Runs the sample on both backends under `work` and compares them.
pub fn run_sample(tools: &Tools, cfg: &SampleConfig, work: &Path) -> Result<SampleReport, Error> {
    let runs = [
        (
            Backend::Cpp,
            SampleRun {
                root: work.join("cpp"),
            },
        ),
        (
            Backend::Ekabuild,
            SampleRun {
                root: work.join("ekabuild"),
            },
        ),
    ];
    let mut reports = Vec::new();
    let mut known = BTreeSet::new();
    for (backend, run) in &runs {
        if !(cfg.chain && cfg.reuse) {
            run.remove();
        }
        run.create(*backend, cfg)?;
        let daemon = run.start(*backend, tools)?;
        let (names, k) = eval_names(run, tools, cfg)?;
        known = k;
        let r = run_one(*backend, run, tools, cfg, &names).map_err(|e| {
            Error::new(format!(
                "{e}; daemon log:\n{}",
                crate::backend::tail(&run.root.join("daemon.log"))
            ))
        })?;
        drop(daemon);
        // Nothing reads a store again unless kept or checked (`--check`
        // runs on the C++ store): free its disk before the next backend.
        if !cfg.keep && !cfg.check_mismatches {
            let chroot = run.chroot();
            make_writable(&chroot);
            let _ = std::fs::remove_dir_all(&chroot);
        }
        reports.push(r);
    }
    let (Some(ekabuild), Some(cpp)) = (reports.pop(), reports.pop()) else {
        return Err(Error::new("internal: missing backend report"));
    };

    let mut verdicts = BTreeMap::new();
    let mut mismatched = BTreeMap::new();
    let names: BTreeSet<&String> = cpp.builds.keys().chain(ekabuild.builds.keys()).collect();
    for name in names {
        let (a, b) = (cpp.builds.get(name), ekabuild.builds.get(name));
        let st = |x: Option<&SampleBuild>| x.map_or("Missing".to_owned(), |x| x.status.clone());
        let v = if st(a) == "Skipped" || st(b) == "Skipped" {
            SampleVerdict::Skipped
        } else if st(a) != "Built" || st(b) != "Built" {
            SampleVerdict::Failed {
                cpp: st(a),
                ekabuild: st(b),
            }
        } else {
            let (a, b) = (
                a.cloned().unwrap_or_default(),
                b.cloned().unwrap_or_default(),
            );
            let outs: BTreeSet<&String> = a.outputs.keys().chain(b.outputs.keys()).collect();
            let differing: Vec<String> = outs
                .into_iter()
                .filter(|o| {
                    let h = |x: &SampleBuild| {
                        x.outputs
                            .get(*o)
                            .cloned()
                            .flatten()
                            .map(|i| (i.nar_hash, i.nar_size, i.references))
                    };
                    h(&a) != h(&b) || h(&a).is_none()
                })
                .cloned()
                .collect();
            if differing.is_empty() {
                SampleVerdict::Same
            } else {
                mismatched.insert(name.clone(), a.drv_path.clone());
                SampleVerdict::Different {
                    outputs: differing,
                    cpp_check_nondeterministic: None,
                    known_non_reproducible: is_known(&known, name),
                    differing_inputs: Vec::new(),
                }
            }
        };
        verdicts.insert(name.clone(), v);
    }

    if cfg.chain {
        let closures = input_closures(&cpp.builds);
        let differing: BTreeSet<String> = verdicts
            .iter()
            .filter(|(_, v)| matches!(v, SampleVerdict::Different { .. }))
            .map(|(k, _)| k.clone())
            .collect();
        for (k, v) in verdicts.iter_mut() {
            if let SampleVerdict::Different {
                differing_inputs, ..
            } = v
                && let Some(c) = closures.get(k)
            {
                *differing_inputs = c.intersection(&differing).cloned().collect();
            }
        }
    }

    if cfg.check_mismatches && !mismatched.is_empty() {
        let checked = cpp_check(&runs[0].1, tools, cfg, &mismatched)?;
        for (name, nondet) in checked {
            if let Some(SampleVerdict::Different {
                cpp_check_nondeterministic,
                ..
            }) = verdicts.get_mut(&name)
            {
                *cpp_check_nondeterministic = Some(nondet);
            }
        }
    }

    let mut cache_hashes = BTreeMap::new();
    if cfg.cache_hashes {
        for b in cpp.builds.values() {
            for p in b.output_paths.values() {
                cache_hashes.insert(p.clone(), cache_hash(&runs[0].1, tools, cfg, p));
            }
        }
    }

    if !cfg.keep {
        for (_, run) in &runs {
            run.remove();
        }
    }
    Ok(SampleReport {
        cpp,
        ekabuild,
        verdicts,
        cache_hashes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_by_key_or_name() {
        let known: BTreeSet<String> = ["moon-buggy".to_owned(), "gcc-14.3.0".to_owned()].into();
        assert!(is_known(&known, "moon-buggy"));
        assert!(is_known(
            &known,
            "0123456789abcdfghijklmnpqrsvwxyz-gcc-14.3.0.drv"
        ));
        assert!(!is_known(
            &known,
            "0123456789abcdfghijklmnpqrsvwxyz-gcc-wrapper-14.3.0.drv"
        ));
        assert!(!is_known(&known, "hello"));
    }

    #[test]
    fn closures_are_transitive() {
        let b = |inputs: &[&str]| SampleBuild {
            inputs: inputs.iter().map(|s| (*s).to_owned()).collect(),
            ..SampleBuild::default()
        };
        let builds = BTreeMap::from([
            ("a".to_owned(), b(&[])),
            ("b".to_owned(), b(&["a"])),
            ("c".to_owned(), b(&["b"])),
            ("d".to_owned(), b(&["a", "c"])),
        ]);
        let c = input_closures(&builds);
        assert!(c["a"].is_empty());
        assert_eq!(c["c"], BTreeSet::from(["a".to_owned(), "b".to_owned()]));
        assert_eq!(c["d"].len(), 3);
    }
}

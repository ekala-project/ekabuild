//! `ekabuild-difftest`: differential builds, C++ daemon vs ekabuildd.
//!
//! ```text
//! ekabuild-difftest [--reference cpp|ekabuild] [--candidate cpp|ekabuild]
//!                   [--corpus FILE] [--probe NAME]... [--nix-bin DIR]
//!                   [--ekabuildd PATH] [--shell PATH] [--coreutils DIR]
//!                   [--work DIR] [--keep] [--json FILE] [--sandbox] [--strict]
//!
//!
//! ekabuild-difftest --nixpkgs-sample FILE --nixpkgs DIR --sandbox-shell PATH
//!                   [--attr NAME]... [--substituters URIS]
//!                   [--trusted-public-keys KEYS] [--max-jobs N] [--cores N]
//!                   [--check-mismatches] [--cache-hashes]
//!                   [--ekabuild-option NAME=VALUE]... [--chain]
//!                   [--phase-timeout HOURS] [--reuse]
//!                   [--nix-bin DIR] [--ekabuildd PATH] [--work DIR] [--keep]
//!                   [--json FILE]
//!
//! ekabuild-difftest ops [--cases N] [--seed S] [--max-ops N]
//!                   [--max-shrink-iters N] [--max-divergences N]
//!                   [--exact-errors] [--no-builds] [--replay FILE]
//!                   [--reference B] [--candidate B] [--nix-bin DIR]
//!                   [--ekabuildd PATH] [--shell PATH] [--work DIR] [--json FILE]
//!
//! ekabuild-difftest record --listen SOCK --upstream SOCK --out FILE
//!                   [--store-dir DIR] [--sessions N]
//! ekabuild-difftest record --backend cpp|ekabuild --root DIR --script FILE
//!                   --out FILE [--shell PATH] [--nix-bin DIR] [--ekabuildd PATH]
//!                   [--keep]
//! ekabuild-difftest replay FILE... [--backend cpp|ekabuild] [--divergences FILE]
//!                   [--nix-bin DIR] [--ekabuildd PATH] [--keep] [--json FILE]
//! ```
//!
//! Exit status: 0 when every probe is the same (or unsupported, unless
//! `--strict`) and the reference meets the corpus expectations; 1 on any
//! difference; 2 on usage or infrastructure errors. With `--nixpkgs-sample`
//! (the nixpkgs differential sample, [`ekabuild_difftest::nixpkgs`]): 0
//! when no output differs outside the sample's known non-reproducible list
//! and ekabuild built everything the C++ daemon built.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ekabuild_difftest::{Backend, Corpus, Error, Report, RunDir, Tools, run_backend};

const USAGE: &str = "\
Usage: ekabuild-difftest [OPTIONS]

Builds the probe corpus with two daemons, each on an isolated store, and
compares BuildResults and output path infos.

  --reference BACKEND   cpp (default) or ekabuild
  --candidate BACKEND   ekabuild (default), ekabuild-peers or cpp; cpp vs cpp is
                        the self-check; ekabuild-peers builds every probe on
                        two ekabuildd peers over iroh (home max-jobs = 0) and
                        also fails on intermediate bytes over home's link
  --corpus FILE         probe corpus (default: $EKABUILD_DIFFTEST_CORPUS, else
                        conformance/difftest/default.nix)
  --probe NAME          run only this probe (repeatable)
  --nix-bin DIR         directory with the pinned C++ nix-daemon and
                        nix-instantiate (default: from PATH)
  --ekabuildd PATH      ekabuildd binary (default: from PATH)
  --shell PATH          bash for the probe builders (default: from PATH)
  --coreutils DIR       coreutils prefix for the builders (default: from PATH)
  --util-linux DIR      util-linux prefix with bin/unshare and bin/mount for the
                        sandbox-nested-userns probe (default: from PATH; the
                        probe is left out without one)
  --work DIR            work directory (default: a new temporary directory)
  --keep                keep the run directories
  --json FILE           write the full report as JSON
  --sandbox             sandbox = true in both daemons (no fallback), plus
                        the sandbox probes of the corpus
  --strict              count unsupported probes as failures

The nixpkgs sample (both daemons serve a fresh relocated store with the
logical store dir /nix/store; inputs are substituted, the sample is built):

  --nixpkgs-sample FILE conformance/difftest/nixpkgs-sample.nix
  --nixpkgs DIR         the nixpkgs source tree
  --sandbox-shell PATH  /bin/sh in both sandboxes (a static busybox)
  --attr NAME           only this attribute of the sample (repeatable)
  --substituters URIS   default https://cache.nixos.org
  --trusted-public-keys KEYS  default cache.nixos.org's key
  --max-jobs N          default 6
  --cores N             default 4
  --check-mismatches    rebuild differing outputs with the C++ daemon (--check)
  --cache-hashes        also show the first substituter's narHash
  --ekabuild-option NAME=VALUE  a nix.conf line for ekabuildd only (repeatable),
                        e.g. fod-network=pasta
  --chain               build the sample's whole derivation closure (the stdenv
                        bootstrap chain, conformance/difftest/nixpkgs-stdenv.nix):
                        only fixed outputs are substituted, every other
                        derivation is built and compared
  --phase-timeout HOURS each phase's timeout (default 3, with --chain 24)
  --reuse               with --chain and --work: keep the stores of an earlier
                        --keep run there and count their valid outputs as built
                        (resumes an interrupted run)

Random operation sequences (`ops`, anywhere among the arguments): proptest
generates sequences of worker operations (adds, queries, roots, garbage
collection, optimise, verify, signatures, small fixed-output builds), runs
each on both daemons on fresh stores and compares the outcomes step by
step; a divergence is shrunk to a minimal sequence, printed as JSON for
--replay. --reference, --candidate, --nix-bin, --ekabuildd, --shell (the
builders' bash), --work, --json apply; --corpus, --coreutils and
--util-linux are ignored.

  --cases N             cases to generate (default 64)
  --seed S              proptest seed (default 0)
  --max-ops N           longest sequence (default 24)
  --max-shrink-iters N  shrinking steps per divergence (default 200)
  --max-divergences N   stop after N distinct divergences (default 6)
  --exact-errors        compare error messages too (default: only whether an
                        operation failed, and whether it closed the connection)
  --no-builds           no derivation builds
  --replay FILE         run the sequence in FILE (a JSON array printed by an
                        earlier run) once and print each step's outcomes

Recording client sessions (`record`, Decision 42 (a)): a transparent proxy
between clients and a daemon socket writes every connection, cut per worker
operation, to a recording.

  --listen SOCK         the socket clients connect to
  --upstream SOCK       the daemon's socket (never the host's nix-daemon)
  --store-dir DIR       the daemon's store dir (default $NIX_STORE_DIR, else
                        /nix/store)
  --sessions N          stop after N connections (default: on SIGINT/SIGTERM)
  --out FILE            the recording
Or, with a fresh daemon on a run directory:
  --backend B           cpp (default) or ekabuild
  --root DIR            the run directory (store DIR/store; a replay uses the
                        same path; deleted and recreated, so it must be absent
                        or made by an earlier record or replay)
  --script FILE         a bash script of client commands; NIX_REMOTE points at
                        the recorder, EKB_ROOT at the run directory, PATH starts
                        with --nix-bin
  --shell PATH          the bash that runs it (default: from PATH)
  --keep                keep the run directory

Replaying recordings (`replay FILE...`): each recording is replayed on a fresh
daemon at the recording's store dir and every answer is compared with the
recorded one (volatile fields normalised); exits 1 on a divergence that the
registry does not accept.

  --backend B           cpp or ekabuild (default ekabuild)
  --divergences FILE    the registry (default conformance/difftest/divergences.toml)
  --json FILE           the reports as JSON
  --keep                keep the run directory
";

const CACHE_NIXOS_ORG_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

#[derive(Debug, Default)]
struct Args {
    reference: Option<String>,
    candidate: Option<String>,
    corpus: Option<PathBuf>,
    probes: Vec<String>,
    nix_bin: Option<PathBuf>,
    ekabuildd: Option<PathBuf>,
    shell: Option<PathBuf>,
    coreutils: Option<PathBuf>,
    util_linux: Option<PathBuf>,
    work: Option<PathBuf>,
    keep: bool,
    json: Option<PathBuf>,
    sandbox: bool,
    strict: bool,
    help: bool,
    nixpkgs_sample: Option<PathBuf>,
    nixpkgs: Option<PathBuf>,
    sandbox_shell: Option<PathBuf>,
    attrs: Vec<String>,
    substituters: Option<String>,
    trusted_public_keys: Option<String>,
    max_jobs: Option<u32>,
    cores: Option<u32>,
    check_mismatches: bool,
    cache_hashes: bool,
    ekabuild_options: Vec<String>,
    chain: bool,
    reuse: bool,
    phase_timeout: Option<u64>,
    ops: bool,
    cases: Option<u32>,
    seed: Option<u64>,
    max_ops: Option<usize>,
    max_shrink_iters: Option<u32>,
    max_divergences: Option<usize>,
    exact_errors: bool,
    no_builds: bool,
    replay: Option<PathBuf>,
    record_mode: bool,
    replay_mode: bool,
    files: Vec<PathBuf>,
    listen: Option<PathBuf>,
    upstream: Option<PathBuf>,
    out: Option<PathBuf>,
    store_dir: Option<String>,
    sessions: Option<u64>,
    backend: Option<String>,
    root: Option<PathBuf>,
    script: Option<PathBuf>,
    divergences: Option<PathBuf>,
}

fn number<T: std::str::FromStr>(v: String, flag: &str) -> Result<T, Error> {
    v.parse()
        .map_err(|_| Error::new(format!("'{flag}' needs a number")))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, Error> {
    let mut a = Args::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .ok_or_else(|| Error::new(format!("'{name}' requires an argument")))
        };
        match arg.as_str() {
            "--reference" => a.reference = Some(value(&arg)?),
            "--candidate" => a.candidate = Some(value(&arg)?),
            "--corpus" => a.corpus = Some(value(&arg)?.into()),
            "--probe" => a.probes.push(value(&arg)?),
            "--nix-bin" => a.nix_bin = Some(value(&arg)?.into()),
            "--ekabuildd" => a.ekabuildd = Some(value(&arg)?.into()),
            "--shell" => a.shell = Some(value(&arg)?.into()),
            "--coreutils" => a.coreutils = Some(value(&arg)?.into()),
            "--util-linux" => a.util_linux = Some(value(&arg)?.into()),
            "--work" => a.work = Some(value(&arg)?.into()),
            "--json" => a.json = Some(value(&arg)?.into()),
            "--keep" => a.keep = true,
            "--sandbox" => a.sandbox = true,
            "--strict" => a.strict = true,
            "--nixpkgs-sample" => a.nixpkgs_sample = Some(value(&arg)?.into()),
            "--nixpkgs" => a.nixpkgs = Some(value(&arg)?.into()),
            "--sandbox-shell" => a.sandbox_shell = Some(value(&arg)?.into()),
            "--attr" => a.attrs.push(value(&arg)?),
            "--substituters" => a.substituters = Some(value(&arg)?),
            "--trusted-public-keys" => a.trusted_public_keys = Some(value(&arg)?),
            "--max-jobs" => {
                a.max_jobs = Some(
                    value(&arg)?
                        .parse()
                        .map_err(|_| Error::new("'--max-jobs' needs a number"))?,
                );
            }
            "--cores" => {
                a.cores = Some(
                    value(&arg)?
                        .parse()
                        .map_err(|_| Error::new("'--cores' needs a number"))?,
                );
            }
            "--check-mismatches" => a.check_mismatches = true,
            "--cache-hashes" => a.cache_hashes = true,
            "--chain" => a.chain = true,
            "--reuse" => a.reuse = true,
            "--phase-timeout" => {
                a.phase_timeout = Some(
                    value(&arg)?
                        .parse()
                        .map_err(|_| Error::new("'--phase-timeout' needs a number of hours"))?,
                );
            }
            "--ekabuild-option" => {
                let v = value(&arg)?;
                if !v.contains('=') || v.contains('\n') {
                    return Err(Error::new("'--ekabuild-option' needs NAME=VALUE"));
                }
                a.ekabuild_options.push(v);
            }
            "ops" => a.ops = true,
            "--cases" => a.cases = Some(number(value(&arg)?, &arg)?),
            "--seed" => a.seed = Some(number(value(&arg)?, &arg)?),
            "--max-ops" => a.max_ops = Some(number(value(&arg)?, &arg)?),
            "--max-shrink-iters" => a.max_shrink_iters = Some(number(value(&arg)?, &arg)?),
            "--max-divergences" => a.max_divergences = Some(number(value(&arg)?, &arg)?),
            "--exact-errors" => a.exact_errors = true,
            "--no-builds" => a.no_builds = true,
            "--replay" => a.replay = Some(value(&arg)?.into()),
            "record" if !a.replay_mode => a.record_mode = true,
            "replay" if !a.record_mode => a.replay_mode = true,
            "--listen" => a.listen = Some(value(&arg)?.into()),
            "--upstream" => a.upstream = Some(value(&arg)?.into()),
            "--out" => a.out = Some(value(&arg)?.into()),
            "--store-dir" => a.store_dir = Some(value(&arg)?),
            "--sessions" => a.sessions = Some(number(value(&arg)?, &arg)?),
            "--backend" => a.backend = Some(value(&arg)?),
            "--root" => a.root = Some(value(&arg)?.into()),
            "--script" => a.script = Some(value(&arg)?.into()),
            "--divergences" => a.divergences = Some(value(&arg)?.into()),
            "-h" | "--help" => a.help = true,
            other if a.replay_mode && !other.starts_with('-') => a.files.push(other.into()),
            other => return Err(Error::new(format!("unrecognised argument '{other}'"))),
        }
    }
    Ok(a)
}

/// The canonical path of `name` on `PATH`.
fn which(name: &str) -> Result<PathBuf, Error> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .and_then(|p| std::fs::canonicalize(p).ok())
        .ok_or_else(|| Error::new(format!("'{name}' not found on PATH; pass it explicitly")))
}

fn parent(p: &Path, levels: usize) -> Result<PathBuf, Error> {
    let mut p = p;
    for _ in 0..levels {
        p = p
            .parent()
            .ok_or_else(|| Error::new(format!("'{}' has no parent", p.display())))?;
    }
    Ok(p.to_owned())
}

fn absolute(p: PathBuf) -> Result<PathBuf, Error> {
    std::path::absolute(&p).map_err(|e| Error::new(format!("'{}': {e}", p.display())))
}

/// `--nixpkgs-sample`: the nixpkgs differential sample.
fn run_sample(args: Args) -> Result<ExitCode, Error> {
    let need = |o: Option<PathBuf>, flag: &str| {
        o.ok_or_else(|| Error::new(format!("'--nixpkgs-sample' needs '{flag}'")))
            .and_then(absolute)
    };
    let cfg = ekabuild_difftest::nixpkgs::SampleConfig {
        sample: need(args.nixpkgs_sample, "--nixpkgs-sample")?,
        nixpkgs: need(args.nixpkgs, "--nixpkgs")?,
        sandbox_shell: need(args.sandbox_shell, "--sandbox-shell")?,
        only: args.attrs,
        substituters: args
            .substituters
            .unwrap_or_else(|| "https://cache.nixos.org".into()),
        trusted_public_keys: args
            .trusted_public_keys
            .unwrap_or_else(|| CACHE_NIXOS_ORG_KEY.into()),
        max_jobs: args.max_jobs.unwrap_or(6),
        cores: args.cores.unwrap_or(4),
        check_mismatches: args.check_mismatches,
        cache_hashes: args.cache_hashes,
        ekabuild_options: args.ekabuild_options,
        keep: args.keep,
        chain: args.chain,
        reuse: args.reuse,
        phase_timeout: std::time::Duration::from_secs(
            3600 * args
                .phase_timeout
                .unwrap_or(if args.chain { 24 } else { 3 }),
        ),
    };
    let tools = Tools {
        nix_bin: match args.nix_bin {
            Some(d) => absolute(d)?,
            None => parent(&which("nix-daemon")?, 1)?,
        },
        ekabuildd: match args.ekabuildd {
            Some(p) => absolute(p)?,
            None => which("ekabuildd")?,
        },
    };
    let temporary = args.work.is_none();
    let work = match args.work {
        Some(w) => {
            std::fs::create_dir_all(&w).map_err(|e| Error::new(format!("{}: {e}", w.display())))?;
            absolute(w)?
        }
        None => tempfile::Builder::new()
            .prefix("ekb-nixpkgs-")
            .tempdir()
            .map_err(|e| Error::new(format!("temporary directory: {e}")))?
            .keep(),
    };
    let report = ekabuild_difftest::nixpkgs::run_sample(&tools, &cfg, &work)?;
    if temporary && !cfg.keep {
        let _ = std::fs::remove_dir(&work);
    }
    print!("{}", report.render());
    if let Some(j) = &args.json {
        let text =
            serde_json::to_string_pretty(&report).map_err(|e| Error::new(format!("JSON: {e}")))?;
        std::fs::write(j, text).map_err(|e| Error::new(format!("{}: {e}", j.display())))?;
    }
    if cfg.keep {
        eprintln!("kept {}", work.display());
    }
    let (_, _, _, _, unexpected) = report.counts();
    Ok(if unexpected > 0 || report.ekabuild_only_failures() > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// `ops`: random operation sequences ([`ekabuild_difftest::ops`]).
fn run_ops(args: Args) -> Result<ExitCode, Error> {
    use ekabuild_difftest::ops;
    let reference = Backend::parse(args.reference.as_deref().unwrap_or("cpp"))?;
    let candidate = Backend::parse(args.candidate.as_deref().unwrap_or("ekabuild"))?;
    if reference == Backend::EkabuildPeers || candidate == Backend::EkabuildPeers {
        return Err(Error::new("'ops' compares cpp and ekabuild only"));
    }
    let tools = Tools {
        nix_bin: match args.nix_bin {
            Some(d) => absolute(d)?,
            None => parent(&which("nix-daemon")?, 1)?,
        },
        ekabuildd: match args.ekabuildd {
            Some(p) => absolute(p)?,
            None if reference.is_ekabuild() || candidate.is_ekabuild() => which("ekabuildd")?,
            None => PathBuf::new(),
        },
    };
    let shell = if args.no_builds {
        None
    } else {
        Some(match args.shell {
            Some(p) => absolute(p)?,
            None => which("bash")?,
        })
    };
    let cfg = ops::OpsConfig {
        reference,
        candidate,
        shell,
        cases: args.cases.unwrap_or(64),
        seed: args.seed.unwrap_or(0),
        max_ops: args.max_ops.unwrap_or(24),
        max_shrink_iters: args.max_shrink_iters.unwrap_or(200),
        exact_errors: args.exact_errors,
        max_divergences: args.max_divergences.unwrap_or(6).max(1),
    };
    // A short path: the daemon socket lives under it (108-byte limit).
    let temporary = args.work.is_none();
    let work = match args.work {
        Some(w) => {
            std::fs::create_dir_all(&w).map_err(|e| Error::new(format!("{}: {e}", w.display())))?;
            absolute(w)?
        }
        None => tempfile::Builder::new()
            .prefix("ekb-ops-")
            .tempdir()
            .map_err(|e| Error::new(format!("temporary directory: {e}")))?
            .keep(),
    };
    let res = match &args.replay {
        Some(f) => {
            let text = std::fs::read_to_string(f)
                .map_err(|e| Error::new(format!("{}: {e}", f.display())))?;
            let seq: Vec<ops::Op> = serde_json::from_str(&text)
                .map_err(|e| Error::new(format!("{}: {e}", f.display())))?;
            ops::replay(&cfg, &tools, &work, &seq).map(|same| {
                if same {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            })
        }
        None => ops::search(&cfg, &tools, &work).and_then(|report| {
            print!("{}", report.render());
            if let Some(j) = &args.json {
                let text = serde_json::to_string_pretty(&report)
                    .map_err(|e| Error::new(format!("JSON: {e}")))?;
                std::fs::write(j, text).map_err(|e| Error::new(format!("{}: {e}", j.display())))?;
            }
            Ok(if report.divergences.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }),
    };
    if temporary {
        let _ = std::fs::remove_dir(&work);
    }
    res
}

fn backend_tools(args: &Args, backend: Backend) -> Result<Tools, Error> {
    Ok(Tools {
        nix_bin: match &args.nix_bin {
            Some(d) => absolute(d.clone())?,
            None => parent(&which("nix-daemon")?, 1)?,
        },
        ekabuildd: match &args.ekabuildd {
            Some(p) => absolute(p.clone())?,
            None if backend.is_ekabuild() => which("ekabuildd")?,
            None => PathBuf::new(),
        },
    })
}

fn single_backend(name: Option<&str>, default: &str) -> Result<Backend, Error> {
    let b = Backend::parse(name.unwrap_or(default))?;
    if b == Backend::EkabuildPeers {
        return Err(Error::new("record and replay use cpp or ekabuild"));
    }
    Ok(b)
}

/// `record`: the recording proxy, standalone or around a fresh daemon.
fn run_record(args: Args) -> Result<ExitCode, Error> {
    use ekabuild_difftest::replay;
    use ekabuild_wire::recording;
    let out = absolute(
        args.out
            .clone()
            .ok_or_else(|| Error::new("'record' needs '--out FILE'"))?,
    )?;
    if let Some(script) = &args.script {
        let backend = single_backend(args.backend.as_deref(), "cpp")?;
        let root = args
            .root
            .clone()
            .ok_or_else(|| Error::new("'record --script' needs '--root DIR'"))?;
        let cfg = replay::RecordConfig {
            backend,
            root: absolute(root)?,
            script: absolute(script.clone())?,
            shell: match &args.shell {
                Some(p) => absolute(p.clone())?,
                None => which("bash")?,
            },
            out: out.clone(),
            keep: args.keep,
        };
        let tools = backend_tools(&args, backend)?;
        let n = replay::record_script(&cfg, &tools)?;
        let rec = recording::Recording::read_file(&out)
            .map_err(|e| Error::new(format!("{}: {e}", out.display())))?;
        println!(
            "recorded {n} session(s), {} operation(s) to {}",
            rec.op_count(),
            out.display()
        );
        for s in &rec.sessions {
            if let Some(t) = &s.tail {
                println!("  session {}: tail: {}", s.id, t.reason);
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let listen = args
        .listen
        .clone()
        .ok_or_else(|| Error::new("'record' needs '--listen SOCK' (or '--script FILE')"))?;
    let upstream = args
        .upstream
        .clone()
        .ok_or_else(|| Error::new("'record' needs '--upstream SOCK'"))?;
    // Recordings are made against temporary daemons only.
    if std::fs::canonicalize(&upstream).ok().as_deref()
        == Some(Path::new("/nix/var/nix/daemon-socket/socket"))
    {
        return Err(Error::new(
            "refusing to record the host's nix-daemon; start a temporary daemon \
             (e.g. 'record --backend cpp --root DIR --script FILE')",
        ));
    }
    let store_dir = args
        .store_dir
        .clone()
        .or_else(|| std::env::var("NIX_STORE_DIR").ok())
        .unwrap_or_else(|| "/nix/store".into());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))?;
    let meta = std::collections::BTreeMap::from([
        (recording::META_STORE_DIR.to_owned(), store_dir.clone()),
        ("recordedWith".to_owned(), "proxy".to_owned()),
    ]);
    let writer = recording::RecordingWriter::create(&out, &meta)
        .map_err(|e| Error::new(format!("{}: {e}", out.display())))?;
    let n = rt
        .block_on(async {
            let _ = std::fs::remove_file(&listen);
            let listener = tokio::net::UnixListener::bind(&listen)?;
            let stop = async {
                use tokio::signal::unix::{SignalKind, signal};
                match (
                    signal(SignalKind::interrupt()),
                    signal(SignalKind::terminate()),
                ) {
                    (Ok(mut i), Ok(mut t)) => {
                        tokio::select! {
                            _ = i.recv() => {}
                            _ = t.recv() => {}
                        }
                    }
                    _ => std::future::pending::<()>().await,
                }
            };
            let res = recording::run_proxy(
                listener,
                recording::ProxyConfig {
                    upstream,
                    store_dir: ekabuild_core::store_path::StoreDir::new(&store_dir),
                    max_sessions: args.sessions,
                    drain: std::time::Duration::from_secs(10),
                },
                std::sync::Arc::new(std::sync::Mutex::new(writer)),
                stop,
            )
            .await;
            let _ = std::fs::remove_file(&listen);
            res
        })
        .map_err(|e| Error::new(format!("recorder: {e}")))?;
    println!("recorded {n} session(s) to {}", out.display());
    Ok(ExitCode::SUCCESS)
}

/// `replay FILE...`: replay recordings on a fresh daemon and compare.
fn run_replay(args: Args) -> Result<ExitCode, Error> {
    use ekabuild_difftest::replay;
    if args.files.is_empty() {
        return Err(Error::new("'replay' needs at least one recording"));
    }
    let backend = single_backend(args.backend.as_deref(), "ekabuild")?;
    let tools = backend_tools(&args, backend)?;
    let registry = replay::Registry::load(
        &args
            .divergences
            .clone()
            .unwrap_or_else(|| PathBuf::from("conformance/difftest/divergences.toml")),
    )?;
    let mut reports = Vec::new();
    for f in &args.files {
        let r = replay::replay_file(&absolute(f.clone())?, backend, &tools, &registry, args.keep)?;
        print!("{}", r.render());
        reports.push(r);
    }
    if let Some(j) = &args.json {
        let text =
            serde_json::to_string_pretty(&reports).map_err(|e| Error::new(format!("JSON: {e}")))?;
        std::fs::write(j, text).map_err(|e| Error::new(format!("{}: {e}", j.display())))?;
    }
    Ok(if reports.iter().all(replay::ReplayReport::is_clean) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run(args: Args) -> Result<ExitCode, Error> {
    if args.record_mode {
        return run_record(args);
    }
    if args.replay_mode {
        return run_replay(args);
    }
    if args.ops {
        return run_ops(args);
    }
    if args.nixpkgs_sample.is_some() {
        return run_sample(args);
    }
    let reference = Backend::parse(args.reference.as_deref().unwrap_or("cpp"))?;
    let candidate = Backend::parse(args.candidate.as_deref().unwrap_or("ekabuild"))?;
    let nix_bin = match args.nix_bin {
        Some(d) => absolute(d)?,
        None => parent(&which("nix-daemon")?, 1)?,
    };
    let ekabuildd = match args.ekabuildd {
        Some(p) => absolute(p)?,
        None if reference.is_ekabuild() || candidate.is_ekabuild() => which("ekabuildd")?,
        None => PathBuf::new(),
    };
    let corpus_file = args
        .corpus
        .or_else(|| std::env::var_os("EKABUILD_DIFFTEST_CORPUS").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("conformance/difftest/default.nix"));
    let corpus = Corpus {
        file: absolute(corpus_file)?,
        shell: match args.shell {
            Some(p) => absolute(p)?,
            None => which("bash")?,
        },
        coreutils: match args.coreutils {
            Some(p) => absolute(p)?,
            None => parent(&which("ls")?, 2)?,
        },
        util_linux: match args.util_linux {
            Some(p) => Some(absolute(p)?),
            // `which` resolves symlinks: the package's own prefix.
            None => which("unshare")
                .ok()
                .and_then(|p| parent(&p, 2).ok())
                .filter(|d| d.join("bin/mount").is_file()),
        },
        only: args.probes,
        sandbox: args.sandbox,
    };
    let tools = Tools { nix_bin, ekabuildd };

    // A short path: the daemon socket lives under it (108-byte limit).
    let mut remove_work = false;
    let work = match args.work {
        Some(w) => {
            std::fs::create_dir_all(&w).map_err(|e| Error::new(format!("{}: {e}", w.display())))?;
            absolute(w)?
        }
        None => {
            remove_work = !args.keep;
            tempfile::Builder::new()
                .prefix("ekb-difftest-")
                .tempdir()
                .map_err(|e| Error::new(format!("temporary directory: {e}")))?
                .keep()
        }
    };
    let run = RunDir {
        root: work.join("run"),
    };
    let mut kept = Vec::new();
    let mut reports = Vec::new();
    let mut manifest = None;
    for (role, backend) in [("reference", reference), ("candidate", candidate)] {
        run.remove()?;
        let res = run_backend(backend, &run, &tools, &corpus, args.sandbox);
        let dest = work.join(format!("{role}-{}", backend.name()));
        let _ = RunDir { root: dest.clone() }.remove();
        std::fs::rename(&run.root, &dest)
            .map_err(|e| Error::new(format!("moving the run to '{}': {e}", dest.display())))?;
        kept.push(dest);
        let (m, r) = res?;
        manifest = Some(m);
        reports.push(r);
    }
    let (Some(manifest), Some(cand), Some(refr)) = (manifest, reports.pop(), reports.pop()) else {
        return Err(Error::new("internal: missing backend report"));
    };
    let report = Report::new(&manifest, refr, cand);
    print!("{}", report.render());
    if let Some(j) = &args.json {
        let text =
            serde_json::to_string_pretty(&report).map_err(|e| Error::new(format!("JSON: {e}")))?;
        std::fs::write(j, text).map_err(|e| Error::new(format!("{}: {e}", j.display())))?;
    }
    if args.keep {
        for k in &kept {
            eprintln!("kept {}", k.display());
        }
    } else {
        for k in kept {
            RunDir { root: k }.remove()?;
        }
        if remove_work {
            let _ = std::fs::remove_dir(&work);
        }
    }
    let (_, unsupported, different) = report.counts();
    let links = report
        .candidate
        .links
        .as_ref()
        .map(ekabuild_difftest::peers::LinkReport::violations)
        .unwrap_or_default();
    for v in &links {
        println!("LINKS        {v}");
    }
    let failed = different > 0
        || !links.is_empty()
        || !report.expectation_failures.is_empty()
        || (args.strict && unsupported > 0);
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ekabuild-difftest: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ekabuild-difftest: {e}");
            ExitCode::from(2)
        }
    }
}

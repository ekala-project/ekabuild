//! `ekabuild-difftest`: differential builds, C++ daemon vs ekabuildd.
//!
//! ```text
//! ekabuild-difftest [--reference cpp|ekabuild] [--candidate cpp|ekabuild]
//!                   [--corpus FILE] [--probe NAME]... [--nix-bin DIR]
//!                   [--ekabuildd PATH] [--shell PATH] [--coreutils DIR]
//!                   [--work DIR] [--keep] [--json FILE] [--sandbox] [--strict]
//! ```
//!
//! Exit status: 0 when every probe is the same (or unsupported, unless
//! `--strict`) and the reference meets the corpus expectations; 1 on any
//! difference; 2 on usage or infrastructure errors.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ekabuild_difftest::{Backend, Corpus, Error, Report, RunDir, Tools, run_backend};

const USAGE: &str = "\
Usage: ekabuild-difftest [OPTIONS]

Builds the probe corpus with two daemons, each on an isolated store, and
compares BuildResults and output path infos.

  --reference BACKEND   cpp (default) or ekabuild
  --candidate BACKEND   ekabuild (default) or cpp; cpp vs cpp is the self-check
  --corpus FILE         probe corpus (default: $EKABUILD_DIFFTEST_CORPUS, else
                        conformance/difftest/default.nix)
  --probe NAME          run only this probe (repeatable)
  --nix-bin DIR         directory with the pinned C++ nix-daemon and
                        nix-instantiate (default: from PATH)
  --ekabuildd PATH      ekabuildd binary (default: from PATH)
  --shell PATH          bash for the probe builders (default: from PATH)
  --coreutils DIR       coreutils prefix for the builders (default: from PATH)
  --work DIR            work directory (default: a new temporary directory)
  --keep                keep the run directories
  --json FILE           write the full report as JSON
  --sandbox             sandbox = true in both daemons (no fallback), plus
                        the sandbox probes of the corpus
  --strict              count unsupported probes as failures
";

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
    work: Option<PathBuf>,
    keep: bool,
    json: Option<PathBuf>,
    sandbox: bool,
    strict: bool,
    help: bool,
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
            "--work" => a.work = Some(value(&arg)?.into()),
            "--json" => a.json = Some(value(&arg)?.into()),
            "--keep" => a.keep = true,
            "--sandbox" => a.sandbox = true,
            "--strict" => a.strict = true,
            "-h" | "--help" => a.help = true,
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

fn run(args: Args) -> Result<ExitCode, Error> {
    let reference = Backend::parse(args.reference.as_deref().unwrap_or("cpp"))?;
    let candidate = Backend::parse(args.candidate.as_deref().unwrap_or("ekabuild"))?;
    let nix_bin = match args.nix_bin {
        Some(d) => absolute(d)?,
        None => parent(&which("nix-daemon")?, 1)?,
    };
    let ekabuildd = match args.ekabuildd {
        Some(p) => absolute(p)?,
        None if reference == Backend::Ekabuild || candidate == Backend::Ekabuild => {
            which("ekabuildd")?
        }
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
    let failed = different > 0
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

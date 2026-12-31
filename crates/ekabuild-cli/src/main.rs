//! `ekabuild`: the ekabuild command line.
//!
//! ```text
//! ekabuild push --to <CACHE> [--key FILE]... [--no-nar] [--no-listing]
//!               [--store URI] [--store-root DIR] [-j N|auto]
//!               [--delta-base PATH[,PATH...]]... [--manifest-version 1|2]
//!               INSTALLABLE...
//! ekabuild machines [--json] [--state-dir DIR]
//! ekabuild lease issue|accept|list|revoke|drain …
//! ekabuild dialin token issue|list|revoke …, dialin join|leave|status …
//! ekabuild add-tree [--name NAME] [--mode nar|git|flat] [--hash-algo ALGO] [--json] PATH
//! ekabuild rollback --to-nix [--state-dir DIR] [--nix-state-dir DIR] [--dry-run]
//! ```
//!
//! See [`push`] and `docs/m4-design.md` §4; [`machines`] and
//! `docs/m5-design.md` §7; [`lease`] and `docs/m6-design.md` §3; [`dialin`]
//! and `docs/m8-dialin-design.md`;
//! [`trees`] (experimental) and `docs/m7-design.md` §7; [`rollback`] and
//! `docs/release-readiness.md` §4.3.

mod client;
mod decompose;
mod deltas;
mod dialin;
mod error;
mod journal;
mod lease;
mod machines;
mod push;
mod rollback;
mod source;
mod target;
mod trees;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ekabuild_core::StoreDir;

#[derive(Debug, Parser)]
#[command(name = "ekabuild", version, about = "ekabuild command line")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Copy the closures of store paths to a binary cache, as NARs and as
    /// ekacas chunks.
    #[command(after_help = "\
CACHE is a directory (`file:///srv/cache` or a plain path) or the push \
endpoint of an ekabuild/ekapkgs-serve cache (`https://host`). For S3 or R2, \
push to a directory and mirror it, e.g. `aws s3 sync DIR s3://bucket`.

INSTALLABLE is a store path or a symlink to one (e.g. `./result`; a `.drv` \
is the derivation file itself, as with `nix copy`), or DRV^OUTPUTS \
(`/nix/store/…-hello.drv^out`, `^out,dev`, `^*`) for outputs of a \
derivation, which must already be valid: nothing is built. Flake \
references and attribute paths need an evaluator and are refused; push \
the result of `nix build` instead.

Path metadata comes from the daemon at $NIX_DAEMON_SOCKET_PATH, or from \
--store: `daemon`, `unix://SOCKET`, `auto`, or a local store read \
read-only (`local`, `local?root=DIR`, `/DIR`). Contents are read from the \
store directory ($NIX_STORE_DIR, default /nix/store; DIR/nix/store with \
--store-root or a store `root`). A rerun resumes an interrupted push.")]
    Push(PushArgs),
    /// Show the daemon's build machines: slots, health, inventory and
    /// transfers, and the remote-import counters.
    Machines(MachinesArgs),
    /// Lend build slots to another ekabuildd, or borrow them (tickets).
    #[command(subcommand)]
    Lease(lease::LeaseCommand),
    /// Dial-in builders: join tokens on the orchestrator; join and leave
    /// on a builder.
    #[command(subcommand)]
    Dialin(dialin::DialinCommand),
    /// Add a file system tree, sending only the objects the daemon lacks
    /// (experimental: needs an ekabuildd with `experimental-features =
    /// ekabuild-trees`).
    AddTree(AddTreeArgs),
    /// Roll back to C++ Nix: after `nix-store --load-db`, write the content
    /// addresses, signatures and realisations of ekabuild's paths into
    /// Nix's `db.sqlite` (as root; ekabuildd stopped, the fence held).
    #[command(after_help = "\
The last registration step of docs/release-readiness.md §4.3: run it after \
`nix-store --load-db < validity.dump` and before starting nix-daemon. It holds \
ekabuild's state lock and Nix's big-lock while it writes, and only updates \
rows C++ Nix already has with the same narHash. ekabuildd never writes \
db.sqlite.")]
    Rollback(RollbackArgs),
}

#[derive(Debug, clap::Args)]
struct RollbackArgs {
    /// Roll back to C++ Nix (the only target).
    #[arg(long, required = true)]
    to_nix: bool,
    /// The daemon's ekabuild state directory (default:
    /// $EKABUILD_STATE_DIR, else $NIX_STATE_DIR/ekabuild).
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Nix's state directory (default: $NIX_STATE_DIR, else /nix/var/nix).
    #[arg(long, value_name = "DIR")]
    nix_state_dir: Option<PathBuf>,
    /// Report what would be written; write nothing.
    #[arg(long)]
    dry_run: bool,
    /// Seconds to wait for C++ Nix processes to release the big-lock.
    #[arg(long, value_name = "SECS", default_value_t = 30)]
    fence_timeout: u64,
}

#[derive(Debug, clap::Args)]
struct AddTreeArgs {
    /// The store path name (default: the file name of PATH).
    #[arg(long)]
    name: Option<String>,
    /// How the content is addressed: `nar`, `git` or `flat`.
    #[arg(long, default_value = "nar")]
    mode: String,
    /// The content address's hash algorithm.
    #[arg(long, default_value = "sha256")]
    hash_algo: String,
    /// Print upload statistics as JSON on stderr.
    #[arg(long)]
    json: bool,
    /// The file or directory to add.
    #[arg(value_name = "PATH")]
    path: PathBuf,
}

#[derive(Debug, clap::Args)]
struct MachinesArgs {
    /// Print the status JSON as the daemon wrote it.
    #[arg(long)]
    json: bool,
    /// The daemon's ekabuild state directory (default:
    /// $EKABUILD_STATE_DIR, else $NIX_STATE_DIR/ekabuild).
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct PushArgs {
    /// The cache to push to.
    #[arg(long, value_name = "CACHE")]
    to: String,
    /// Sign with this secret key (as `secret-key-files`); repeatable.
    #[arg(long = "key", value_name = "FILE")]
    keys: Vec<PathBuf>,
    /// Do not write NARs and narinfos (stock Nix then sees no paths).
    #[arg(long)]
    no_nar: bool,
    /// Do not write closure listings for the given paths.
    #[arg(long)]
    no_listing: bool,
    /// Bearer token for an HTTP cache.
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,
    /// Read path contents from the store relocated under DIR (as
    /// `--store local?root=DIR`): `DIR/nix/store/<name>`, whatever
    /// `$NIX_STORE_DIR` is (upstream's `realStoreDir`). Metadata still
    /// comes from the daemon.
    #[arg(long, value_name = "DIR")]
    store_root: Option<PathBuf>,
    /// The store to read paths from, as upstream's `--store`: `daemon`,
    /// `unix://SOCKET`, `auto`, or a local store opened read-only
    /// (`local`, `local?root=DIR`, `/DIR`; parameters `root`, `store`,
    /// `state`, `real`). Default: the daemon at $NIX_DAEMON_SOCKET_PATH.
    #[arg(long, value_name = "URI")]
    store: Option<String>,
    /// Decompose this many paths at once, and keep this many pack uploads
    /// in flight to an HTTP cache (`auto`: one per CPU). The published
    /// result does not depend on it.
    #[arg(short = 'j', long, value_name = "N", default_value = "1",
          value_parser = parse_jobs)]
    jobs: usize,
    /// zstd level of the published records and manifests (1-22; the
    /// local store's 3 copies records as they are).
    #[arg(long, value_name = "N", default_value_t = push::PUBLISH_ZSTD_LEVEL,
          value_parser = clap::value_parser!(i32).range(1..=22))]
    zstd_level: i32,
    /// Publish byte deltas from the generation rooted at PATH (repeatable,
    /// one generation each; `PATH,PATH,...` roots one generation at
    /// several paths; e.g. the previous releases clients update from):
    /// each pushed file gets a `zstd --patch-from` delta from the same file
    /// of the same package there, when it is below --delta-margin of the
    /// chunk bytes it replaces. Deltas are packed per generation, so a
    /// client's are contiguous. PATH must be on disk.
    #[arg(long = "delta-base", value_name = "PATH")]
    delta_bases: Vec<String>,
    /// Manifest versions to publish: 1 (`ekm.v1` only) or 2 (`ekm.v1` and
    /// `ekm.v2`, the latter also relative to each --delta-base generation's
    /// same package; directory targets).
    #[arg(long, value_name = "N", default_value_t = 2,
          value_parser = clap::value_parser!(u8).range(1..=2))]
    manifest_version: u8,
    /// Publish a delta only if it is smaller than this share of the chunk
    /// bytes a client holding its base would otherwise fetch.
    #[arg(long, value_name = "SHARE", default_value_t = deltas::DEFAULT_MARGIN)]
    delta_margin: f64,
    /// Pack size in bytes.
    #[arg(long, hide = true, default_value_t = push::DEFAULT_PACK_SIZE)]
    pack_size: u64,
    /// Store paths, symlinks to them (e.g. `./result`), or `DRV^OUTPUTS`.
    #[arg(value_name = "INSTALLABLE", required = true)]
    paths: Vec<String>,
}

/// `-j`: a positive number, or `auto` (the available parallelism).
fn parse_jobs(s: &str) -> Result<usize, String> {
    if s == "auto" {
        return Ok(std::thread::available_parallelism().map_or(1, usize::from));
    }
    match s.parse::<usize>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("'{s}' is not a positive number or 'auto'")),
    }
}

fn env_or(name: &str, default: impl FnOnce() -> String) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default)
}

/// The daemon socket: `$NIX_DAEMON_SOCKET_PATH`, else under
/// `$NIX_STATE_DIR`.
fn daemon_socket() -> String {
    env_or("NIX_DAEMON_SOCKET_PATH", || {
        let state = env_or("NIX_STATE_DIR", || "/nix/var/nix".to_owned());
        format!("{state}/daemon-socket/socket")
    })
}

fn add_tree(a: AddTreeArgs) -> ExitCode {
    use ekabuild_core::content_address::ContentAddressMethod;
    let method = match a.mode.as_str() {
        "nar" => ContentAddressMethod::NixArchive,
        "git" => ContentAddressMethod::Git,
        "flat" => ContentAddressMethod::Flat,
        m => {
            eprintln!("error: unknown --mode '{m}' (nar, git or flat)");
            return ExitCode::FAILURE;
        }
    };
    let Ok(algo) = a.hash_algo.parse() else {
        eprintln!("error: unknown --hash-algo '{}'", a.hash_algo);
        return ExitCode::FAILURE;
    };
    let store_dir = env_or("NIX_STORE_DIR", || "/nix/store".to_owned());
    let opts = trees::Options {
        socket: daemon_socket().into(),
        store_dir: StoreDir::new(store_dir.trim_end_matches('/')),
        path: a.path,
        name: a.name,
        method,
        algo,
        json: a.json,
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(trees::run(opts)) {
        Ok(s) => {
            print!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let a = match cli.command {
        Command::Push(a) => a,
        Command::Lease(cmd) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let socket = PathBuf::from(daemon_socket());
            return match rt.block_on(lease::run(&socket, cmd)) {
                Ok(s) => {
                    print!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Command::Dialin(cmd) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let socket = PathBuf::from(daemon_socket());
            return match rt.block_on(dialin::run(&socket, cmd)) {
                Ok(s) => {
                    print!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Command::AddTree(a) => return add_tree(a),
        Command::Rollback(r) => {
            debug_assert!(r.to_nix);
            let o = rollback::Options {
                state_dir: r.state_dir.unwrap_or_else(machines::default_state_dir),
                nix_state: r.nix_state_dir.unwrap_or_else(|| {
                    env_or("NIX_STATE_DIR", || "/nix/var/nix".to_owned()).into()
                }),
                store_dir: env_or("NIX_STORE_DIR", || "/nix/store".to_owned()),
                dry_run: r.dry_run,
                fence_timeout: std::time::Duration::from_secs(r.fence_timeout),
            };
            return match rollback::run(&o) {
                Ok(s) => {
                    print!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Command::Machines(m) => {
            let dir = m.state_dir.unwrap_or_else(machines::default_state_dir);
            return match machines::run(&dir, m.json) {
                Ok(s) => {
                    print!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
    };
    let env = source::Env {
        store_dir: env_or("NIX_STORE_DIR", || "/nix/store".to_owned()),
        state_dir: env_or("NIX_STATE_DIR", || "/nix/var/nix".to_owned()).into(),
        ekabuild_state_dir: machines::default_state_dir(),
        socket: daemon_socket().into(),
    };
    let store = match source::Spec::parse(a.store.as_deref(), a.store_root.as_deref(), &env) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opts = push::Options {
        to: a.to,
        keys: a.keys,
        nar: !a.no_nar,
        listing: !a.no_listing,
        store,
        jobs: a.jobs,
        token_file: a.token_file,
        pack_size: a.pack_size,
        zstd_level: a.zstd_level,
        delta_bases: a
            .delta_bases
            .iter()
            .map(|g| {
                g.split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .collect(),
        delta_margin: a.delta_margin,
        manifest_version: a.manifest_version,
        paths: a.paths,
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(push::push(opts)) {
        Ok(r) => {
            if let Some(d) = r.deltas {
                eprintln!(
                    "deltas: tried {}, published {} ({} bytes, replacing {} bytes of chunks; \
                     {} from the journal)",
                    d.tried, d.published, d.bytes, d.replaced, d.journaled
                );
            }
            eprintln!(
                "pushed {} of {} paths; uploaded {} objects in {} packs ({} bytes)",
                r.pushed, r.closure, r.objects, r.packs, r.pack_bytes
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

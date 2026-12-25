//! `ekabuild`: the ekabuild command line.
//!
//! ```text
//! ekabuild push --to <CACHE> [--key FILE]... [--no-nar] [--no-listing] PATH...
//! ```
//!
//! See [`push`] and `docs/m4-design.md` §4.

mod client;
mod decompose;
mod error;
mod journal;
mod push;
mod target;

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

Path metadata comes from the daemon at $NIX_DAEMON_SOCKET_PATH; contents are \
read from the store directory ($NIX_STORE_DIR, default /nix/store). A rerun \
resumes an interrupted push.")]
    Push(PushArgs),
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
    /// Pack size in bytes.
    #[arg(long, hide = true, default_value_t = push::DEFAULT_PACK_SIZE)]
    pack_size: u64,
    /// Store paths, or symlinks to them (e.g. `./result`).
    #[arg(value_name = "PATH", required = true)]
    paths: Vec<String>,
}

fn env_or(name: &str, default: impl FnOnce() -> String) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(default)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let Command::Push(a) = cli.command;
    let store_dir = env_or("NIX_STORE_DIR", || "/nix/store".to_owned());
    let socket = env_or("NIX_DAEMON_SOCKET_PATH", || {
        let state = env_or("NIX_STATE_DIR", || "/nix/var/nix".to_owned());
        format!("{state}/daemon-socket/socket")
    });
    let opts = push::Options {
        to: a.to,
        keys: a.keys,
        nar: !a.no_nar,
        listing: !a.no_listing,
        socket: socket.into(),
        store_dir: StoreDir::new(store_dir.trim_end_matches('/')),
        token_file: a.token_file,
        pack_size: a.pack_size,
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

//! `ekabuildd`: the ekabuild daemon, a drop-in `nix-daemon` (M2a).
//!
//! Invoked as `ekabuildd`, `nix-daemon` or (through the shim) `nix daemon`:
//!
//! ```text
//! ekabuildd [--stdio] [--force-trusted|--force-untrusted|--default-trust]
//!           [--process-ops] [--socket-path PATH] [--store URI]
//!           [--coexistence auto|guest|owner|isolated] [--version]
//! ```
//!
//! One tokio process, one task per connection; see `docs/m2a-design.md`.

// The dev shell's nightly (1.100) overflows the default limit (128) proving
// spawned futures `Send`; stable 1.98 does not.
#![recursion_limit = "256"]

mod add;
mod autogc;
mod build_ops;
mod cache_deltas;
mod cache_http;
mod cas_ops;
mod cas_sync;
mod cli;
mod cold;
mod compactor;
mod dialin;
mod drv;
mod gc;
mod grpc;
mod keys;
mod lease;
mod log;
mod mesh;
mod optimise;
mod peer;
mod peer_auth;
mod peer_delta;
mod peer_fetch;
mod peer_ops;
mod provenance;
mod recursive;
mod remote;
mod remote_import;
mod reserve;
mod roots;
mod server;
mod session;
mod state;
mod store_uri;
mod subst;
mod subst_stores;
mod trees;
mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args = match cli::Args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!("Try 'ekabuildd --help' for more information.");
            return ExitCode::FAILURE;
        }
    };
    match args.action {
        cli::Action::Version => {
            println!("nix (Nix) {}", cli::NIX_VERSION);
            ExitCode::SUCCESS
        }
        cli::Action::Help => {
            print!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        cli::Action::PeerId | cli::Action::RotatePeerKey => {
            let rotate = args.action == cli::Action::RotatePeerKey;
            match server::daemon_paths(&args).and_then(|p| mesh::key_action(&p, rotate)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        cli::Action::Run => {
            log::init();
            run(args)
        }
    }
}

fn run(args: cli::Args) -> ExitCode {
    match server::run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

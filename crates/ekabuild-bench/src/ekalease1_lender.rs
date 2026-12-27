//! `ekabuild-ekalease1-lender`: an ekapkgs `ekalease1` lender for tests
//! (`docs/m6-design.md` §3.5, M6 WP9 `vm-lease`).
//!
//! ekapkgs-cli's `lease grant` (`crates/ekapkgs/src/commands/lease/grant.rs`)
//! reduced to its protocol, as `ekabuildd/tests/lease.rs` uses it: an iroh
//! endpoint on ALPN `ekapkgs/lease/1`; each connection redeems on its first
//! stream (the secret, single redemption bound to the first node id), then
//! every further stream runs one session of `CMD` (ekapkgs runs
//! `nix daemon --stdio --force-untrusted`) with the stream as its stdin and
//! stdout. Prints the `ekalease1…` ticket on stdout (and to
//! `--ticket-file`), then serves until killed.
//!
//! ```text
//! ekabuild-ekalease1-lender --bind ADDR:PORT [--addr ADDR:PORT]
//!     [--for SECS] [--jobs N] [--system S]... [--feature F]...
//!     [--ticket-file PATH] -- CMD [ARG]...
//! ```
//!
//! Relays are off; the ticket carries `--addr` (default: the bound
//! socket). Test tooling: no limits, no accounting.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use data_encoding::BASE64URL_NOPAD;
use ekabuild_peer::iroh::SecretKey;
use ekabuild_peer::lease::ekalease1;

#[derive(Debug, Parser)]
#[command(about = "A test ekapkgs `ekalease1` lender splicing streams to a command")]
struct Args {
    /// UDP address to bind.
    #[arg(long)]
    bind: SocketAddr,
    /// Address the ticket advertises (default: the bound one).
    #[arg(long)]
    addr: Option<SocketAddr>,
    /// Seconds until the lease expires.
    #[arg(long = "for", default_value_t = 3600)]
    duration: u64,
    /// Builds the borrower should run at once.
    #[arg(long, default_value_t = 1)]
    jobs: u32,
    /// Systems offered.
    #[arg(long = "system", default_value = "x86_64-linux")]
    systems: Vec<String>,
    /// Features offered.
    #[arg(long = "feature")]
    features: Vec<String>,
    /// Also write the ticket here.
    #[arg(long)]
    ticket_file: Option<PathBuf>,
    /// The command each stream runs (e.g. `nix daemon --stdio --force-untrusted`).
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ekabuild-ekalease1-lender: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ekabuild-ekalease1-lender: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(args: Args) -> Result<(), String> {
    use iroh::endpoint::presets;
    let ep = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(iroh::RelayMode::Disabled)
        .alpns(vec![ekalease1::ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr(args.bind)
        .map_err(|e| format!("binding {}: {e}", args.bind))?
        .bind()
        .await
        .map_err(|e| format!("binding {}: {e}", args.bind))?;
    let advertised = match args.addr {
        Some(a) => a,
        None => *ep
            .bound_sockets()
            .first()
            .ok_or("the endpoint has no socket")?,
    };
    let secret: [u8; 32] = SecretKey::generate().to_bytes();
    let expires_at = ekabuild_peer::lease::unix_now() + args.duration;
    let ticket = ekalease1::Ticket {
        addr: iroh::EndpointAddr::new(ep.id()).with_ip_addr(advertised),
        secret: BASE64URL_NOPAD.encode(&secret),
        expires_at,
        systems: args.systems.clone(),
        features: args.features.clone(),
        jobs: args.jobs,
    }
    .encode()?;
    if let Some(f) = &args.ticket_file {
        std::fs::write(f, format!("{ticket}\n")).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    println!("{ticket}");
    eprintln!(
        "ekabuild-ekalease1-lender: node {} on {advertised}, expires at {expires_at}",
        ep.id()
    );
    let command = Arc::new(args.command);
    let redeemed: Arc<Mutex<Option<iroh::EndpointId>>> = Arc::new(Mutex::new(None));
    while let Some(incoming) = ep.accept().await {
        let command = Arc::clone(&command);
        let redeemed = Arc::clone(&redeemed);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return;
            };
            let Ok(got) = ekalease1::read_redemption(&mut recv).await else {
                return;
            };
            let status = {
                let Ok(mut r) = redeemed.lock() else { return };
                if ekabuild_peer::lease::unix_now() >= expires_at {
                    ekalease1::Status::Expired
                } else if got != secret {
                    ekalease1::Status::BadSecret
                } else if r.is_some_and(|n| n != conn.remote_id()) {
                    ekalease1::Status::AlreadyRedeemed
                } else {
                    *r = Some(conn.remote_id());
                    ekalease1::Status::Ok
                }
            };
            eprintln!(
                "ekabuild-ekalease1-lender: redemption by {}: {status:?}",
                conn.remote_id()
            );
            let _ = ekalease1::send_status(&mut send, status, expires_at).await;
            if status != ekalease1::Status::Ok {
                let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                conn.close(ekalease1::CLOSE_DENIED.into(), b"lease denied");
                return;
            }
            while let Ok((mut qs, mut qr)) = conn.accept_bi().await {
                let mut cmd = tokio::process::Command::new(&command[0]);
                cmd.args(&command[1..])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .kill_on_drop(true);
                let Ok(mut child) = cmd.spawn() else { return };
                let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take())
                else {
                    return;
                };
                tokio::spawn(async move {
                    let out = async {
                        let _ = tokio::io::copy(&mut stdout, &mut qs).await;
                        let _ = qs.finish();
                    };
                    let inp = async move {
                        let _ = tokio::io::copy(&mut qr, &mut stdin).await;
                        drop(stdin);
                    };
                    tokio::join!(out, inp);
                    let _ = child.wait().await;
                });
            }
        });
    }
    Ok(())
}

//! `ekabuild-test-relay`: a local iroh relay for tests (concern 166, D4;
//! `vm-peer-relay`). `iroh-relay`'s own server (the approved
//! `iroh-relay` `server` feature, Decision 34), plain HTTP, no TLS, no
//! QUIC address discovery, every client admitted. Built only with this
//! crate's `test-relay` feature; never part of the daemon.
//!
//! ```text
//! ekabuild-test-relay --bind ADDR:PORT
//! ```
//!
//! Prints `http://ADDR:PORT/` once it listens, then serves until killed,
//! printing the relayed counters every `--stats-every` seconds (and to
//! `--stats-file` as JSON, for tests).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use iroh_relay::server::{RelayConfig, Server, ServerConfig};

#[derive(Debug, Parser)]
#[command(about = "A local iroh relay (plain HTTP) for tests")]
struct Args {
    /// TCP address to serve the relay on.
    #[arg(long)]
    bind: SocketAddr,
    /// Write the counters here as JSON every `--stats-every` seconds.
    #[arg(long)]
    stats_file: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    stats_every: u64,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ekabuild-test-relay: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ekabuild-test-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let mut cfg = ServerConfig::default();
    cfg.relay = Some(RelayConfig::new(args.bind));
    let server = Server::spawn(cfg).await.map_err(|e| e.to_string())?;
    let addr = server
        .http_addr()
        .ok_or_else(|| "the relay has no HTTP address".to_owned())?;
    println!("http://{addr}/");
    let m = std::sync::Arc::clone(&server.metrics().server);
    loop {
        tokio::time::sleep(Duration::from_secs(args.stats_every.max(1))).await;
        let stats = serde_json::json!({
            "accepts": m.accepts.get(),
            "uniqueClientKeys": m.unique_client_keys.get(),
            "bytesSent": m.bytes_sent.get(),
            "bytesRecv": m.bytes_recv.get(),
            "sendPacketsSent": m.send_packets_sent.get(),
            "sendPacketsRecv": m.send_packets_recv.get(),
            "sendPacketsDropped": m.send_packets_dropped.get(),
            "disconnects": m.disconnects.get(),
        });
        if let Some(p) = &args.stats_file {
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, stats.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, p);
            }
        }
    }
}

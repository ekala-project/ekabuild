//! `ekabuild-bench-serve`: serve a binary-cache directory over HTTP and
//! count the bytes sent per class (see the library docs).
//!
//! ```text
//! ekabuild-bench-serve --root DIR [--listen 127.0.0.1:0] [--addr-file FILE]
//! ```
//!
//! Prints `listening on http://ADDR` on stdout (and writes the URL to
//! `--addr-file`), then serves until killed.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "ekabuild-bench-serve",
    about = "Byte-counting static cache server"
)]
struct Args {
    /// The cache directory to serve.
    #[arg(long)]
    root: PathBuf,
    /// Address to bind.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: String,
    /// Write the base URL here once listening.
    #[arg(long)]
    addr_file: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let a = Args::parse();
    match ekabuild_bench::spawn(a.root, &a.listen).await {
        Ok((addr, _server)) => {
            let url = format!("http://{addr}");
            if let Some(f) = &a.addr_file
                && let Err(e) = std::fs::write(f, format!("{url}\n"))
            {
                eprintln!("error: writing '{}': {e}", f.display());
                return ExitCode::FAILURE;
            }
            println!("listening on {url}");
            std::future::pending::<()>().await;
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: binding {}: {e}", a.listen);
            ExitCode::FAILURE
        }
    }
}

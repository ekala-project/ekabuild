//! `ekabuild lease`: lend this daemon's build slots, or borrow another's
//! (`docs/m6-design.md` §3).
//!
//! ```text
//! ekabuild lease issue  [--for 4h] [--jobs N] [--cores N] [--disk 20G]
//!                       [--system S]... [--feature F]... [--addr HOST:PORT]...
//!                       [--timeout 4h] [--max-silent-time 30m] [--max-log-size 64M]
//!                       [--cpu 10h]
//! ekabuild lease accept TICKET|- [--trust verified|untrusted|trusted|trusted-unsigned]
//!                       [--speed F] [--key NAME:KEY]
//! ekabuild lease list   [--json]
//! ekabuild lease revoke ID
//! ekabuild lease drain  ID
//! ```
//!
//! Each subcommand is one `LeaseAdmin` call to the daemon at
//! `$NIX_DAEMON_SOCKET_PATH`, which must trust the caller. `issue` prints
//! an `ekalease2…` ticket (share it privately: it redeems the lease);
//! `accept` takes `ekalease2` tickets and ekapkgs `ekalease1` tickets.
//! `revoke` and `drain` work on either side: on the lender they end or
//! drain the lease; on the borrower they retire the executor (telling the
//! lender, for `revoke`) or stop placing on it.

use std::io::Read;
use std::path::Path;

use clap::{Args, Subcommand};
use ekabuild_core::StoreDir;
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use ekabuild_wire::version::FEATURE_EKABUILD_PEER;
use ekabuild_wire::worker::Op;
use serde_json::{Value, json};

/// `ekabuild lease …`.
#[derive(Debug, Subcommand)]
pub(crate) enum LeaseCommand {
    /// Lend build slots: print a ticket the borrower redeems once.
    Issue(IssueArgs),
    /// Borrow: redeem a ticket and build on the lease (executor `lease:<id>`).
    Accept(AcceptArgs),
    /// The leases lent and borrowed, with their state and usage.
    List {
        /// Print the daemon's JSON.
        #[arg(long)]
        json: bool,
    },
    /// End a lease now (lender), or stop using it (borrower).
    Revoke {
        /// The lease id (`lease:` prefix optional).
        id: String,
    },
    /// No new builds on a lease; running ones finish.
    Drain {
        /// The lease id (`lease:` prefix optional).
        id: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct IssueArgs {
    /// How long the lease lasts (`90s`, `30m`, `4h`, `1d`).
    #[arg(long = "for", value_name = "DURATION", default_value = "4h")]
    duration: String,
    /// Concurrent builds the borrower may run here.
    #[arg(long, value_name = "N", default_value_t = 1)]
    jobs: u32,
    /// Cores per build (default: this daemon's `cores`).
    #[arg(long, value_name = "N", default_value_t = 0)]
    cores: u32,
    /// Disk quota for the borrower's pushes, imports and outputs
    /// (`20G`, `512M`; default: none).
    #[arg(long, value_name = "SIZE")]
    disk: Option<String>,
    /// Systems offered (default: this daemon's system and extra platforms).
    #[arg(long = "system", value_name = "SYSTEM")]
    systems: Vec<String>,
    /// Features offered (default: this daemon's `system-features`).
    #[arg(long = "feature", value_name = "FEATURE")]
    features: Vec<String>,
    /// Addresses the borrower dials (default: the peer endpoint's).
    #[arg(long = "addr", value_name = "HOST:PORT")]
    addrs: Vec<String>,
    /// Cap of the borrower's `timeout` per build (`30m`, `4h`; default:
    /// this daemon's settings apply).
    #[arg(long, value_name = "DURATION")]
    timeout: Option<String>,
    /// Cap of the borrower's `max-silent-time` (`10m`; default: this
    /// daemon's).
    #[arg(long = "max-silent-time", value_name = "DURATION")]
    max_silent_time: Option<String>,
    /// Cap of the borrower's `max-build-log-size` (`64M`; default: this
    /// daemon's).
    #[arg(long = "max-log-size", value_name = "SIZE")]
    max_log_size: Option<String>,
    /// CPU time the borrower's builds may use in all (`90m`, `10h`;
    /// default: none). Counted as each build ends; once it is used up, no
    /// new builds are taken.
    #[arg(long, value_name = "DURATION")]
    cpu: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct AcceptArgs {
    /// The ticket (`ekalease2…` or `ekalease1…`), or `-` for stdin.
    ticket: String,
    /// The lease executor's trust class.
    #[arg(long, value_name = "CLASS", default_value = "verified")]
    trust: String,
    /// The executor's speed factor.
    #[arg(long, value_name = "F")]
    speed: Option<f32>,
    /// The lender's signing key for `--trust trusted` (`name:base64`),
    /// when the ticket carries none.
    #[arg(long, value_name = "NAME:KEY")]
    key: Option<String>,
}

/// The `LeaseAdmin` request of a subcommand.
pub(crate) fn request(cmd: &LeaseCommand, stdin: impl FnOnce() -> String) -> Result<Value, String> {
    Ok(match cmd {
        LeaseCommand::Issue(a) => {
            let d = parse_duration(&a.duration)?;
            json!({
                "action": "issue",
                "duration": d,
                "jobs": a.jobs,
                "cores": a.cores,
                "disk": a.disk.as_deref().map(parse_size).transpose()?.unwrap_or(0),
                "systems": a.systems,
                "features": a.features,
                "addrs": a.addrs,
                "timeout": a.timeout.as_deref().map(parse_duration).transpose()?.unwrap_or(0),
                "max_silent_time": a
                    .max_silent_time
                    .as_deref()
                    .map(parse_duration)
                    .transpose()?
                    .unwrap_or(0),
                "max_log_size": a.max_log_size.as_deref().map(parse_size).transpose()?.unwrap_or(0),
                "cpu": a.cpu.as_deref().map(parse_duration).transpose()?.unwrap_or(0),
            })
        }
        LeaseCommand::Accept(a) => {
            let ticket = if a.ticket == "-" {
                stdin()
            } else {
                a.ticket.clone()
            };
            json!({
                "action": "accept",
                "ticket": ticket.trim(),
                "trust": a.trust,
                "speed": a.speed,
                "key": a.key,
            })
        }
        LeaseCommand::List { .. } => json!({ "action": "list" }),
        LeaseCommand::Revoke { id } => json!({ "action": "revoke", "id": id }),
        LeaseCommand::Drain { id } => json!({ "action": "drain", "id": id }),
    })
}

/// `90s`, `30m`, `4h`, `1d`; a bare number is minutes. Seconds.
pub(crate) fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid duration '{s}' (expected e.g. 30m, 4h, 1d)"))?;
    let mult = match unit {
        "s" => 1,
        "" | "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(format!("invalid duration unit in '{s}' (use s, m, h or d)")),
    };
    Ok(n.saturating_mul(mult))
}

/// `20G`, `512M`, `64K` or bytes.
fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid size '{s}' (expected e.g. 20G, 512M)"))?;
    let shift = match unit {
        "" => 0,
        "K" | "k" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("invalid size unit in '{s}' (use K, M, G or T)")),
    };
    n.checked_mul(1 << shift)
        .ok_or_else(|| format!("size '{s}' is too large"))
}

/// One `LeaseAdmin` call at `socket`.
async fn call(socket: &Path, req: &Value) -> Result<Value, String> {
    let mut cfg = WorkerClientConfig::new(StoreDir::default());
    cfg.version = cfg.version.with_features([FEATURE_EKABUILD_PEER]);
    let mut c = WorkerClient::connect_unix(socket, cfg)
        .await
        .map_err(|e| format!("cannot reach the daemon at '{}': {e}", socket.display()))?;
    if !c.has_peer() {
        return Err("the daemon is not an ekabuildd with leases".into());
    }
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let out = c
        .private_call(Op::LeaseAdmin, &body, 16 << 20)
        .await
        .map_err(|e| match e {
            ClientError::Remote(e) => e.msg,
            e => e.to_string(),
        })?;
    serde_json::from_slice(&out).map_err(|e| format!("invalid answer from the daemon: {e}"))
}

fn secs(n: u64) -> String {
    match n {
        0..120 => format!("{n}s"),
        120..7200 => format!("{}m", n / 60),
        _ => format!("{}h{:02}m", n / 3600, (n % 3600) / 60),
    }
}

/// CPU seconds from microseconds, one decimal (`12.3s`).
fn cpu(usec: u64) -> String {
    format!("{}.{}s", usec / 1_000_000, (usec % 1_000_000) / 100_000)
}

/// The table `ekabuild lease list` prints.
pub(crate) fn render_list(v: &Value) -> String {
    let mut out = String::new();
    let num = |x: &Value| x.as_u64().unwrap_or(0);
    let s = |x: &Value| x.as_str().unwrap_or("-").to_owned();
    let lent = v["lent"].as_array().cloned().unwrap_or_default();
    let borrowed = v["borrowed"].as_array().cloned().unwrap_or_default();
    if lent.is_empty() && borrowed.is_empty() {
        return "no leases\n".into();
    }
    if !lent.is_empty() {
        out.push_str("lent:\n");
        for l in &lent {
            let node = l["node"]
                .as_str()
                .map_or("-".to_owned(), |n| n[..n.len().min(10)].to_owned());
            out.push_str(&format!(
                "  {} {:<9} left {:<7} borrower {:<10} jobs {} builds {} cpu {} in {} out {} disk {}/{}\n",
                s(&l["id"]),
                s(&l["state"]),
                secs(num(&l["remaining"])),
                node,
                num(&l["limits"]["jobs"]),
                num(&l["usage"]["builds"]),
                cpu(num(&l["usage"]["cpu_usec"])),
                num(&l["usage"]["bytes_in"]),
                num(&l["usage"]["bytes_out"]),
                num(&l["usage"]["disk"]),
                match num(&l["limits"]["disk"]) {
                    0 => "-".to_owned(),
                    d => d.to_string(),
                },
            ));
        }
    }
    if !borrowed.is_empty() {
        out.push_str("borrowed:\n");
        for b in &borrowed {
            let lender = s(&b["lender"]);
            out.push_str(&format!(
                "  {} {:<9} left {:<7} lender {:<10} {} trust {}",
                s(&b["executor"]),
                s(&b["state"]),
                secs(num(&b["remaining"])),
                &lender[..lender.len().min(10)],
                s(&b["kind"]),
                s(&b["trust"]),
            ));
            if b["usage"].is_object() {
                out.push_str(&format!(
                    " builds {} cpu {} in {} out {}",
                    num(&b["usage"]["builds"]),
                    cpu(num(&b["usage"]["cpu_usec"])),
                    num(&b["usage"]["bytes_in"]),
                    num(&b["usage"]["bytes_out"]),
                ));
            }
            out.push('\n');
        }
    }
    out
}

/// Run `ekabuild lease …` against `socket`; what to print on stdout.
pub(crate) async fn run(socket: &Path, cmd: LeaseCommand) -> Result<String, String> {
    let req = request(&cmd, || {
        let mut t = String::new();
        let _ = std::io::stdin().read_to_string(&mut t);
        t
    })?;
    let v = call(socket, &req).await?;
    Ok(match cmd {
        LeaseCommand::Issue(_) => {
            eprintln!(
                "lease {} until {} (Unix time). Share this ticket privately; it can be redeemed once:",
                s_or(&v["id"]),
                v["expiry"]
            );
            format!("{}\n", s_or(&v["ticket"]))
        }
        LeaseCommand::Accept(_) => format!(
            "{} ({}, trust {}) until {}\n",
            s_or(&v["executor"]),
            s_or(&v["kind"]),
            s_or(&v["trust"]),
            v["expiry"]
        ),
        LeaseCommand::List { json: true } => format!("{v:#}\n"),
        LeaseCommand::List { json: false } => render_list(&v),
        LeaseCommand::Revoke { .. } | LeaseCommand::Drain { .. } => format!(
            "lease {} ({}): {}\n",
            s_or(&v["id"]),
            s_or(&v["side"]),
            s_or(&v["state"])
        ),
    })
}

fn s_or(v: &Value) -> String {
    v.as_str().unwrap_or("-").to_owned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct T {
        #[command(subcommand)]
        c: LeaseCommand,
    }

    fn req(args: &[&str]) -> Result<Value, String> {
        let t = T::try_parse_from(std::iter::once("lease").chain(args.iter().copied()))
            .map_err(|e| e.to_string())?;
        request(&t.c, || " ekalease2abc \n".to_owned())
    }

    #[test]
    fn requests() {
        assert_eq!(
            req(&[
                "issue",
                "--for",
                "2h",
                "--jobs",
                "4",
                "--disk",
                "1G",
                "--addr",
                "10.0.0.1:7461"
            ])
            .unwrap(),
            json!({
                "action": "issue", "duration": 7200, "jobs": 4, "cores": 0,
                "disk": 1u64 << 30, "systems": [], "features": [],
                "addrs": ["10.0.0.1:7461"], "timeout": 0, "max_silent_time": 0,
                "max_log_size": 0, "cpu": 0,
            })
        );
        let caps = req(&[
            "issue",
            "--timeout",
            "1h",
            "--max-silent-time",
            "10m",
            "--max-log-size",
            "64M",
        ])
        .unwrap();
        assert_eq!(caps["timeout"], 3600);
        assert_eq!(caps["max_silent_time"], 600);
        assert_eq!(caps["max_log_size"], 64u64 << 20);
        assert_eq!(req(&["issue", "--cpu", "10h"]).unwrap()["cpu"], 36000);
        assert_eq!(req(&["issue"]).unwrap()["duration"], 4 * 3600);
        assert!(req(&["issue", "--for", "2w"]).is_err());
        assert!(req(&["issue", "--disk", "1P"]).is_err());
        assert_eq!(
            req(&["accept", "-", "--trust", "trusted", "--key", "k:AAAA"]).unwrap(),
            json!({
                "action": "accept", "ticket": "ekalease2abc", "trust": "trusted",
                "speed": null, "key": "k:AAAA",
            })
        );
        assert_eq!(req(&["accept", "x"]).unwrap()["trust"], "verified");
        assert_eq!(
            req(&["revoke", "lease:ab"]).unwrap(),
            json!({ "action": "revoke", "id": "lease:ab" })
        );
        assert_eq!(req(&["drain", "ab"]).unwrap()["action"], "drain");
        assert_eq!(req(&["list"]).unwrap(), json!({ "action": "list" }));
    }

    #[test]
    fn list_table() {
        assert_eq!(
            render_list(&json!({"lent": [], "borrowed": []})),
            "no leases\n"
        );
        let v = json!({
            "lent": [{
                "id": "ab", "state": "active", "remaining": 3700, "node": "0123456789abcdef",
                "limits": {"jobs": 2, "disk": 0}, "usage": {"builds": 3, "bytes_in": 10, "bytes_out": 20, "disk": 10, "cpu_usec": 12_345_678},
            }],
            "borrowed": [{
                "executor": "lease:cd", "state": "draining", "remaining": 90, "lender": "fedcba9876543210",
                "kind": "ekalease2", "trust": "verified", "usage": null,
            }],
        });
        assert_eq!(
            render_list(&v),
            "lent:\n  ab active    left 61m     borrower 0123456789 jobs 2 builds 3 cpu 12.3s in 10 out 20 disk 10/-\n\
             borrowed:\n  lease:cd draining  left 90s     lender fedcba9876 ekalease2 trust verified\n"
        );
    }
}

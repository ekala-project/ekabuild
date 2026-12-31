//! `ekabuild dialin`: dial-in builders (`docs/m8-dialin-design.md`).
//!
//! ```text
//! ekabuild dialin token issue  [--for 30d] [--name NAME] [--max-builders N]
//!                              [--trust trusted|trusted-unsigned|verified|untrusted]
//!                              [--key NAME:KEY]... [--addr HOST:PORT]...
//! ekabuild dialin token list   [--json]
//! ekabuild dialin token revoke ID
//! ekabuild dialin join   TOKEN|-
//! ekabuild dialin leave  [--no-wait]
//! ekabuild dialin status [--json]
//! ```
//!
//! Each subcommand is one `DialinAdmin` call to the daemon at
//! `$NIX_DAEMON_SOCKET_PATH`, which must trust the caller. `token …` runs
//! on the orchestrator (`dialin = true`); `issue` prints an `ekadialin1…`
//! token for the builders' image or user-data (keep it secret: it joins
//! the fleet). `join` and `leave` run on a builder: `join` keeps the token
//! so the daemon rejoins after restarts; `leave` drains (the
//! orchestrator's running builds here finish) and leaves.

use std::io::Read;
use std::path::Path;

use clap::{Args, Subcommand};
use ekabuild_core::StoreDir;
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use ekabuild_wire::version::FEATURE_EKABUILD_PEER;
use ekabuild_wire::worker::Op;
use serde_json::{Value, json};

/// `ekabuild dialin …`.
#[derive(Debug, Subcommand)]
pub(crate) enum DialinCommand {
    /// Orchestrator: manage join tokens.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Builder: join an orchestrator with a token (and again after restarts).
    Join {
        /// The token (`ekadialin1…`), or `-` for stdin.
        token: String,
    },
    /// Builder: drain (running builds finish), then leave the orchestrator.
    Leave {
        /// Return at once; the daemon drains and leaves in the background.
        #[arg(long)]
        no_wait: bool,
    },
    /// The orchestrator's members and tokens, and this builder's membership.
    Status {
        /// Print the daemon's JSON.
        #[arg(long)]
        json: bool,
    },
}

/// `ekabuild dialin token …`.
#[derive(Debug, Subcommand)]
pub(crate) enum TokenCommand {
    /// Issue a token builders join with (multi-use until it expires).
    Issue(IssueArgs),
    /// The tokens, with their state and members.
    List {
        /// Print the daemon's JSON.
        #[arg(long)]
        json: bool,
    },
    /// Refuse a token from now on and disconnect the builders that joined
    /// with it.
    Revoke {
        /// The token id.
        id: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct IssueArgs {
    /// How long builders may join with it (`90s`, `30m`, `4h`, `30d`).
    #[arg(long = "for", value_name = "DURATION", default_value = "30d")]
    duration: String,
    /// A name to recognise it by (e.g. the auto-scaling group).
    #[arg(long, default_value = "")]
    name: String,
    /// At most this many builders joined with it at once (default: any).
    #[arg(long, value_name = "N", default_value_t = 0)]
    max_builders: u32,
    /// The builders' trust class (Decision 33).
    #[arg(long, value_name = "CLASS", default_value = "trusted")]
    trust: String,
    /// A key the builders' outputs must be signed with (`name:base64`;
    /// default: `trusted-public-keys`).
    #[arg(long = "key", value_name = "NAME:KEY")]
    keys: Vec<String>,
    /// Addresses the builders dial (default: the peer endpoint's).
    #[arg(long = "addr", value_name = "HOST:PORT")]
    addrs: Vec<String>,
}

/// The `DialinAdmin` request of a subcommand.
pub(crate) fn request(
    cmd: &DialinCommand,
    stdin: impl FnOnce() -> String,
) -> Result<Value, String> {
    Ok(match cmd {
        DialinCommand::Token(TokenCommand::Issue(a)) => json!({
            "action": "issue-token",
            "duration": crate::lease::parse_duration(&a.duration)?,
            "name": a.name,
            "max_builders": a.max_builders,
            "trust": a.trust,
            "keys": a.keys,
            "addrs": a.addrs,
        }),
        DialinCommand::Token(TokenCommand::List { .. }) => json!({ "action": "list-tokens" }),
        DialinCommand::Token(TokenCommand::Revoke { id }) => {
            json!({ "action": "revoke-token", "id": id })
        }
        DialinCommand::Join { token } => {
            let token = if token == "-" { stdin() } else { token.clone() };
            json!({ "action": "join", "token": token.trim() })
        }
        DialinCommand::Leave { no_wait } => json!({ "action": "leave", "wait": !no_wait }),
        DialinCommand::Status { .. } => json!({ "action": "status" }),
    })
}

/// One `DialinAdmin` call at `socket`.
async fn call(socket: &Path, req: &Value) -> Result<Value, String> {
    let mut cfg = WorkerClientConfig::new(StoreDir::default());
    cfg.version = cfg.version.with_features([FEATURE_EKABUILD_PEER]);
    let mut c = WorkerClient::connect_unix(socket, cfg)
        .await
        .map_err(|e| format!("cannot reach the daemon at '{}': {e}", socket.display()))?;
    if !c.has_peer() {
        return Err("the daemon is not an ekabuildd with dial-in builders".into());
    }
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let out = c
        .private_call(Op::DialinAdmin, &body, 16 << 20)
        .await
        .map_err(|e| match e {
            ClientError::Remote(e) => e.msg,
            e => e.to_string(),
        })?;
    serde_json::from_slice(&out).map_err(|e| format!("invalid answer from the daemon: {e}"))
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("-").to_owned()
}

fn short(v: &Value) -> String {
    let n = s(v);
    n[..n.len().min(10)].to_owned()
}

fn secs(n: u64) -> String {
    match n {
        0..120 => format!("{n}s"),
        120..7200 => format!("{}m", n / 60),
        7200..172_800 => format!("{}h", n / 3600),
        _ => format!("{}d", n / 86400),
    }
}

/// The tables of `token list` (tokens) and `status` (members, builder).
pub(crate) fn render_tokens(v: &Value) -> String {
    let tokens = v["tokens"].as_array().cloned().unwrap_or_default();
    if tokens.is_empty() {
        return "no dial-in tokens\n".into();
    }
    let mut out = String::new();
    for t in &tokens {
        let name = t["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("-");
        out.push_str(&format!(
            "{} {:<12} {:<8} left {:<5} trust {} members {}/{} joins {}\n",
            s(&t["id"]),
            name,
            s(&t["state"]),
            secs(t["remaining"].as_u64().unwrap_or(0)),
            s(&t["trust"]),
            t["members"].as_u64().unwrap_or(0),
            match t["maxBuilders"].as_u64().unwrap_or(0) {
                0 => "-".to_owned(),
                n => n.to_string(),
            },
            t["joins"].as_u64().unwrap_or(0),
        ));
    }
    out
}

pub(crate) fn render_status(v: &Value) -> String {
    let mut out = String::new();
    let o = &v["orchestrator"];
    let members = o["members"].as_array().cloned().unwrap_or_default();
    if o["enabled"] == true || !members.is_empty() {
        out.push_str(&format!("dial-in builders: {}\n", members.len()));
        for m in &members {
            out.push_str(&format!(
                "  {} {:<8} token {} {} jobs {} running {} missed pings {}\n",
                s(&m["executor"]),
                s(&m["state"]),
                short(&m["token"]),
                m["systems"]
                    .as_array()
                    .map(|a| a.iter().map(s).collect::<Vec<_>>().join(","))
                    .unwrap_or_default(),
                m["maxJobs"].as_u64().unwrap_or(0),
                m["running"].as_u64().unwrap_or(0),
                m["missedPings"].as_u64().unwrap_or(0),
            ));
        }
    }
    let b = &v["builder"];
    if b.is_object() {
        out.push_str(&format!(
            "joined orchestrator {} as {}: {}",
            short(&b["orchestrator"]),
            b["executor"]
                .as_str()
                .filter(|e| !e.is_empty())
                .unwrap_or("-"),
            s(&b["state"]),
        ));
        if let Some(r) = b["reason"].as_str() {
            out.push_str(&format!(" ({r})"));
        }
        out.push('\n');
    }
    if out.is_empty() {
        out.push_str("dial-in is off and this daemon has not joined an orchestrator\n");
    }
    out
}

/// Run `ekabuild dialin …` against `socket`; what to print on stdout.
pub(crate) async fn run(socket: &Path, cmd: DialinCommand) -> Result<String, String> {
    let req = request(&cmd, || {
        let mut t = String::new();
        let _ = std::io::stdin().read_to_string(&mut t);
        t
    })?;
    let v = call(socket, &req).await?;
    Ok(match cmd {
        DialinCommand::Token(TokenCommand::Issue(_)) => {
            eprintln!(
                "dial-in token {} until {} (Unix time). Keep it secret: builders join with it:",
                s(&v["id"]),
                v["expiry"]
            );
            format!("{}\n", s(&v["token"]))
        }
        DialinCommand::Token(TokenCommand::List { json: true })
        | DialinCommand::Status { json: true } => format!("{v:#}\n"),
        DialinCommand::Token(TokenCommand::List { json: false }) => render_tokens(&v),
        DialinCommand::Token(TokenCommand::Revoke { .. }) => format!(
            "token {} revoked; {} builder(s) disconnected\n",
            s(&v["id"]),
            v["kicked"].as_array().map_or(0, Vec::len)
        ),
        DialinCommand::Status { json: false } => render_status(&v),
        DialinCommand::Join { .. } | DialinCommand::Leave { .. } => {
            render_status(&json!({ "builder": v }))
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct T {
        #[command(subcommand)]
        c: DialinCommand,
    }

    fn req(args: &[&str]) -> Result<Value, String> {
        let t = T::try_parse_from(std::iter::once("dialin").chain(args.iter().copied()))
            .map_err(|e| e.to_string())?;
        request(&t.c, || " ekadialin1abc \n".to_owned())
    }

    #[test]
    fn requests() {
        assert_eq!(
            req(&[
                "token",
                "issue",
                "--for",
                "7d",
                "--name",
                "asg",
                "--max-builders",
                "20",
                "--key",
                "fleet:AAAA",
                "--addr",
                "10.0.0.1:7461"
            ])
            .unwrap(),
            json!({
                "action": "issue-token", "duration": 7 * 86400, "name": "asg",
                "max_builders": 20, "trust": "trusted", "keys": ["fleet:AAAA"],
                "addrs": ["10.0.0.1:7461"],
            })
        );
        assert_eq!(req(&["token", "issue"]).unwrap()["duration"], 30 * 86400);
        assert!(req(&["token", "issue", "--for", "2w"]).is_err());
        assert_eq!(
            req(&["token", "list"]).unwrap(),
            json!({ "action": "list-tokens" })
        );
        assert_eq!(
            req(&["token", "revoke", "ab"]).unwrap(),
            json!({ "action": "revoke-token", "id": "ab" })
        );
        assert_eq!(
            req(&["join", "-"]).unwrap(),
            json!({ "action": "join", "token": "ekadialin1abc" })
        );
        assert_eq!(
            req(&["leave"]).unwrap(),
            json!({ "action": "leave", "wait": true })
        );
        assert_eq!(req(&["leave", "--no-wait"]).unwrap()["wait"], false);
        assert_eq!(req(&["status"]).unwrap(), json!({ "action": "status" }));
    }

    #[test]
    fn tables() {
        assert_eq!(render_tokens(&json!({"tokens": []})), "no dial-in tokens\n");
        let v = json!({"tokens": [{
            "id": "ab", "name": "asg", "state": "active", "remaining": 7 * 86400,
            "trust": "trusted", "members": 2, "maxBuilders": 0, "joins": 5,
        }]});
        assert_eq!(
            render_tokens(&v),
            "ab asg          active   left 7d    trust trusted members 2/- joins 5\n"
        );
        let st = json!({
            "orchestrator": {"enabled": true, "members": [{
                "executor": "dialin:0123", "state": "draining", "token": "abcdef0123456789",
                "systems": ["x86_64-linux"], "maxJobs": 4, "running": 1, "missedPings": 0,
            }]},
            "builder": null,
        });
        assert_eq!(
            render_status(&st),
            "dial-in builders: 1\n  dialin:0123 draining token abcdef0123 x86_64-linux jobs 4 running 1 missed pings 0\n"
        );
        let b = json!({"builder": {
            "orchestrator": "fedcba9876543210", "executor": "", "state": "refused",
            "reason": "this join token was revoked by the orchestrator",
        }});
        assert_eq!(
            render_status(&b),
            "joined orchestrator fedcba9876 as -: refused (this join token was revoked by the orchestrator)\n"
        );
        assert!(render_status(&json!({})).contains("dial-in is off"));
    }
}

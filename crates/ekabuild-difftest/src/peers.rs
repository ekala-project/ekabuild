//! The peer difftest (`docs/m6-design.md` §9.3, M6 WP9): the candidate
//! `ekabuild-peers` is an ekabuildd **home** with `max-jobs = 0` on the run
//! directory (the same store as every other backend, so paths agree) and
//! two ekabuildd **peers** reached over iroh on loopback (`ekabuild://`
//! machines, direct addresses, no relay), each on a relocated store whose
//! logical store dir is the run's. Every probe is therefore built on a
//! peer, its inputs staged by CAS or fetched peer to peer under home's
//! grants, and its outputs copied home.
//!
//! As in a fleet (§4.2, §8.2): home signs nothing but holds an upload key
//! the peers trust (`remote-upload-secret-key-file`), the peers sign their
//! outputs with keys home trusts, and they give home `build`, `serve` and
//! `orchestrate`. The keys are fixed test seeds.
//!
//! After the probes, home's `remote/machines.json` is read for the
//! per-link counters ([`LinkReport`]): intermediates must never cross
//! home's link (no relayed bytes, no relay fallback).

use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::backend::{Backend, Daemon, DaemonArgs, RunDir, Tools, io};

/// The two peers' names.
const PEERS: [&str; 2] = ["a", "b"];

/// The machines' supported features: floating content-addressed
/// derivations require `ca-derivations` of the machine that builds them
/// (upstream's `getRequiredSystemFeatures`), as for `nix.buildMachines`.
const FEATURES: &str = "ca-derivations";

/// The running peers of a run.
#[derive(Debug)]
pub struct Mesh {
    _daemons: Vec<Daemon>,
    status: PathBuf,
    peers: Vec<PathBuf>,
}

/// Home's per-link counters after the probes (from
/// `remote/machines.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinkReport {
    /// Intermediate bytes relayed through home (E1: 0).
    pub relayed_bytes: u64,
    /// Direct fetches that fell back to a relay (E1: 0).
    pub relay_fallbacks: u64,
    /// Paths and bytes fetched peer to peer.
    pub peer_paths: u64,
    pub peer_bytes: u64,
    /// Builds the peers ran for home.
    pub remote_builds: u64,
    /// Outputs copied home.
    pub fetched_paths: u64,
    /// Imports home accepted without a check (must be 0).
    pub unchecked_imports: u64,
}

impl LinkReport {
    /// Why the counters break the peer gate, if they do.
    pub fn violations(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.relayed_bytes > 0 {
            v.push(format!(
                "{} intermediate bytes crossed home's link",
                self.relayed_bytes
            ));
        }
        if self.relay_fallbacks > 0 {
            v.push(format!("{} relay fallbacks", self.relay_fallbacks));
        }
        if self.unchecked_imports > 0 {
            v.push(format!("{} unchecked imports", self.unchecked_imports));
        }
        if self.remote_builds == 0 {
            v.push("no build ran on a peer".into());
        }
        v
    }
}

/// A Nix signing key pair from a fixed seed: (`name:secret`, `name:public`).
fn key(name: &str, seed: u8) -> Result<(String, String), Error> {
    let sk = ekacas::keys::SecretKey::from_seed(name, &[seed; 32]);
    let pk = sk
        .to_public_key()
        .map_err(|e| Error::new(format!("key {name}: {e:?}")))?;
    Ok((sk.to_string_repr(), pk.to_string_repr()))
}

fn free_udp_port() -> Result<u16, Error> {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .map_err(|e| Error::new(format!("a free UDP port: {e}")))
}

fn write(path: &Path, text: &str) -> Result<(), Error> {
    fs::write(path, text).map_err(|e| io(path, e))
}

/// `ekabuildd … --peer-id` with `env` and `args`: the node id (created).
fn node_id(tools: &Tools, env: &[(String, String)], args: &[String]) -> Result<String, Error> {
    let out = Command::new(&tools.ekabuildd)
        .args(args)
        .arg("--peer-id")
        .env_clear()
        .envs(env.iter().cloned())
        .output()
        .map_err(|e| Error::new(format!("ekabuildd --peer-id: {e}")))?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() || id.len() != 64 {
        return Err(Error::new(format!(
            "ekabuildd --peer-id failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(id)
}

impl Mesh {
    /// Start the peers and append home's machines and keys to the run's
    /// `nix.conf` (which [`RunDir::create`] wrote; later lines win).
    ///
    /// A relocated store always builds in the namespace sandbox (as
    /// upstream's diverted stores), so the peers do even when home's run
    /// is unsandboxed: `sandbox-paths` binds `/bin/sh` to `shell` and the
    /// host's `/nix/store` (the builders' bash and coreutils), as
    /// [`RunDir::create`] does for sandboxed runs.
    pub fn start(run: &RunDir, tools: &Tools, shell: &Path) -> Result<Self, Error> {
        let keys = run.root.join("peer-keys");
        fs::create_dir_all(&keys).map_err(|e| io(&keys, e))?;
        let (up_sk, up_pk) = key("difftest-home-upload-1", 1)?;
        let up_file = keys.join("upload.sec");
        write(&up_file, &up_sk)?;
        let home_id = node_id(tools, &run.env(tools), &[])?;
        let logical = run.store();
        let system = format!("{}-linux", std::env::consts::ARCH);
        let sandbox_conf = format!(
            "sandbox = true\n\
             sandbox-fallback = false\n\
             sandbox-paths = /bin/sh={} /nix/store\n",
            shell.display()
        );
        let mut daemons = Vec::new();
        let mut lines = Vec::new();
        let mut peer_pks = Vec::new();
        let mut peers = Vec::new();
        for (i, name) in PEERS.iter().enumerate() {
            let dir = run.root.join(format!("peer-{name}"));
            for d in ["etc", "root", "tmp", "home"] {
                let p = dir.join(d);
                fs::create_dir_all(&p).map_err(|e| io(&p, e))?;
            }
            let (sk, pk) = key(&format!("difftest-peer-{name}-1"), 2 + i as u8)?;
            let sk_file = keys.join(format!("{name}.sec"));
            write(&sk_file, &sk)?;
            peer_pks.push(pk);
            let port = free_udp_port()?;
            write(
                &dir.join("etc/nix.conf"),
                &format!(
                    "build-users-group =\n\
                     {sandbox_conf}\
                     substituters =\n\
                     experimental-features = nix-command ca-derivations\n\
                     max-jobs = 2\n\
                     cores = 1\n\
                     fsync-metadata = false\n\
                     builders =\n\
                     peer-listen = 127.0.0.1:{port}\n\
                     peer-allow = {home_id}=build,serve,orchestrate\n\
                     trusted-public-keys = {up_pk}\n\
                     secret-key-files = {}\n",
                    sk_file.display()
                ),
            )?;
            let s = |p: PathBuf| p.to_string_lossy().into_owned();
            let mut env = crate::backend::log_env();
            env.extend([
                ("PATH".to_owned(), s(tools.nix_bin.clone())),
                ("HOME".to_owned(), s(dir.join("home"))),
                ("TMPDIR".to_owned(), s(dir.join("tmp"))),
                ("NIX_CONF_DIR".to_owned(), s(dir.join("etc"))),
                ("NIX_USER_CONF_FILES".to_owned(), String::new()),
                ("NIX_DAEMON_SOCKET_PATH".to_owned(), s(dir.join("socket"))),
            ]);
            let args = vec![
                "--store".to_owned(),
                format!(
                    "local?root={}&store={}",
                    dir.join("root").display(),
                    logical.display()
                ),
            ];
            let id = node_id(tools, &env, &args)?;
            daemons.push(Daemon::spawn(
                Backend::Ekabuild,
                tools,
                &DaemonArgs {
                    env,
                    cwd: dir.clone(),
                    socket: dir.join("socket"),
                    log: dir.join("daemon.log"),
                    extra_args: args,
                },
            )?);
            lines.push(format!(
                "ekabuild://{id}?addr=127.0.0.1:{port} {system} - 2 1 {FEATURES} -"
            ));
            peers.push(dir);
        }
        let conf = run.root.join("etc/nix.conf");
        let mut text = fs::read_to_string(&conf).map_err(|e| io(&conf, e))?;
        text.push_str(&format!(
            "max-jobs = 0\n\
             builders = {}\n\
             trusted-public-keys = {}\n\
             remote-upload-secret-key-file = {}\n",
            lines.join(" ; "),
            peer_pks.join(" "),
            up_file.display()
        ));
        write(&conf, &text)?;
        Ok(Self {
            _daemons: daemons,
            status: run.root.join("ekabuild/remote/machines.json"),
            peers,
        })
    }

    /// The peers' run directories (logs: `daemon.log`).
    pub fn peer_dirs(&self) -> &[PathBuf] {
        &self.peers
    }

    /// Home's counters, once the status file (rewritten every 2 s) has
    /// caught up with `builds` copy-backs, or after 20 s.
    pub fn links(&self, builds: u64) -> Result<LinkReport, Error> {
        let start = std::time::Instant::now();
        loop {
            let r = self.read_links();
            if r.as_ref().is_ok_and(|r| r.fetched_paths >= builds)
                || start.elapsed() > std::time::Duration::from_secs(20)
            {
                return r;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    fn read_links(&self) -> Result<LinkReport, Error> {
        let text = fs::read_to_string(&self.status).map_err(|e| io(&self.status, e))?;
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| Error::new(format!("{}: {e}", self.status.display())))?;
        let u = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
        let mut r = LinkReport {
            relayed_bytes: u(&v["homeLink"]["relayedBytes"]),
            relay_fallbacks: u(&v["homeLink"]["relayFallbacks"]),
            unchecked_imports: u(&v["imports"]["unchecked"]),
            ..LinkReport::default()
        };
        for m in v["machines"].as_array().into_iter().flatten() {
            let t = &m["transfer"];
            r.peer_paths += u(&t["peerPaths"]);
            r.peer_bytes += u(&t["peerBytes"]);
            r.fetched_paths += u(&t["fetchedPaths"]);
            r.remote_builds += m["builds"].as_array().map_or(0, |b| b.len() as u64);
        }
        Ok(r)
    }
}

//! Isolated daemon instances: a run directory with its own store, state,
//! logs and `nix.conf`, and the daemon process serving it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::Error;

/// Which daemon serves the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The C++ `nix-daemon` of the pin.
    Cpp,
    /// `ekabuildd --coexistence isolated`.
    Ekabuild,
    /// An ekabuildd home with `max-jobs = 0` building everything on two
    /// ekabuildd peers over iroh ([`crate::peers`]).
    EkabuildPeers,
}

impl Backend {
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "cpp" => Ok(Self::Cpp),
            "ekabuild" => Ok(Self::Ekabuild),
            "ekabuild-peers" => Ok(Self::EkabuildPeers),
            _ => Err(Error::new(format!(
                "unknown backend '{s}' (want cpp, ekabuild or ekabuild-peers)"
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Cpp => "cpp",
            Self::Ekabuild => "ekabuild",
            Self::EkabuildPeers => "ekabuild-peers",
        }
    }

    /// Whether it runs ekabuildd.
    pub fn is_ekabuild(self) -> bool {
        matches!(self, Self::Ekabuild | Self::EkabuildPeers)
    }
}

/// Where the tools come from.
#[derive(Debug, Clone)]
pub struct Tools {
    /// Directory holding the pinned C++ `nix-daemon` and `nix-instantiate`.
    pub nix_bin: PathBuf,
    /// The `ekabuildd` binary.
    pub ekabuildd: PathBuf,
}

/// The layout of one run. Every backend uses the same `root` path in turn,
/// so store paths (which depend on the store dir) are identical across
/// backends and NAR hashes of self-referencing outputs are comparable.
#[derive(Debug, Clone)]
pub struct RunDir {
    pub root: PathBuf,
}

impl RunDir {
    pub fn store(&self) -> PathBuf {
        self.root.join("store")
    }
    pub fn socket(&self) -> PathBuf {
        self.root.join("socket")
    }
    fn state(&self) -> PathBuf {
        self.root.join("var/nix")
    }
    fn conf_dir(&self) -> PathBuf {
        self.root.join("etc")
    }
    pub fn daemon_log(&self) -> PathBuf {
        self.root.join("daemon.log")
    }

    /// Creates the directories and `nix.conf`.
    ///
    /// The settings follow upstream's functional-test profile
    /// (`nix:tests/functional/common/init.sh:46-57`): no build users, no
    /// substituters, every user trusted, plus `ca-derivations` and the
    /// daemon-wide `max-jobs = 2` that docs/m3-design.md §8 item 3 asks of
    /// test daemons.
    ///
    /// With `sandbox`, both daemons get the same sandbox configuration:
    /// `sandbox = true` without fallback (a host without the sandbox fails
    /// loudly instead of silently comparing unsandboxed builds), and
    /// `sandbox-paths` binding `/bin/sh` to `shell` and the host's
    /// `/nix/store` (where the builders' bash and coreutils live; upstream's
    /// functional tests do the same for a separate test store) instead of
    /// each daemon's own default `/bin/sh`.
    pub fn create(&self, sandbox: Option<&Path>) -> Result<(), Error> {
        for d in [
            self.store(),
            self.state(),
            self.root.join("var/log/nix"),
            self.conf_dir(),
            self.root.join("home"),
            self.root.join("tmp"),
        ] {
            fs::create_dir_all(&d).map_err(|e| io(&d, e))?;
        }
        let sandbox_conf = match sandbox {
            None => "sandbox = false\n".to_owned(),
            Some(shell) => format!(
                "sandbox = true\n\
                 sandbox-fallback = false\n\
                 sandbox-paths = /bin/sh={} /nix/store\n",
                shell.display()
            ),
        };
        let conf = format!(
            "build-users-group =\n\
             {sandbox_conf}\
             substituters =\n\
             trusted-users = *\n\
             experimental-features = nix-command ca-derivations\n\
             max-jobs = 2\n\
             cores = 1\n\
             fsync-metadata = false\n"
        );
        let path = self.conf_dir().join("nix.conf");
        fs::write(&path, conf).map_err(|e| io(&path, e))
    }

    /// The environment shared by the daemon and its clients.
    pub fn env(&self, tools: &Tools) -> Vec<(String, String)> {
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let home = self.root.join("home");
        let mut env = log_env();
        env.extend([
            ("PATH".into(), s(tools.nix_bin.clone())),
            ("HOME".into(), s(home.clone())),
            ("XDG_CONFIG_HOME".into(), s(home.join(".config"))),
            ("XDG_CACHE_HOME".into(), s(home.join(".cache"))),
            ("XDG_DATA_HOME".into(), s(home.join(".local/share"))),
            ("XDG_STATE_HOME".into(), s(home.join(".local/state"))),
            ("TMPDIR".into(), s(self.root.join("tmp"))),
            ("NIX_STORE_DIR".into(), s(self.store())),
            ("NIX_STATE_DIR".into(), s(self.state())),
            ("NIX_LOG_DIR".into(), s(self.root.join("var/log/nix"))),
            ("NIX_CONF_DIR".into(), s(self.conf_dir())),
            ("NIX_USER_CONF_FILES".into(), String::new()),
            ("NIX_DAEMON_SOCKET_PATH".into(), s(self.socket())),
            ("EKABUILD_STATE_DIR".into(), s(self.root.join("ekabuild"))),
        ]);
        env
    }

    /// The environment of a client of the running daemon.
    pub fn client_env(&self, tools: &Tools) -> Vec<(String, String)> {
        let mut env = self.env(tools);
        env.push((
            "NIX_REMOTE".into(),
            format!("unix://{}", self.socket().display()),
        ));
        env
    }

    /// Makes the tree writable and removes it.
    pub fn remove(&self) -> Result<(), Error> {
        if !self.root.exists() {
            return Ok(());
        }
        make_writable(&self.root);
        fs::remove_dir_all(&self.root).map_err(|e| io(&self.root, e))
    }
}

/// `EKABUILD_LOG`, passed on to the daemons when set (their logs are
/// `daemon.log` in each run directory).
pub fn log_env() -> Vec<(String, String)> {
    std::env::var("EKABUILD_LOG")
        .map(|v| vec![("EKABUILD_LOG".to_owned(), v)])
        .unwrap_or_default()
}

/// How to start a daemon ([`Daemon::spawn`]).
#[derive(Debug, Clone)]
pub struct DaemonArgs {
    /// Its whole environment.
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
    /// The socket it creates (`NIX_DAEMON_SOCKET_PATH` in `env`).
    pub socket: PathBuf,
    /// Its stdout and stderr.
    pub log: PathBuf,
    /// More arguments (e.g. `--store /root`).
    pub extra_args: Vec<String>,
}

/// A running daemon, stopped on drop.
#[derive(Debug)]
pub struct Daemon {
    child: Option<Child>,
}

impl Daemon {
    /// Starts `backend` on `run` and waits for its socket.
    pub fn start(backend: Backend, run: &RunDir, tools: &Tools) -> Result<Self, Error> {
        Self::spawn(
            backend,
            tools,
            &DaemonArgs {
                env: run.env(tools),
                cwd: run.root.clone(),
                socket: run.socket(),
                log: run.daemon_log(),
                extra_args: Vec::new(),
            },
        )
    }

    /// Starts `backend` as `args` say and waits for its socket.
    pub fn spawn(backend: Backend, tools: &Tools, args: &DaemonArgs) -> Result<Self, Error> {
        let socket = args.socket.clone();
        let _ = fs::remove_file(&socket);
        let log_path = args.log.clone();
        let log = fs::File::create(&log_path).map_err(|e| io(&log_path, e))?;
        let log2 = log.try_clone().map_err(|e| io(&log_path, e))?;
        let mut cmd = match backend {
            Backend::Cpp => Command::new(tools.nix_bin.join("nix-daemon")),
            Backend::Ekabuild | Backend::EkabuildPeers => {
                let mut c = Command::new(&tools.ekabuildd);
                c.args(["--coexistence", "isolated"]);
                c
            }
        };
        cmd.args(&args.extra_args)
            .env_clear()
            .envs(args.env.clone())
            .current_dir(&args.cwd)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log2);
        let child = cmd
            .spawn()
            .map_err(|e| Error::new(format!("starting the {} daemon: {e}", backend.name())))?;
        let mut d = Self { child: Some(child) };
        let start = Instant::now();
        while !socket.exists() {
            if let Some(c) = d.child.as_mut()
                && let Ok(Some(status)) = c.try_wait()
            {
                d.child = None;
                return Err(Error::new(format!(
                    "the {} daemon exited with {status} before creating its socket; log:\n{}",
                    backend.name(),
                    tail(&log_path)
                )));
            }
            if start.elapsed() > Duration::from_secs(30) {
                return Err(Error::new(format!(
                    "the {} daemon did not create '{}' within 30 s; log:\n{}",
                    backend.name(),
                    socket.display(),
                    tail(&log_path)
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(d)
    }

    /// SIGTERM, then SIGKILL after 10 s.
    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The last lines of a log file.
pub fn tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}

pub(crate) fn make_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_owned()];
    while let Some(p) = stack.pop() {
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            let _ = fs::set_permissions(
                &p,
                fs::Permissions::from_mode(md.permissions().mode() | 0o700),
            );
            if let Ok(rd) = fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
}

pub(crate) fn io(path: &Path, e: std::io::Error) -> Error {
    Error::new(format!("{}: {e}", path.display()))
}

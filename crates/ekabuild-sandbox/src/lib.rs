//! Linux build sandbox helper (M3, `docs/m3-design.md` §4).
//!
//! The daemon never forks: it spawns the small single-threaded binary
//! `ekabuild-sandbox` with [`std::process::Command`] (or tokio's), and that
//! binary sets up and runs the builder in two stages (§4.2):
//!
//! - **Stage 1** (the process the daemon spawns) reads the [`SandboxSpec`],
//!   checks fd hygiene, becomes a child subreaper, enters the isolation
//!   ([`Isolation`]), spawns stage 2, supervises it (timeout, lifeline), kills
//!   and reaps the whole process tree afterwards, writes a [`Report`] and
//!   relays the builder's exit status.
//! - **Stage 2** (`/proc/self/exe --stage2`) sets `PR_SET_PDEATHSIG`, calls
//!   `setsid`, prepares the root (namespaces only), applies the hardening
//!   (§4.2 stage 2 step 4), writes `"\2\n"` and `exec`s the builder with
//!   [`std::os::unix::process::CommandExt::exec`].
//!
//! Only [`Isolation::None`] (`sandbox = false`/`relaxed`, M3a) is
//! implemented. [`Isolation::Namespaces`] is the M3b seam and is refused
//! with a setup error until Decision D2 (`unsafe` for `unshare`) is made.
//!
//! # Invocation contract
//!
//! The daemon spawns the helper binary with no arguments and:
//!
//! - **stdin**: a pipe. The daemon writes the spec as one line of JSON
//!   ([`SandboxSpec::to_line`]). If [`SandboxSpec::lifeline`] is set, it then
//!   keeps the pipe open for the whole build; closing it (or writing
//!   anything more) cancels the build. Otherwise it may close the pipe.
//! - **stdout**: where the helper writes its [`Report`] (one JSON line) when
//!   it is done. A pipe or `/dev/null`. The builder never sees it.
//! - **stderr**: the PTY slave or pipe that carries the build log. The
//!   builder's stdout and stderr both go there (upstream dups stderr onto
//!   stdout, `nix:src/libstore/unix/build/child.cc:27-29`). Before the builder
//!   runs, the stream follows upstream's setup protocol
//!   (`nix:src/libstore/unix/build/unix-derivation-builder.cc:540-570`): lines
//!   that are neither of the following are debug messages, `"\2\n"` means the
//!   builder is about to be exec'd, and `"\1"` plus a message line means the
//!   setup failed.
//! - **no other fds**: every fd above 2 must be close-on-exec (Rust's
//!   standard library opens everything `O_CLOEXEC`). The helper refuses to
//!   run when one is not, because it cannot close it without `unsafe`.
//!
//! Exit status: the builder's own (same code, or the same signal re-raised,
//! except signals Rust ignores such as `SIGPIPE`, which become `128 + n`), or
//! [`EXIT_SETUP_FAILED`] when the builder never ran. The [`Report`] is
//! authoritative.
//!
//! **Cancellation.** Prefer closing the lifeline: the helper then kills and
//! reaps the whole tree. `SIGKILL` on the helper kills the builder (through
//! its `PR_SET_PDEATHSIG`), but not the builder's own descendants; send
//! `SIGKILL` to the builder's process group ([`Report::builder_pid`], or the
//! helper's child) first in that case.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[doc(hidden)]
pub mod helper;

/// The only accepted [`SandboxSpec::version`].
pub const SPEC_VERSION: u32 = 1;

/// The helper's exit code when the builder was never exec'd (bad spec,
/// unsupported feature, setup syscall failure). As `env(1)` and container
/// runtimes use 125 for "the wrapper itself failed".
pub const EXIT_SETUP_FAILED: i32 = 125;

/// Upper bound on the size of the JSON spec line read from stdin.
pub const MAX_SPEC_BYTES: u64 = 64 << 20;

/// Everything the helper needs to run one builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    /// Must be [`SPEC_VERSION`].
    pub version: u32,
    /// Absolute path of the builder executable. `argv[0]` is its basename,
    /// as upstream (`unix-derivation-builder.cc`, `runChild`).
    pub builder: PathBuf,
    /// `argv[1..]`.
    pub args: Vec<String>,
    /// The builder's complete environment; nothing else is inherited. It
    /// reaches `execve` sorted by key, as upstream's `std::map`.
    pub env: BTreeMap<String, String>,
    /// The builder's working directory (the build dir). Absolute.
    pub cwd: PathBuf,
    /// How the builder is isolated from the host.
    pub isolation: Isolation,
    /// The per-process hardening applied just before `exec`.
    pub hardening: Hardening,
    /// Wall-clock limit in seconds, counted from the start of stage 2. On
    /// expiry the whole tree is killed and [`Report::timed_out`] is set.
    /// The scheduler enforces `timeout`/`max-silent-time` itself as well
    /// (§6); this is the helper-side backstop.
    pub timeout_secs: Option<u64>,
    /// Treat stdin as a lifeline after the spec line: EOF or any further
    /// input cancels the build (whole tree killed, [`Report::cancelled`]).
    pub lifeline: bool,
}

/// The isolation mode: the seam where the M3b namespace sandbox plugs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Isolation {
    /// No namespaces: `sandbox = false`, `relaxed` with `__noChroot`. The
    /// builder runs as the daemon uid in the host's view of the system,
    /// only with the [`Hardening`] (BE §3.10).
    None,
    /// The unprivileged namespace sandbox of §4.2 (M3b). Not implemented:
    /// entering it needs `unshare`, which waits on Decision D2. The spec is
    /// accepted by the parser so the daemon can be written against it, and
    /// refused by the helper with a setup error.
    Namespaces(NamespaceSpec),
}

/// Namespace sandbox parameters (M3b). Only the fields needed to fix the
/// wire shape exist so far; mounts, `/etc` files and devices come with M3b.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceSpec {
    /// Give the builder a private network namespace with only `lo`
    /// (everything but FODs and impure derivations, §4.4).
    pub private_network: bool,
}

/// Per-process hardening applied in stage 2 right before `exec`, in
/// upstream's order (`nix:src/libstore/linux/build/linux-derivation-builder.cc`,
/// `enterChroot`, and `unix-derivation-builder.cc`, `runChild`). Also applied
/// without namespaces. `RLIMIT_CORE = 0` (hard limit unchanged) and
/// `umask 022` are always applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hardening {
    /// `PR_SET_NO_NEW_PRIVS`; `false` is `allow-new-privileges = true`.
    pub no_new_privs: bool,
    /// The seccomp filter of §4.4 (`filter-syscalls`). **Not implemented**
    /// (needs D2); `true` is a setup error.
    pub filter_syscalls: bool,
    /// Landlock `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, best effort as
    /// upstream. Not implemented yet (the `landlock` crate is not a workspace
    /// dependency); `true` logs a setup debug line and continues, as upstream
    /// does on a kernel without Landlock.
    pub landlock: bool,
    /// `personality(2)` flags (`nix:src/libstore/linux/personality.cc`).
    pub personality: Personality,
}

/// `personality(2)` flags. **Not implemented** (rustix has no
/// `personality`; needs D2): any `true` is a setup error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Personality {
    /// `PER_LINUX32`: i686 on x86_64 and the 32-bit ARM systems.
    pub linux32: bool,
    /// `ADDR_NO_RANDOMIZE`; upstream always sets it for Linux builds.
    pub addr_no_randomize: bool,
}

impl Hardening {
    /// What upstream applies by default on Linux (`allow-new-privileges =
    /// false`, `filter-syscalls = true`, Landlock, no ASLR). Until D2 the
    /// helper refuses this; see [`Hardening::available`].
    pub fn upstream_defaults() -> Self {
        Self {
            no_new_privs: true,
            filter_syscalls: true,
            landlock: true,
            personality: Personality {
                linux32: false,
                addr_no_randomize: true,
            },
        }
    }

    /// The subset of [`Hardening::upstream_defaults`] the helper can apply
    /// without `unsafe`: `NO_NEW_PRIVS` only.
    pub fn available() -> Self {
        Self {
            no_new_privs: true,
            filter_syscalls: false,
            landlock: false,
            personality: Personality::default(),
        }
    }
}

/// A spec the helper refuses.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpecError {
    #[error("unsupported sandbox spec version {0} (expected {SPEC_VERSION})")]
    Version(u32),
    #[error("{what} must be an absolute path: {path:?}")]
    NotAbsolute { what: &'static str, path: PathBuf },
    #[error("{0} contains a NUL byte")]
    Nul(String),
    #[error("invalid environment variable name {0:?}")]
    EnvName(String),
    #[error("{0} is not supported yet (needs Decision D2: unsafe for sandbox syscalls)")]
    Unsupported(&'static str),
}

impl SandboxSpec {
    /// Check everything that can be checked before spawning anything.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.version != SPEC_VERSION {
            return Err(SpecError::Version(self.version));
        }
        for (what, path) in [("builder", &self.builder), ("cwd", &self.cwd)] {
            if !path.is_absolute() {
                return Err(SpecError::NotAbsolute {
                    what,
                    path: path.clone(),
                });
            }
            if path.as_os_str().as_encoded_bytes().contains(&0) {
                return Err(SpecError::Nul(what.to_owned()));
            }
        }
        for (i, arg) in self.args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(SpecError::Nul(format!("argument {}", i + 1)));
            }
        }
        for (name, value) in &self.env {
            if name.is_empty() || name.contains(['=', '\0']) {
                return Err(SpecError::EnvName(name.clone()));
            }
            if value.contains('\0') {
                return Err(SpecError::Nul(format!("environment variable {name}")));
            }
        }
        if let Isolation::Namespaces(_) = self.isolation {
            return Err(SpecError::Unsupported("the namespace sandbox"));
        }
        if self.hardening.filter_syscalls {
            return Err(SpecError::Unsupported(
                "the seccomp filter (filter-syscalls)",
            ));
        }
        let p = &self.hardening.personality;
        if p.linux32 || p.addr_no_randomize {
            return Err(SpecError::Unsupported("personality(2)"));
        }
        Ok(())
    }

    /// The spec as the single JSON line the helper reads from stdin.
    pub fn to_line(&self) -> Vec<u8> {
        // Serializing these types cannot fail: string keys, no custom impls.
        let mut line = serde_json::to_vec(self).unwrap_or_default();
        line.push(b'\n');
        line
    }
}

/// What the helper writes to its stdout when it is done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// How the builder ended; `None` if it was never exec'd.
    pub status: Option<BuilderStatus>,
    /// Why the builder was never started (also sent as `"\1"` on stderr).
    pub setup_error: Option<String>,
    /// `execve` of the builder failed (after `"\2\n"`, as upstream; the
    /// status is then exit code 1).
    pub exec_error: Option<String>,
    /// The builder's pid (also its process group and session id).
    pub builder_pid: Option<u32>,
    /// Killed because [`SandboxSpec::timeout_secs`] expired.
    pub timed_out: bool,
    /// Killed because the lifeline was closed.
    pub cancelled: bool,
    /// Processes still alive after the builder ended, killed by the helper.
    pub stragglers_killed: u32,
}

/// How the builder process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuilderStatus {
    Exited { code: i32 },
    Signaled { signal: i32, core_dumped: bool },
}

impl Report {
    /// Parse the helper's stdout.
    pub fn parse(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    pub(crate) fn setup_failed(message: String) -> Self {
        Self {
            status: None,
            setup_error: Some(message),
            exec_error: None,
            builder_pid: None,
            timed_out: false,
            cancelled: false,
            stragglers_killed: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SandboxSpec {
        SandboxSpec {
            version: SPEC_VERSION,
            builder: "/bin/sh".into(),
            args: vec!["-c".into(), "true".into()],
            env: BTreeMap::from([("PATH".into(), "/path-not-set".into())]),
            cwd: "/".into(),
            isolation: Isolation::None,
            hardening: Hardening::available(),
            timeout_secs: None,
            lifeline: false,
        }
    }

    #[test]
    fn line_round_trips() {
        let s = spec();
        let line = s.to_line();
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(line.last(), Some(&b'\n'));
        let back: SandboxSpec = serde_json::from_slice(&line).unwrap();
        assert_eq!(back, s);
        let ns = SandboxSpec {
            isolation: Isolation::Namespaces(NamespaceSpec {
                private_network: true,
            }),
            ..s
        };
        let json = serde_json::to_string(&ns).unwrap();
        assert!(json.contains(r#""isolation":{"mode":"namespaces","private_network":true}"#));
        assert_eq!(serde_json::from_str::<SandboxSpec>(&json).unwrap(), ns);
    }

    #[test]
    fn validation() {
        assert_eq!(spec().validate(), Ok(()));
        let bad = |f: fn(&mut SandboxSpec)| {
            let mut s = spec();
            f(&mut s);
            s.validate().unwrap_err()
        };
        assert_eq!(bad(|s| s.version = 2), SpecError::Version(2));
        assert!(matches!(
            bad(|s| s.builder = "sh".into()),
            SpecError::NotAbsolute { .. }
        ));
        assert!(matches!(
            bad(|s| s.cwd = "build".into()),
            SpecError::NotAbsolute { .. }
        ));
        assert!(matches!(
            bad(|s| s.args.push("a\0b".into())),
            SpecError::Nul(_)
        ));
        assert!(matches!(
            bad(|s| {
                s.env.insert("A=B".into(), String::new());
            }),
            SpecError::EnvName(_)
        ));
        assert!(matches!(
            bad(|s| {
                s.env.insert(String::new(), String::new());
            }),
            SpecError::EnvName(_)
        ));
        assert!(matches!(
            bad(|s| s.isolation = Isolation::Namespaces(NamespaceSpec::default())),
            SpecError::Unsupported(_)
        ));
        assert!(matches!(
            bad(|s| s.hardening = Hardening::upstream_defaults()),
            SpecError::Unsupported(_)
        ));
        let mut s = spec();
        s.hardening.landlock = true;
        assert_eq!(s.validate(), Ok(()));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut v = serde_json::to_value(spec()).unwrap();
        v["sandbox_paths"] = serde_json::json!([]);
        assert!(serde_json::from_value::<SandboxSpec>(v).is_err());
    }

    #[test]
    fn report_round_trips() {
        let r = Report {
            status: Some(BuilderStatus::Signaled {
                signal: 9,
                core_dumped: false,
            }),
            builder_pid: Some(42),
            timed_out: true,
            ..Report::setup_failed(String::new())
        };
        let json = serde_json::to_vec(&r).unwrap();
        assert_eq!(Report::parse(&json).unwrap(), r);
    }
}

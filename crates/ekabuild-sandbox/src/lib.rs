//! Linux build sandbox helper (M3, `docs/m3-design.md` §4).
//!
//! The daemon never forks: it spawns the small single-threaded binary
//! `ekabuild-sandbox` with [`std::process::Command`] (or tokio's), and that
//! binary sets up and runs the builder in two stages (§4.2):
//!
//! - **Stage 1** (the process the daemon spawns) reads the [`SandboxSpec`],
//!   checks fd hygiene, becomes a child subreaper, enters the isolation
//!   ([`Isolation`]: for namespaces, it creates them and sets up the chroot's
//!   mounts, staying in that mount namespace), spawns stage 2, supervises it
//!   (timeout, lifeline, [control requests](ControlRequest)), kills and reaps
//!   the whole process tree afterwards, writes a [`Report`] and relays the
//!   builder's exit status.
//! - **Stage 2** (`/proc/self/exe --stage2`) sets `PR_SET_PDEATHSIG`, calls
//!   `setsid`, enters the root (namespaces only: `/proc`, a second mount
//!   namespace, `pivot_root`), applies the hardening (§4.2 stage 2 step 4),
//!   writes `"\2\n"` and `exec`s the builder with
//!   [`std::os::unix::process::CommandExt::exec`].
//!
//! [`Isolation::None`] runs the builder without namespaces (`sandbox =
//! false`/`relaxed`); [`Isolation::Namespaces`] is upstream's unprivileged
//! single-user sandbox (§4.1): the builder runs as uid 1000/gid 100 mapped
//! onto the daemon's uid/gid, PID 1 of its own PID namespace, in a
//! `pivot_root`ed chroot ([`chroot::prepare_chroot`]) with its own mount,
//! IPC, UTS and (unless a fixed-output derivation) network namespaces.
//! [`probe::KernelProbe`] checks whether this kernel allows all that.
//!
//! # Invocation contract
//!
//! The daemon spawns the helper binary with no arguments and:
//!
//! - **stdin**: a pipe or a unix stream socket. The daemon writes the spec
//!   as one line of JSON ([`SandboxSpec::to_line`]); on a socket, the
//!   first message may carry the anchor namespace fd as `SCM_RIGHTS`
//!   ([`SandboxSpec::userns_fd_passed`]). If [`SandboxSpec::lifeline`] is set, it then
//!   keeps the pipe open for the whole build; closing it (or writing
//!   anything more) cancels the build. With [`SandboxSpec::control`], it may
//!   write [`ControlRequest`] lines instead, each answered by a
//!   [`ControlReply`] line on stdout. Otherwise it may close the pipe.
//! - **stdout**: where the helper writes its [`Report`] (one JSON line) when
//!   it is done, preceded by one [`ControlReply`] line per control request
//!   (see [`SandboxSpec::control`]). A pipe or `/dev/null`. The builder
//!   never sees it.
//! - **stderr**: the PTY slave or pipe that carries the build log. The
//!   builder's stdout and stderr both go there (upstream dups stderr onto
//!   stdout, `nix:src/libstore/unix/build/child.cc:27-29`). Before the builder
//!   runs, the stream follows upstream's setup protocol
//!   (`nix:src/libstore/unix/build/unix-derivation-builder.cc:540-570`): lines
//!   that are neither of the following are debug messages, `"\2\n"` means the
//!   builder is about to be exec'd, and `"\1"` plus a message line means the
//!   setup failed.
//! - **no other fds**, except [`SandboxSpec::userns_fd`] (M7a; the daemon
//!   passes it over stdin instead, [`SandboxSpec::userns_fd_passed`]): the helper
//!   marks every fd above 2 close-on-exec before anything else (concern
//!   31; on kernels without `close_range` it refuses to run when one is
//!   not).
//!
//! Exit status: the builder's own (same code, or the same signal re-raised,
//! except signals Rust ignores such as `SIGPIPE`, which become `128 + n`), or
//! [`EXIT_SETUP_FAILED`] when the builder never ran. The [`Report`] is
//! authoritative.
//!
//! **Cancellation** (concern 34). Close the lifeline: the helper then kills
//! and reaps the whole tree. That also covers the daemon's death, since the
//! kernel closes its end of the pipe; stage 1 deliberately has no
//! `PR_SET_PDEATHSIG` (concern 50), so it outlives the daemon long enough to
//! do so. `SIGKILL` on the helper itself kills the builder (through its
//! `PR_SET_PDEATHSIG`) and, with namespaces, everything else (the builder is
//! PID 1), but not the descendants of an unsandboxed builder: for that case
//! the helper announces the builder's pid ([`Started`]) as soon as it runs,
//! and [`kill_build_session`] kills its process group and session.
//!
//! **Strings** (concern 34). The builder, its arguments and environment are
//! OS strings: valid UTF-8 travels as a JSON string, as before, and anything
//! else as `{"bytes": [..]}` ([`os`]), so specs written before stay valid.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub mod chroot;
#[doc(hidden)]
pub mod helper;
pub mod os;
pub mod pasta;
pub mod probe;
pub mod seccomp;
pub mod userns;

/// The only accepted [`SandboxSpec::version`].
pub const SPEC_VERSION: u32 = 1;

/// The helper's exit code when the builder was never exec'd (bad spec,
/// unsupported feature, setup syscall failure). As `env(1)` and container
/// runtimes use 125 for "the wrapper itself failed".
pub const EXIT_SETUP_FAILED: i32 = 125;

/// Upper bound on the size of the JSON spec line read from stdin.
pub const MAX_SPEC_BYTES: u64 = 64 << 20;

/// The builder's uid and gid inside the namespace sandbox when it has a
/// single host uid (`sandboxUid`/`sandboxGid` of
/// `nix:src/libstore/linux/build/linux-derivation-builder.cc`).
pub const SANDBOX_UID: u32 = 1000;
pub const SANDBOX_GID: u32 = 100;

/// Upstream's default `sandbox-build-dir`.
pub const DEFAULT_SANDBOX_BUILD_DIR: &str = "/build";

/// Upstream's default `sandbox-dev-shm-size`.
pub const DEFAULT_DEV_SHM_SIZE: &str = "50%";

/// Everything the helper needs to run one builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    /// Must be [`SPEC_VERSION`].
    pub version: u32,
    /// Absolute path of the builder executable. `argv[0]` is its basename,
    /// as upstream (`unix-derivation-builder.cc`, `runChild`).
    #[serde(with = "os::path")]
    pub builder: PathBuf,
    /// `argv[1..]`.
    #[serde(with = "os::list")]
    pub args: Vec<OsString>,
    /// The builder's complete environment; nothing else is inherited. It
    /// reaches `execve` sorted by key, as upstream's `std::map`.
    #[serde(with = "os::map")]
    pub env: BTreeMap<OsString, OsString>,
    /// The builder's working directory (the build dir). Absolute.
    #[serde(with = "os::path")]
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
    /// With [`Self::lifeline`]: stdin lines after the spec are
    /// [`ControlRequest`]s, each answered by one [`ControlReply`] line on
    /// stdout (in order); only EOF or a line that is not a request cancels.
    #[serde(default)]
    pub control: bool,
    /// M7a per-build subuids (`docs/m7-design.md` §2.2): the number of an
    /// fd the helper inherits (not close-on-exec) that refers to the
    /// **anchor** user namespace, where the daemon's uid is 0 and the
    /// subordinate range is mapped onto itself. Stage 1 `setns`es into it
    /// and is root over the range there; the builder runs in a nested user
    /// namespace mapped by [`Self::id_map`]. Requires [`Self::id_map`].
    /// `None`: the single-uid sandbox (`1000 → daemon uid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userns_fd: Option<i32>,
    /// M7a, instead of [`Self::userns_fd`]: stdin is a unix stream socket
    /// and the anchor fd arrives as `SCM_RIGHTS` with the first bytes of
    /// the spec line. The daemon can then spawn the helper with
    /// `posix_spawn`: an inherited fd needs a `pre_exec` hook that clears
    /// its `FD_CLOEXEC`, which forces a `fork` of the whole daemon
    /// (≈ 8 ms per build on a busy daemon, concern 200).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub userns_fd_passed: bool,
    /// The build's slot in the anchor namespace, with [`Self::userns_fd`]
    /// or [`Self::userns_fd_passed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_map: Option<IdMap>,
}

/// One build's ids in the anchor user namespace (whose ids equal the host's
/// over the subordinate range) and the paths the helper hands to it and
/// back. Stage 1 does every `chown` from inside the anchor namespace, where
/// it is root; the daemon itself cannot chown to or from a slot uid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdMap {
    /// The first host uid of the slot.
    pub uid: u32,
    /// The first host gid of the slot.
    pub gid: u32,
    /// 1: the builder is [`SANDBOX_UID`]/[`SANDBOX_GID`] mapped onto
    /// `uid`/`gid`. [`UID_RANGE_COUNT`]: `uid-range`, ids `0..65536` of
    /// the build namespace map onto `uid..uid + 65536`, and the builder is
    /// root there.
    pub count: u32,
    /// Chowned to the slot's `uid:gid` before the build (the build dir, as
    /// upstream's `chownToBuilder(tmpDir)`).
    #[serde(default)]
    pub give: Vec<PathBuf>,
    /// Given the slot's `gid` as group before the build (the chroot root,
    /// 0750, and its store dir, 01775, as upstream's build-group chown).
    #[serde(default)]
    pub give_group: Vec<PathBuf>,
    /// Trees handed back after the builder and all its processes are gone:
    /// every entry owned by the slot's uids or gids is `lchown`ed to the
    /// daemon (0 in the anchor namespace). Walked without following
    /// symlinks or crossing into the sandbox's mounts (the directories are
    /// opened before the mount namespace is unshared).
    #[serde(default)]
    pub hand_back: Vec<PathBuf>,
}

/// [`IdMap::count`] of a `uid-range` build (upstream's
/// `maxIdsPerBuild`, `nix:src/libstore/unix/user-lock.cc`).
pub const UID_RANGE_COUNT: u32 = 65536;

impl IdMap {
    /// The ids of the build inside its namespace: `(uid, gid)`.
    pub fn sandbox_ids(&self) -> (u32, u32) {
        if self.count == 1 {
            (SANDBOX_UID, SANDBOX_GID)
        } else {
            (0, 0)
        }
    }

    /// Whether `uid` belongs to this slot.
    pub fn owns_uid(&self, uid: u32) -> bool {
        uid >= self.uid && uid - self.uid < self.count
    }

    /// Whether `gid` belongs to this slot.
    pub fn owns_gid(&self, gid: u32) -> bool {
        gid >= self.gid && gid - self.gid < self.count
    }

    fn validate(&self) -> Result<(), SpecError> {
        if self.count != 1 && self.count != UID_RANGE_COUNT {
            return Err(SpecError::BadIdMap(format!("count {}", self.count)));
        }
        for base in [self.uid, self.gid] {
            // Neither 0 nor a range that wraps or reaches the invalid id.
            if base == 0 || base.checked_add(self.count).is_none_or(|e| e == u32::MAX) {
                return Err(SpecError::BadIdMap(format!("base {base}")));
            }
        }
        for p in self
            .give
            .iter()
            .chain(&self.give_group)
            .chain(&self.hand_back)
        {
            if !p.is_absolute() {
                return Err(SpecError::NotAbsolute {
                    what: "id map path",
                    path: p.clone(),
                });
            }
            if p.as_os_str().as_encoded_bytes().contains(&0) {
                return Err(SpecError::Nul("id map path".to_owned()));
            }
        }
        Ok(())
    }
}

/// A request to the running helper over the control channel
/// ([`SandboxSpec::control`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ControlRequest {
    /// Recursive Nix's `addDependency`: make the store path `source` (on
    /// the host) visible at `target` (its logical path) in the running
    /// namespace sandbox, read-only. A no-op without namespaces.
    AddPath { source: PathBuf, target: PathBuf },
}

impl ControlRequest {
    /// The request as one line for the helper's stdin.
    pub fn to_line(&self) -> Vec<u8> {
        let mut line = serde_json::to_vec(self).unwrap_or_default();
        line.push(b'\n');
        line
    }
}

/// The helper's answer to one [`ControlRequest`], a line on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReply {
    /// `Err` with the message if the request failed.
    pub control: Result<(), String>,
}

/// The first line of the helper's stdout once the builder's process exists
/// (before it is exec'd): its pid, for [`kill_build_session`] should the
/// helper itself be killed (concern 34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Started {
    pub started: StartedBuilder,
}

/// [`Started`]'s payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartedBuilder {
    /// The builder's pid in the helper's PID namespace (the daemon's),
    /// which is also its process group and session id.
    pub builder_pid: u32,
}

/// One line of the helper's stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperLine {
    Reply(ControlReply),
    Started(Started),
    Report(Report),
}

impl HelperLine {
    /// Parse one line (without its newline).
    pub fn parse(line: &[u8]) -> Result<Self, serde_json::Error> {
        if let Ok(r) = serde_json::from_slice::<ControlReply>(line) {
            return Ok(Self::Reply(r));
        }
        if let Ok(s) = serde_json::from_slice::<Started>(line) {
            return Ok(Self::Started(s));
        }
        serde_json::from_slice::<Report>(line).map(Self::Report)
    }
}

/// Kill what is left of an unsandboxed build whose helper died without
/// cleaning up (`SIGKILL`, OOM): `SIGKILL` to the process group
/// `builder_pid` and to every process whose session is `builder_pid` (the
/// builder called `setsid`, so both ids are its pid; daemonised
/// descendants that left the session with their own `setsid` are not
/// found). Returns how many processes were signalled. Harmless when nothing
/// is left; a recycled pid would have to have become a session leader in
/// the meantime to be hit.
pub fn kill_build_session(builder_pid: u32) -> usize {
    use rustix::process::{Pid, Signal};
    let Some(sid) = i32::try_from(builder_pid).ok().and_then(Pid::from_raw) else {
        return 0;
    };
    let mut n = usize::from(rustix::process::kill_process_group(sid, Signal::KILL).is_ok());
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return n;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // `pid (comm) state ppid pgrp session …`
        let session = stat
            .rfind(')')
            .and_then(|i| stat[i + 1..].split_ascii_whitespace().nth(3))
            .and_then(|s| s.parse::<i32>().ok());
        if session == Some(sid.as_raw_nonzero().get())
            && let Some(p) = Pid::from_raw(pid)
            && rustix::process::kill_process(p, Signal::KILL).is_ok()
        {
            n += 1;
        }
    }
    n
}

/// The isolation mode: the seam where the M3b namespace sandbox plugs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Isolation {
    /// No namespaces: `sandbox = false`, `relaxed` with `__noChroot`. The
    /// builder runs as the daemon uid in the host's view of the system,
    /// only with the [`Hardening`] (BE §3.10).
    None,
    /// The unprivileged namespace sandbox of §4.2 (M3b).
    Namespaces(NamespaceSpec),
}

/// Namespace sandbox parameters (M3b), mirroring upstream's
/// `ChrootLinuxDerivationBuilder` (`startChild`, `enterChroot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceSpec {
    /// Give the builder a private network namespace with only `lo`, and no
    /// host `/etc/resolv.conf` and friends: upstream's
    /// `derivationType.isSandboxed()` (everything but fixed-output and
    /// impure derivations, §4.4). When `false`, the builder shares the
    /// host's network namespace (`fod-network = host`) unless
    /// [`Self::pasta`] is set.
    pub private_network: bool,
    /// `fod-network = pasta` (Decision 27, M7b): with `private_network =
    /// false`, the builder still gets its own network namespace, connected
    /// to the host's network by rootless `pasta` without access to the
    /// host's loopback services ([`pasta`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pasta: Option<pasta::PastaSpec>,
    /// The chroot root on the host, prepared by
    /// [`chroot::prepare_chroot`] (`<real store>/<drv>.chroot/root`).
    pub root: PathBuf,
    /// The logical store directory (`/nix/store`). Bind targets inside it
    /// are mounted read-only and `nosuid`.
    pub store_dir: PathBuf,
    /// Upstream's `pathsInChroot`: `sandbox-paths` (`/bin/sh`, …), the build
    /// directory at `sandbox-build-dir`, the input closure, allowed impure
    /// host deps and pre-build-hook paths. The helper adds the `/dev` nodes
    /// and, without [`Self::private_network`], the `/etc` network files.
    pub paths: Vec<SandboxPath>,
    /// `sandbox-dev-shm-size`, the `size=` of the `/dev/shm` tmpfs.
    pub dev_shm_size: String,
    /// The `kvm` system feature: bind `/dev/kvm` if it exists.
    #[serde(default)]
    pub kvm: bool,
    /// `ssl-cert-file` for fixed-output derivations, bound (if it exists) at
    /// `/etc/ssl/certs/ca-certificates.crt`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Also unshare the cgroup namespace (upstream does iff the build has its
    /// own cgroup).
    #[serde(default)]
    pub cgroup_namespace: bool,
    /// The build's top directory (`topTmpDir`), as the daemon created and
    /// holds it (concern 290). Stage 1 opens its path once, before
    /// anything else, without following a symlink at its name, and fails
    /// unless the device and inode match. [`IdMap::give`] and
    /// [`IdMap::hand_back`] paths below it are then reached through that
    /// fd, following no symlink, and a bind source below it must be the
    /// file reached that way, so renaming the directory or anything on its
    /// path cannot redirect a chown or a bind mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_dir: Option<Box<DirIdentity>>,
}

/// A directory by path and identity ([`NamespaceSpec::build_dir`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirIdentity {
    #[serde(with = "os::path")]
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// One entry of [`NamespaceSpec::paths`]: bind `source` (host) at `target`
/// (inside the chroot). Directories are bind-mounted recursively, other
/// files are bind-mounted onto an empty file, symlinks are copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPath {
    pub target: PathBuf,
    pub source: PathBuf,
    /// Skip the entry if `source` does not exist (`sandbox-paths` with `?`).
    #[serde(default)]
    pub optional: bool,
}

impl NamespaceSpec {
    /// A spec with upstream's defaults and no paths.
    pub fn new(root: PathBuf, store_dir: PathBuf, private_network: bool) -> Self {
        Self {
            private_network,
            pasta: None,
            root,
            store_dir,
            paths: Vec::new(),
            dev_shm_size: DEFAULT_DEV_SHM_SIZE.to_owned(),
            kvm: false,
            ca_file: None,
            cgroup_namespace: false,
            build_dir: None,
        }
    }

    /// Add a `paths` entry.
    pub fn bind(&mut self, target: impl Into<PathBuf>, source: impl Into<PathBuf>) -> &mut Self {
        self.paths.push(SandboxPath {
            target: target.into(),
            source: source.into(),
            optional: false,
        });
        self
    }

    fn validate(&self) -> Result<(), SpecError> {
        let abs = |what: &'static str, path: &PathBuf| {
            if !path.is_absolute() {
                return Err(SpecError::NotAbsolute {
                    what,
                    path: path.clone(),
                });
            }
            if path.as_os_str().as_encoded_bytes().contains(&0) {
                return Err(SpecError::Nul(what.to_owned()));
            }
            Ok(())
        };
        abs("sandbox root", &self.root)?;
        abs("store dir", &self.store_dir)?;
        if let Some(b) = &self.build_dir {
            abs("build dir", &b.path)?;
            if b.path.parent().is_none()
                || b.path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(SpecError::BadPath(b.path.clone()));
            }
        }
        if self.store_dir.parent().is_none() {
            return Err(SpecError::BadPath(self.store_dir.clone()));
        }
        if let Some(ca) = &self.ca_file {
            abs("ca file", ca)?;
        }
        if let Some(p) = &self.pasta {
            if self.private_network {
                return Err(SpecError::Unsupported(
                    "pasta with a private network namespace",
                ));
            }
            abs("pasta", &p.path)?;
        }
        for p in &self.paths {
            abs("sandbox path target", &p.target)?;
            abs("sandbox path source", &p.source)?;
            // No `..` (upstream allows them as long as they stay inside;
            // nothing legitimate needs them) and a real final name.
            use std::path::Component;
            if p.target.parent().is_none()
                || p.target
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(SpecError::BadPath(p.target.clone()));
            }
        }
        // Spliced into the tmpfs mount options: no option injection.
        if self.dev_shm_size.is_empty() || self.dev_shm_size.contains([',', '\0']) {
            return Err(SpecError::BadShmSize(self.dev_shm_size.clone()));
        }
        Ok(())
    }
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
    /// The seccomp filter of §4.4 (`filter-syscalls`), see [`seccomp`].
    /// A setup error on an architecture without a filter.
    pub filter_syscalls: bool,
    /// Landlock, best effort by the kernel's ABI (concern 52):
    /// `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (ABI 6) as upstream, so the
    /// builder cannot connect to abstract sockets outside its domain.
    /// Without Landlock a setup debug line says so, as upstream; with
    /// `allow-new-privileges` and no `CAP_SYS_ADMIN`, a warning.
    pub landlock: bool,
    /// Landlock filesystem rules on top of [`Hardening::landlock`], beyond
    /// upstream (`sandbox-landlock-filesystem`, off by default; concern
    /// 237): in the namespace sandbox (ABI 2, never for `uid-range`
    /// builds), everything below the chroot's store dir, build dir, `/tmp`,
    /// `/dev`, `/proc` and `sandbox-paths` targets, read-only `/etc`, and
    /// listing `/`; nothing reached any other way (an fd smuggled in from
    /// outside the chroot). A Landlock filesystem domain forbids `mount`
    /// in nested namespaces too, so a builder with these rules cannot run
    /// bubblewrap, `unshare -rm` or a nested sandboxed Nix, which upstream's
    /// builders can.
    #[serde(default)]
    pub landlock_filesystem: bool,
    /// `personality(2)` flags (`nix:src/libstore/linux/personality.cc`).
    pub personality: Personality,
}

/// `personality(2)` flags (`nix:src/libstore/linux/personality.cc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Personality {
    /// `PER_LINUX32`: i686 on x86_64 and the 32-bit ARM systems.
    pub linux32: bool,
    /// `ADDR_NO_RANDOMIZE`; upstream always sets it for Linux builds.
    pub addr_no_randomize: bool,
    /// `UNAME26` (`impersonate-linux-26`). Removed upstream (not in 2.37);
    /// kept as an opt-in for older configurations, off by default.
    #[serde(default)]
    pub uname26: bool,
}

impl Personality {
    /// Upstream's `setPersonality` for a derivation's `system` on a host whose
    /// `uname -m` is `host_machine`: 32-bit for `i686-linux` on x86_64 and the
    /// `armv{5tel,6l,7l}-linux` systems, and ASLR always off.
    pub fn for_system(system: &str, host_machine: &str) -> Self {
        let linux32 = (system == "i686-linux" && host_machine == "x86_64")
            || matches!(system, "armv7l-linux" | "armv6l-linux" | "armv5tel-linux");
        Self {
            linux32,
            addr_no_randomize: true,
            uname26: false,
        }
    }

    /// [`Personality::for_system`] on this host (`uname(2)` machine).
    pub fn for_system_on_this_host(system: &str) -> Self {
        let uts = rustix::system::uname();
        Self::for_system(system, &uts.machine().to_string_lossy())
    }
}

impl Hardening {
    /// What upstream applies by default on Linux (`allow-new-privileges =
    /// false`, `filter-syscalls = true`, Landlock, no ASLR) for a native
    /// build.
    pub fn upstream_defaults() -> Self {
        Self {
            no_new_privs: true,
            filter_syscalls: true,
            landlock: true,
            landlock_filesystem: false,
            personality: Personality {
                linux32: false,
                addr_no_randomize: true,
                uname26: false,
            },
        }
    }

    /// What this helper applies by default: [`Hardening::upstream_defaults`]
    /// (Landlock included since M7b, concern 52).
    pub fn available() -> Self {
        Self::upstream_defaults()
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
    #[error("{0} is not supported")]
    Unsupported(&'static str),
    #[error("invalid sandbox path {0:?}")]
    BadPath(PathBuf),
    #[error("invalid sandbox-dev-shm-size {0:?}")]
    BadShmSize(String),
    #[error("invalid build id map: {0}")]
    BadIdMap(String),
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
            if arg.as_bytes().contains(&0) {
                return Err(SpecError::Nul(format!("argument {}", i + 1)));
            }
        }
        for (name, value) in &self.env {
            let n = name.as_bytes();
            if n.is_empty() || n.contains(&b'=') || n.contains(&0) {
                return Err(SpecError::EnvName(name.to_string_lossy().into_owned()));
            }
            if value.as_bytes().contains(&0) {
                return Err(SpecError::Nul(format!(
                    "environment variable {}",
                    name.to_string_lossy()
                )));
            }
        }
        if let Isolation::Namespaces(ns) = &self.isolation {
            ns.validate()?;
        }
        match (self.userns_fd, self.userns_fd_passed, &self.id_map) {
            (None, false, None) => {}
            (Some(fd), false, Some(map)) if fd > 2 => map.validate()?,
            (None, true, Some(map)) => map.validate()?,
            (Some(_), true, _) => {
                return Err(SpecError::BadIdMap(
                    "userns_fd and userns_fd_passed exclude each other".into(),
                ));
            }
            (Some(_), false, Some(_)) => {
                return Err(SpecError::BadIdMap("the anchor fd must be above 2".into()));
            }
            _ => {
                return Err(SpecError::BadIdMap(
                    "userns_fd and id_map go together".into(),
                ));
            }
        }
        if self.hardening.filter_syscalls && seccomp::Arch::native().is_none() {
            return Err(SpecError::Unsupported(
                "the seccomp filter (filter-syscalls) on this architecture",
            ));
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
    /// With [`SandboxSpec::id_map`]: handing [`IdMap::hand_back`] back to
    /// the daemon failed, so outputs or the build dir may still belong to
    /// the slot. The daemon must not register them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hand_back_error: Option<String>,
}

/// How the builder process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuilderStatus {
    Exited { code: i32 },
    Signaled { signal: i32, core_dumped: bool },
}

impl Report {
    /// Parse the helper's stdout: the last non-empty line (earlier lines
    /// are [`ControlReply`]s).
    pub fn parse(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let last = bytes
            .split(|&b| b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap_or(bytes);
        serde_json::from_slice(last)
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
            hand_back_error: None,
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
            control: false,
            userns_fd: None,
            userns_fd_passed: false,
            id_map: None,
        }
    }

    #[test]
    fn id_map_validation() {
        let map = IdMap {
            uid: 100_000,
            gid: 100_000,
            count: 1,
            give: vec!["/b".into()],
            give_group: Vec::new(),
            hand_back: vec!["/b".into()],
        };
        let with = |fd: Option<i32>, m: Option<IdMap>| {
            SandboxSpec {
                userns_fd: fd,
                id_map: m,
                ..spec()
            }
            .validate()
        };
        assert_eq!(with(Some(3), Some(map.clone())), Ok(()));
        assert!(with(Some(3), None).is_err());
        assert!(with(None, Some(map.clone())).is_err());
        assert!(with(Some(2), Some(map.clone())).is_err());
        let passed = |fd: Option<i32>, m: Option<IdMap>| {
            SandboxSpec {
                userns_fd: fd,
                userns_fd_passed: true,
                id_map: m,
                ..spec()
            }
            .validate()
        };
        assert_eq!(passed(None, Some(map.clone())), Ok(()));
        assert!(passed(Some(3), Some(map.clone())).is_err());
        assert!(passed(None, None).is_err());
        let bad = |f: fn(&mut IdMap)| {
            let mut m = map.clone();
            f(&mut m);
            with(Some(3), Some(m)).unwrap_err()
        };
        assert!(matches!(bad(|m| m.count = 2), SpecError::BadIdMap(_)));
        assert!(matches!(bad(|m| m.uid = 0), SpecError::BadIdMap(_)));
        assert!(matches!(
            bad(|m| m.gid = u32::MAX - 1),
            SpecError::BadIdMap(_)
        ));
        assert!(matches!(
            bad(|m| m.give.push("rel".into())),
            SpecError::NotAbsolute { .. }
        ));
        assert_eq!(map.sandbox_ids(), (SANDBOX_UID, SANDBOX_GID));
        assert!(map.owns_uid(100_000) && !map.owns_uid(100_001) && !map.owns_uid(99_999));
        let wide = IdMap {
            count: UID_RANGE_COUNT,
            ..map
        };
        assert_eq!(wide.sandbox_ids(), (0, 0));
        assert!(wide.owns_gid(100_000 + 65_535) && !wide.owns_gid(100_000 + 65_536));
    }

    #[test]
    fn line_round_trips() {
        let s = spec();
        let line = s.to_line();
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(line.last(), Some(&b'\n'));
        let back: SandboxSpec = serde_json::from_slice(&line).unwrap();
        assert_eq!(back, s);
        let mut n = NamespaceSpec::new("/s/root".into(), "/nix/store".into(), true);
        n.bind("/bin/sh", "/nix/store/x-bash/bin/bash");
        let ns = SandboxSpec {
            isolation: Isolation::Namespaces(n),
            ..s
        };
        let json = serde_json::to_string(&ns).unwrap();
        assert!(json.contains(
            r#""isolation":{"mode":"namespaces","private_network":true,"root":"/s/root","#
        ));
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
                s.env.insert("A=B".into(), "".into());
            }),
            SpecError::EnvName(_)
        ));
        assert!(matches!(
            bad(|s| {
                s.env.insert("".into(), "".into());
            }),
            SpecError::EnvName(_)
        ));
        let ns = || NamespaceSpec::new("/root".into(), "/nix/store".into(), true);
        let with_ns = |f: fn(&mut NamespaceSpec)| {
            let mut n = ns();
            f(&mut n);
            SandboxSpec {
                isolation: Isolation::Namespaces(n),
                ..spec()
            }
            .validate()
        };
        assert_eq!(with_ns(|_| {}), Ok(()));
        assert!(matches!(
            with_ns(|n| n.root = "root".into()),
            Err(SpecError::NotAbsolute { .. })
        ));
        assert!(matches!(
            with_ns(|n| n.store_dir = "/".into()),
            Err(SpecError::BadPath(_))
        ));
        assert!(matches!(
            with_ns(|n| {
                n.bind("/nix/store/../etc", "/etc");
            }),
            Err(SpecError::BadPath(_))
        ));
        assert!(matches!(
            with_ns(|n| {
                n.bind("/", "/etc");
            }),
            Err(SpecError::BadPath(_))
        ));
        assert!(matches!(
            with_ns(|n| {
                n.bind("bin/sh", "/bin/sh");
            }),
            Err(SpecError::NotAbsolute { .. })
        ));
        assert!(matches!(
            with_ns(|n| n.dev_shm_size = "1G,uid=0".into()),
            Err(SpecError::BadShmSize(_))
        ));
        let mut s = spec();
        s.hardening = Hardening::upstream_defaults();
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(s.validate(), Ok(()));
    }

    #[test]
    fn personality_for_system() {
        let p = |sys, host| Personality::for_system(sys, host);
        assert!(p("i686-linux", "x86_64").linux32);
        assert!(!p("i686-linux", "aarch64").linux32);
        assert!(!p("x86_64-linux", "x86_64").linux32);
        assert!(p("armv7l-linux", "aarch64").linux32);
        assert!(p("armv6l-linux", "aarch64").linux32);
        assert!(p("armv5tel-linux", "aarch64").linux32);
        assert!(!p("aarch64-linux", "aarch64").linux32);
        assert!(p("x86_64-linux", "x86_64").addr_no_randomize);
        assert!(!p("x86_64-linux", "x86_64").uname26);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut v = serde_json::to_value(spec()).unwrap();
        v["sandbox_paths"] = serde_json::json!([]);
        assert!(serde_json::from_value::<SandboxSpec>(v).is_err());
    }

    #[test]
    fn control_lines() {
        let req = ControlRequest::AddPath {
            source: "/real/store/x".into(),
            target: "/nix/store/x".into(),
        };
        let line = req.to_line();
        assert_eq!(
            serde_json::from_slice::<ControlRequest>(&line).unwrap(),
            req
        );
        let ok = serde_json::to_vec(&ControlReply { control: Ok(()) }).unwrap();
        assert_eq!(
            HelperLine::parse(&ok).unwrap(),
            HelperLine::Reply(ControlReply { control: Ok(()) })
        );
        let report = Report::setup_failed("x".into());
        let mut out = ok.clone();
        out.push(b'\n');
        out.extend(serde_json::to_vec(&report).unwrap());
        out.push(b'\n');
        assert_eq!(Report::parse(&out).unwrap(), report);
        assert!(matches!(
            HelperLine::parse(&serde_json::to_vec(&report).unwrap()).unwrap(),
            HelperLine::Report(_)
        ));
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

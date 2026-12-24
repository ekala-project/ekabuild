//! The daemon side of the namespace sandbox (M3b, `docs/m3-design.md`
//! §4): what the local executor puts into a build's chroot, and the
//! control channel to the running helper.
//!
//! Mirrors upstream's `DerivationBuildingGoal::tryLocalBuild` (the
//! `sandbox-paths` closure), `UnixDerivationBuilderImpl::getPathsInSandbox`
//! (build dir, `allowed-impure-host-deps`, `pre-build-hook`) and
//! `ChrootDerivationBuilder::prepareSandbox` (the input closure, minus the
//! outputs) (`nix:src/libstore/build/derivation-building-goal.cc:1155-1176`,
//! `nix:src/libstore/unix/build/unix-derivation-builder.cc:398-470`,
//! `nix:src/libstore/unix/build/chroot-derivation-builder.cc:39-80`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_sandbox::{ControlReply, ControlRequest};

/// One entry of `sandbox-paths` (upstream `ChrootPath`): the host path
/// bound at the key, and whether a missing source is skipped (`?`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChrootPath {
    pub source: PathBuf,
    pub optional: bool,
}

/// Target inside the sandbox → host source (upstream `PathsInChroot`).
pub type PathsInChroot = BTreeMap<PathBuf, ChrootPath>;

/// Upstream's `BaseSetting<PathsInChroot>::parse` (`nix:src/libstore/globals.cc`):
/// whitespace-separated, de-duplicated and sorted (a `StringSet`), each
/// `inside[=outside][?]`; a later entry for the same target wins.
pub fn parse_paths_in_chroot(s: &str) -> PathsInChroot {
    let tokens: BTreeSet<&str> = s
        .split([' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
        .collect();
    let mut out = PathsInChroot::new();
    for t in tokens {
        let (t, optional) = match t.strip_suffix('?') {
            Some(t) => (t, true),
            None => (t, false),
        };
        let (inside, outside) = t.split_once('=').unwrap_or((t, t));
        out.insert(
            PathBuf::from(inside),
            ChrootPath {
                source: PathBuf::from(outside),
                optional,
            },
        );
    }
    out
}

/// Whether the namespace sandbox works on this host: the startup kernel
/// probe's verdict ([`ekabuild_sandbox::probe::KernelProbe`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxSupport {
    pub available: bool,
    /// Why not (or what is degraded), one line each.
    pub problems: Vec<String>,
}

impl SandboxSupport {
    pub fn from_probe(p: &ekabuild_sandbox::probe::KernelProbe) -> Self {
        Self {
            available: p.sandbox_available(),
            problems: p.problems(),
        }
    }
}

/// How a running build is isolated (shown by `QueryActiveBuilds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxStatus {
    /// The namespace sandbox (a chroot).
    Namespaces,
    /// No sandbox: `sandbox = false`, `relaxed` for an impure or
    /// `__noChroot` derivation.
    Disabled,
    /// A sandbox was wanted but is unavailable; `sandbox-fallback` let the
    /// build run without one.
    Fallback,
}

impl SandboxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Namespaces => "namespaces",
            Self::Disabled => "disabled",
            Self::Fallback => "fallback",
        }
    }
}

/// `canonPath` without resolving symlinks: absolute, `.`/`..` folded.
fn canon_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

/// `isDirOrInDir`.
fn is_dir_or_in_dir(path: &Path, dir: &Path) -> bool {
    path == dir || path.starts_with(dir)
}

/// What [`paths_in_chroot`] needs.
pub struct ChrootInputs<'a> {
    pub store_dir: &'a StoreDir,
    pub real_store_dir: &'a Path,
    /// The printed derivation path (messages).
    pub drv_shown: &'a str,
    /// `sandbox-paths` (including `extra-sandbox-paths`).
    pub sandbox_paths: &'a PathsInChroot,
    /// `computeFSClosure` of a store path, as far as it gets: upstream
    /// inserts the start path before querying it, so a sandbox path that is
    /// not valid in this store is still bound (from the host).
    pub closure: &'a dyn Fn(&StorePath) -> BTreeSet<StorePath>,
    /// `tmpDirInSandbox()` and `tmpDir`.
    pub tmp_dir_in_sandbox: &'a Path,
    pub tmp_dir: &'a Path,
    /// The derivation's `__impureHostDeps` and `allowed-impure-host-deps`.
    pub impure_host_deps: &'a BTreeSet<String>,
    pub allowed_impure_host_prefixes: &'a [String],
    /// `extra-sandbox-paths` lines of the `pre-build-hook`.
    pub pre_build_hook_paths: &'a PathsInChroot,
    /// The input closure (bound from the real store dir).
    pub inputs: &'a BTreeSet<StorePath>,
    /// Outputs with a known path: never bound, the builder creates them.
    pub outputs: &'a BTreeSet<StorePath>,
}

impl std::fmt::Debug for ChrootInputs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChrootInputs")
            .field("drv_shown", &self.drv_shown)
            .field("sandbox_paths", &self.sandbox_paths)
            .finish_non_exhaustive()
    }
}

/// Upstream's `pathsInChroot` for a chroot build.
pub fn paths_in_chroot(i: &ChrootInputs<'_>) -> Result<PathsInChroot, String> {
    let sd = i.store_dir;
    let mut paths = i.sandbox_paths.clone();

    // The closure of store paths among the sources, bound at their logical
    // path from the same path on the host.
    let mut closure = BTreeSet::new();
    for cp in i.sandbox_paths.values() {
        let Some(src) = cp.source.to_str() else {
            continue;
        };
        let Some(rest) = src
            .strip_prefix(sd.as_str())
            .and_then(|r| r.strip_prefix('/'))
        else {
            continue;
        };
        let first = rest.split('/').next().unwrap_or_default();
        if let Ok(p) = StorePath::from_base_name(first) {
            closure.extend((i.closure)(&p));
        }
    }
    for p in &closure {
        let shown = PathBuf::from(sd.display(p));
        paths.insert(
            shown.clone(),
            ChrootPath {
                source: shown,
                optional: false,
            },
        );
    }

    if sd
        .as_str()
        .starts_with(i.tmp_dir_in_sandbox.to_string_lossy().as_ref())
    {
        return Err("`sandbox-build-dir` must not contain the storeDir".into());
    }
    paths.insert(
        i.tmp_dir_in_sandbox.to_owned(),
        ChrootPath {
            source: i.tmp_dir.to_owned(),
            optional: false,
        },
    );

    for dep in i.impure_host_deps {
        let canon = canon_lexical(Path::new(dep));
        let found = i
            .allowed_impure_host_prefixes
            .iter()
            .any(|a| is_dir_or_in_dir(&canon, &canon_lexical(Path::new(a))));
        if !found {
            return Err(format!(
                "derivation '{}' requested impure path '{dep}', but it was not in allowed-impure-host-deps",
                i.drv_shown
            ));
        }
        paths.insert(
            PathBuf::from(dep),
            ChrootPath {
                source: PathBuf::from(dep),
                optional: true,
            },
        );
    }

    for (k, v) in i.pre_build_hook_paths {
        paths.insert(k.clone(), v.clone());
    }

    for p in i.inputs {
        paths.insert(
            PathBuf::from(sd.display(p)),
            ChrootPath {
                source: i.real_store_dir.join(p.base_name()),
                optional: false,
            },
        );
    }
    for p in i.outputs {
        paths.remove(Path::new(&sd.display(p)));
    }
    Ok(paths)
}

/// Run `pre-build-hook` (`argv = [hook, drvPath, chrootRoot]`) and parse
/// its `extra-sandbox-paths` blocks (`getPathsInSandbox`).
pub fn run_pre_build_hook(
    hook: &str,
    drv_shown: &str,
    chroot_root: &Path,
) -> Result<PathsInChroot, String> {
    let out = std::process::Command::new(hook)
        .arg(drv_shown)
        .arg(chroot_root)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("executing '{hook}': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "program '{hook}' {}",
            crate::hooks::status_to_string(out.status.into())
        ));
    }
    parse_pre_build_hook_output(&String::from_utf8_lossy(&out.stdout))
}

/// The `pre-build-hook` output protocol: `extra-sandbox-paths` (or
/// `extra-chroot-dirs`), then one `inside[=outside]` per line until an
/// empty line. Text after the last newline is ignored, as upstream.
pub fn parse_pre_build_hook_output(s: &str) -> Result<PathsInChroot, String> {
    let mut paths = PathsInChroot::new();
    let mut in_block = false;
    let complete = match s.rfind('\n') {
        Some(i) => &s[..i],
        None => return Ok(paths),
    };
    for line in complete.split('\n') {
        if !in_block {
            if line == "extra-sandbox-paths" || line == "extra-chroot-dirs" {
                in_block = true;
            } else {
                return Err(format!("unknown pre-build hook command '{line}'"));
            }
        } else if line.is_empty() {
            in_block = false;
        } else {
            let (inside, outside) = line.split_once('=').unwrap_or((line, line));
            paths.insert(
                PathBuf::from(inside),
                ChrootPath {
                    source: PathBuf::from(outside),
                    optional: false,
                },
            );
        }
    }
    Ok(paths)
}

/// The control channel to a running helper ([`ekabuild_sandbox::SandboxSpec::control`]),
/// shared by the executor (which attaches the helper's stdin and feeds the
/// replies) and recursive Nix's `addDependency`, which may run on any
/// thread. Requests are answered in order.
#[derive(Debug, Default)]
pub struct HelperControl {
    state: parking_lot::Mutex<ControlState>,
}

#[derive(Debug, Default)]
struct ControlState {
    tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    waiting: VecDeque<std::sync::mpsc::Sender<Result<(), String>>>,
}

impl HelperControl {
    /// Requests go to `tx` (the task writing the helper's stdin).
    pub fn attach(&self, tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
        self.state.lock().tx = Some(tx);
    }

    /// The helper is gone or the build is over: drop the writer (closing
    /// the lifeline) and fail every pending request.
    pub fn close(&self) {
        let mut s = self.state.lock();
        s.tx = None;
        for w in s.waiting.drain(..) {
            let _ = w.send(Err("the build has finished".into()));
        }
    }

    /// The next reply line from the helper.
    pub fn reply(&self, r: ControlReply) {
        if let Some(w) = self.state.lock().waiting.pop_front() {
            let _ = w.send(r.control);
        }
    }

    /// Send `req` and wait (blocking) for its reply.
    pub fn request(&self, req: &ControlRequest, timeout: Duration) -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let mut s = self.state.lock();
            let Some(w) = &s.tx else {
                return Err("the build is not running".into());
            };
            if w.send(req.to_line()).is_err() {
                return Err("the build has finished".into());
            }
            s.waiting.push_back(tx);
        }
        rx.recv_timeout(timeout)
            .map_err(|_| "the sandbox helper did not answer".to_owned())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp(s: &str, optional: bool) -> ChrootPath {
        ChrootPath {
            source: s.into(),
            optional,
        }
    }

    #[test]
    fn parse_setting() {
        let p = parse_paths_in_chroot("/bin/sh=/x/busybox  /dev/kvm?\n/a /b=/c? /a");
        assert_eq!(
            p,
            PathsInChroot::from([
                ("/a".into(), cp("/a", false)),
                ("/b".into(), cp("/c", true)),
                ("/bin/sh".into(), cp("/x/busybox", false)),
                ("/dev/kvm".into(), cp("/dev/kvm", true)),
            ])
        );
        assert!(parse_paths_in_chroot("  ").is_empty());
    }

    #[test]
    fn pre_build_hook_output() {
        let p = parse_pre_build_hook_output(
            "extra-sandbox-paths\n/a=/b\n/c\n\nextra-chroot-dirs\n/d\n",
        )
        .unwrap();
        assert_eq!(
            p,
            PathsInChroot::from([
                ("/a".into(), cp("/b", false)),
                ("/c".into(), cp("/c", false)),
                ("/d".into(), cp("/d", false)),
            ])
        );
        assert!(parse_pre_build_hook_output("bogus\n").is_err());
        assert!(parse_pre_build_hook_output("").unwrap().is_empty());
    }

    #[test]
    fn chroot_paths() {
        let sd = StoreDir::new("/nix/store");
        let a = StorePath::from_base_name("00000000000000000000000000000000-a").unwrap();
        let b = StorePath::from_base_name("11111111111111111111111111111111-b").unwrap();
        let out = StorePath::from_base_name("22222222222222222222222222222222-out").unwrap();
        let sandbox_paths = parse_paths_in_chroot(&format!(
            "/bin/sh=/nix/store/{}/bin/sh /etc/x? /nix/store/{}",
            a.base_name(),
            out.base_name()
        ));
        let deps = BTreeSet::from(["/usr/lib/libfoo.so".to_owned()]);
        let allowed = vec!["/usr/lib".to_owned()];
        let inputs = BTreeSet::from([b.clone()]);
        let outputs = BTreeSet::from([out.clone()]);
        let hook = PathsInChroot::from([("/hooked".into(), cp("/h", false))]);
        let a2 = a.clone();
        let closure = move |p: &StorePath| {
            let mut s = BTreeSet::from([p.clone()]);
            if *p == a2 {
                s.insert(
                    StorePath::from_base_name("33333333333333333333333333333333-dep").unwrap(),
                );
            }
            s
        };
        let i = ChrootInputs {
            store_dir: &sd,
            real_store_dir: Path::new("/real/nix/store"),
            drv_shown: "/nix/store/x.drv",
            sandbox_paths: &sandbox_paths,
            closure: &closure,
            tmp_dir_in_sandbox: Path::new("/build"),
            tmp_dir: Path::new("/tmp/nix-1-2/build"),
            impure_host_deps: &deps,
            allowed_impure_host_prefixes: &allowed,
            pre_build_hook_paths: &hook,
            inputs: &inputs,
            outputs: &outputs,
        };
        let p = paths_in_chroot(&i).unwrap();
        let shown = |s: &StorePath| PathBuf::from(sd.display(s));
        assert_eq!(p[&shown(&a)], cp(&sd.display(&a), false));
        assert!(p.contains_key(Path::new("/nix/store/33333333333333333333333333333333-dep")));
        assert_eq!(
            p[&shown(&b)],
            cp("/real/nix/store/11111111111111111111111111111111-b", false)
        );
        assert!(!p.contains_key(&shown(&out)), "outputs are not bound");
        assert_eq!(p[Path::new("/build")], cp("/tmp/nix-1-2/build", false));
        assert_eq!(p[Path::new("/etc/x")], cp("/etc/x", true));
        assert_eq!(
            p[Path::new("/usr/lib/libfoo.so")],
            cp("/usr/lib/libfoo.so", true)
        );
        assert_eq!(p[Path::new("/hooked")], cp("/h", false));

        let bad = BTreeSet::from(["/etc/shadow".to_owned()]);
        let err = paths_in_chroot(&ChrootInputs {
            impure_host_deps: &bad,
            ..i
        })
        .unwrap_err();
        assert!(err.contains("requested impure path '/etc/shadow'"), "{err}");
        let sd2 = StoreDir::new("/build/store");
        let err = paths_in_chroot(&ChrootInputs {
            store_dir: &sd2,
            ..i
        })
        .unwrap_err();
        assert!(err.contains("sandbox-build-dir"), "{err}");
    }

    #[test]
    fn control_round_trip() {
        let c = std::sync::Arc::new(HelperControl::default());
        let req = ControlRequest::AddPath {
            source: "/s".into(),
            target: "/t".into(),
        };
        assert!(c.request(&req, Duration::from_secs(1)).is_err());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        c.attach(tx);
        let c2 = std::sync::Arc::clone(&c);
        let t = std::thread::spawn(move || c2.request(&req, Duration::from_secs(10)));
        let line = rx.blocking_recv().unwrap();
        assert!(line.ends_with(b"\n"));
        // The request is queued once its line is out.
        while c.state.lock().waiting.is_empty() {
            std::thread::yield_now();
        }
        c.reply(ControlReply {
            control: Err("nope".into()),
        });
        assert_eq!(t.join().unwrap(), Err("nope".into()));
        c.close();
        assert!(
            c.request(
                &ControlRequest::AddPath {
                    source: "/s".into(),
                    target: "/t".into()
                },
                Duration::from_secs(1)
            )
            .is_err()
        );
    }
}

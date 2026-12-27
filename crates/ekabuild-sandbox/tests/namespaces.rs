//! The namespace sandbox end to end: a chroot built from a real, read-only
//! `/nix/store` closure (bash, coreutils, and setfattr when the local store
//! has it). Skipped, with a message, where unprivileged user namespaces are
//! unavailable or the closure cannot be computed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{HELPER, Outcome, run};
use ekabuild_sandbox::chroot::{ChrootParams, prepare_chroot, remove_chroot};
use ekabuild_sandbox::probe::KernelProbe;
use ekabuild_sandbox::{
    BuilderStatus, Hardening, Isolation, NamespaceSpec, SPEC_VERSION, SandboxSpec,
};

const STORE: &str = "/nix/store";
const OUT: &str = "/nix/store/00000000000000000000000000000000-test-out";

/// Whether the sandbox can run here; prints why not.
fn available() -> bool {
    let unshare = Command::new("unshare").args(["-Ur", "true"]).status();
    if !matches!(unshare, Ok(s) if s.success()) {
        eprintln!("SKIPPED: `unshare -Ur true` fails here: no unprivileged user namespaces");
        return false;
    }
    let probe = KernelProbe::run(Path::new(HELPER));
    if !probe.sandbox_available() {
        eprintln!(
            "SKIPPED: the kernel probe says the sandbox is unavailable: {:?}",
            probe.problems()
        );
        return false;
    }
    true
}

/// `/nix/store/<name>` of a path inside it.
fn store_root(p: &Path) -> Option<PathBuf> {
    let rel = p.strip_prefix(STORE).ok()?;
    Some(Path::new(STORE).join(rel.components().next()?))
}

fn resolve(tool: &str) -> Option<PathBuf> {
    std::fs::canonicalize(common::try_tool(tool)?).ok()
}

/// An installed `setfattr` from the local store, if any.
fn find_setfattr() -> Option<PathBuf> {
    if let Some(p) = resolve("setfattr")
        && p.starts_with(STORE)
    {
        return Some(p);
    }
    std::fs::read_dir(STORE)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.contains("-attr-") && n.ends_with("-bin")
        })
        .map(|p| p.join("bin/setfattr"))
        .find(|p| p.is_file())
}

struct Tools {
    bash: PathBuf,
    coreutils_bin: PathBuf,
    setfattr: Option<PathBuf>,
    closure: BTreeSet<PathBuf>,
}

fn tools() -> Option<Tools> {
    let bash = resolve("bash").filter(|p| p.starts_with(STORE));
    let ls = resolve("ls").filter(|p| p.starts_with(STORE));
    let (Some(bash), Some(ls)) = (bash, ls) else {
        eprintln!("SKIPPED: bash and coreutils are not in {STORE}");
        return None;
    };
    let setfattr = find_setfattr();
    let mut roots = vec![store_root(&bash)?, store_root(&ls)?];
    roots.extend(setfattr.as_deref().and_then(store_root));
    let out = Command::new("nix-store").arg("-qR").args(&roots).output();
    let closure: BTreeSet<PathBuf> = match out {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(PathBuf::from)
            .collect(),
        _ => {
            eprintln!("SKIPPED: `nix-store -qR` is unavailable to compute the closure");
            return None;
        }
    };
    Some(Tools {
        bash,
        coreutils_bin: ls.parent().unwrap().to_owned(),
        setfattr,
        closure,
    })
}

struct Sandbox {
    dir: tempfile::TempDir,
    tools: Tools,
}

impl Sandbox {
    fn new() -> Option<Self> {
        if !available() {
            return None;
        }
        let tools = tools()?;
        Some(Self {
            dir: tempfile::tempdir().unwrap(),
            tools,
        })
    }

    fn chroot_parent(&self) -> PathBuf {
        self.dir.path().join("x.drv.chroot")
    }

    fn root(&self) -> PathBuf {
        self.chroot_parent().join("root")
    }

    fn build_dir(&self) -> PathBuf {
        self.dir.path().join("top/build")
    }

    /// A spec running `script` in bash, as a derivation builder would.
    fn spec(&self, script: &str, sandboxed: bool) -> SandboxSpec {
        let root = prepare_chroot(&ChrootParams {
            chroot_parent: &self.chroot_parent(),
            store_dir: Path::new(STORE),
            sandboxed,
            sandbox_build_dir: Path::new("/build"),
        })
        .unwrap();
        let build = self.build_dir();
        if build.exists() {
            remove_chroot(&build).unwrap();
        }
        std::fs::create_dir_all(&build).unwrap();
        let mut ns = NamespaceSpec::new(root, STORE.into(), sandboxed);
        ns.bind("/build", &build);
        ns.bind("/bin/sh", &self.tools.bash);
        for p in &self.tools.closure {
            ns.bind(p, p);
        }
        let mut path = self.tools.coreutils_bin.display().to_string();
        if let Some(s) = &self.tools.setfattr {
            path = format!("{path}:{}", s.parent().unwrap().display());
        }
        SandboxSpec {
            version: SPEC_VERSION,
            builder: self.tools.bash.clone(),
            args: vec!["-c".into(), format!("{PRELUDE}{script}")],
            env: BTreeMap::from([
                ("PATH".into(), path),
                ("HOME".into(), "/homeless-shelter".into()),
                ("NIX_BUILD_TOP".into(), "/build".into()),
                ("TMPDIR".into(), "/build".into()),
                ("out".into(), OUT.into()),
            ]),
            cwd: "/build".into(),
            isolation: Isolation::Namespaces(ns),
            hardening: Hardening::available(),
            timeout_secs: Some(60),
            lifeline: false,
            control: false,
            userns_fd: None,
            id_map: None,
        }
    }
}

fn ok(out: &Outcome) -> String {
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Exited { code: 0 }),
        "report {:?}, log {:?}",
        out.report,
        String::from_utf8_lossy(&out.log)
    );
    out.builder_output()
}

/// Shell helpers for scripts: the closure has bash and coreutils only.
/// `match GLOB FILE` prints the lines of FILE matching GLOB.
const PRELUDE: &str = r#"
match() { while IFS= read -r l; do [[ $l == $1 ]] && printf '%s\n' "$l"; done < "$2"; }
"#;

/// `key=value` lines of the builder output.
fn fields(output: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[test]
fn identity_and_isolation() {
    let Some(sb) = Sandbox::new() else { return };
    let script = r#"
        echo "uid=$(id -u)"
        echo "gid=$(id -g)"
        echo "user=$(id -un)"
        echo "group=$(id -gn)"
        echo "groups=$(id -G)"
        echo "uid_map=$(cat /proc/self/uid_map | tr -s ' ')"
        echo "gid_map=$(cat /proc/self/gid_map | tr -s ' ')"
        echo "setgroups=$(cat /proc/self/setgroups)"
        echo "pid=$$"
        echo "ppid=$PPID"
        echo "pid1=$(tr '\0' ' ' < /proc/1/cmdline)"
        n=0; for p in /proc/[0-9]*; do n=$((n+1)); done; echo "procs=$n"
        echo "hostname=$(uname -n)"
        echo "domainname=$(cat /proc/sys/kernel/domainname)"
        echo "ifaces=$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | sort | tr '\n' ' ')"
        exec 3<>/dev/tcp/127.0.0.1/9 2>/dev/null && echo "lo=connected" || echo "lo=$?"
        echo "cwd=$(pwd)"
        echo "root=$(ls / | tr '\n' ' ')"
        echo "dev=$(ls /dev | tr '\n' ' ')"
        echo "etc=$(stat -c %a /etc) $(ls /etc | tr '\n' ' ')"
        echo "tmp=$(stat -c %a /tmp)"
        echo "store=$(stat -c %a /nix/store)"
        echo "hosts=$(cat /etc/hosts | tr '\n' '|')"
        echo "passwd=$(match 'nixbld:*' /etc/passwd)"
        echo "shm=$(echo x > /dev/shm/x && cat /dev/shm/x)"
        echo "null=$(echo x > /dev/null && echo ok)"
        echo "ptmx=$(stat -c %a /dev/pts/ptmx)"
        echo "sh=$(/bin/sh -c 'echo ${BASH_VERSION:+bash}')"
        echo "caps=$(match 'CapEff:*' /proc/self/status | tr -d '\t')"
        echo "nnp=$(match 'NoNewPrivs:*' /proc/self/status | tr -d '\t')"
        echo "seccomp=$(match 'Seccomp:*' /proc/self/status | tr -d '\t')"
        echo "personality=$(cat /proc/self/personality)"
        echo "real_root=$(test -e /real-root && echo present || echo gone)"
        echo "host_home=$(test -e /home && echo visible || echo hidden)"
    "#;
    let spec = sb.spec(script, true);
    let out = run(&spec);
    let output = ok(&out);
    // No setup messages before the handshake.
    let log = String::from_utf8_lossy(&out.log);
    assert!(log.starts_with("\x02\n"), "{log:?}");
    let f = fields(&output);
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let want = [
        ("uid", "1000".to_owned()),
        ("gid", "100".into()),
        ("user", "nixbld".into()),
        ("group", "nixbld".into()),
        ("uid_map", format!(" 1000 {uid} 1")),
        ("gid_map", format!(" 100 {gid} 1")),
        ("setgroups", "deny".into()),
        ("pid", "1".into()),
        ("ppid", "0".into()),
        ("hostname", "localhost".into()),
        ("domainname", "(none)".into()),
        ("ifaces", "lo ".into()),
        // ECONNREFUSED: lo is up, nothing listens on port 9.
        ("lo", "1".into()),
        ("cwd", "/build".into()),
        ("root", "bin build dev etc nix proc tmp ".into()),
        (
            "dev",
            "fd full null ptmx pts random shm stderr stdin stdout tty urandom zero ".into(),
        ),
        ("etc", "555 group hosts passwd ".into()),
        ("tmp", "1777".into()),
        ("store", "1775".into()),
        ("hosts", "127.0.0.1 localhost|::1 localhost|".into()),
        (
            "passwd",
            "nixbld:x:1000:100:Nix build user:/build:/noshell".into(),
        ),
        ("shm", "x".into()),
        ("null", "ok".into()),
        ("ptmx", "666".into()),
        ("sh", "bash".into()),
        ("caps", "CapEff:0000000000000000".into()),
        ("nnp", "NoNewPrivs:1".into()),
        ("seccomp", "Seccomp:2".into()),
        ("personality", "00040000".into()),
        ("real_root", "gone".into()),
        ("host_home", "hidden".into()),
    ];
    for (k, v) in want {
        assert_eq!(f.get(k), Some(&v), "{k} in {output}");
    }
    // Supplementary groups of the daemon user are unmapped (overflow gid),
    // as upstream without `setgroups(0)` permission.
    assert!(f["groups"].starts_with("100"), "{output}");
    assert!(f["pid1"].starts_with("bash -c"), "{output}");
    // bash, the subshells and ls: nothing from the host.
    let procs: u32 = f["procs"].parse().unwrap();
    assert!((1..=4).contains(&procs), "{output}");
    assert!(out.report.builder_pid.is_some());
}

#[test]
fn inputs_read_only_outputs_writable() {
    let Some(sb) = Sandbox::new() else { return };
    let input = sb.tools.closure.iter().next().unwrap().clone();
    let input_s = input.display();
    let script = format!(
        r#"
        touch {input_s}/new 2>/dev/null; echo "input_write=$?"
        mkdir /nix/store/foo-sneaky/ 2>/dev/null && echo "store_mkdir=ok"
        rm -rf /nix/store/foo-sneaky
        mkdir -p $out/bin && echo hello > $out/bin/greeting && echo "out_write=ok"
        echo built > /build/log && echo "build_write=ok"
        echo "input_mount=$(match '* {input_s} *' /proc/self/mountinfo | cut -d' ' -f6)"
        echo "build_mount=$(match '* /build *' /proc/self/mountinfo | cut -d' ' -f6)"
        "#
    );
    let spec = sb.spec(&script, true);
    let output = ok(&run(&spec));
    let f = fields(&output);
    assert_eq!(f["input_write"], "1", "{output}");
    assert_eq!(
        f.get("store_mkdir").map(String::as_str),
        Some("ok"),
        "{output}"
    );
    assert_eq!(f["out_write"], "ok");
    assert_eq!(f["build_write"], "ok");
    let opts: BTreeSet<&str> = f["input_mount"].split(',').collect();
    assert!(opts.contains("ro") && opts.contains("nosuid"), "{output}");
    assert!(f["build_mount"].split(',').any(|o| o == "rw"), "{output}");
    // The output is in the chroot's store, owned by us, ready to be moved.
    let built = sb
        .root()
        .join(OUT.trim_start_matches('/'))
        .join("bin/greeting");
    assert_eq!(std::fs::read_to_string(&built).unwrap(), "hello\n");
    assert_eq!(
        std::fs::read_to_string(sb.build_dir().join("log")).unwrap(),
        "built\n"
    );
    // The host input is untouched.
    assert!(!input.join("new").exists());
    remove_chroot(&sb.chroot_parent()).unwrap();
}

#[test]
fn seccomp_effects() {
    let Some(sb) = Sandbox::new() else { return };
    let script = r#"
        touch f
        chmod u+s f 2>/dev/null; echo "suid=$?"
        chmod g+s f 2>/dev/null; echo "sgid=$?"
        mkdir d; chmod g+s d 2>/dev/null; echo "sgid_dir=$?"
        chmod 1755 f; echo "sticky=$?"
        echo "mode=$(stat -c %a f)"
        err=$(chmod u+s f 2>&1); echo "suid_err=${err##*: }"
        if command -v setfattr >/dev/null; then
            err=$(setfattr -n user.x -v 1 f 2>&1); echo "xattr=${err##*: }"
        fi
    "#;
    let spec = sb.spec(script, true);
    let output = ok(&run(&spec));
    let f = fields(&output);
    assert_eq!(f["suid"], "1", "{output}");
    assert_eq!(f["sgid"], "1", "{output}");
    assert_eq!(f["sgid_dir"], "1", "{output}");
    assert_eq!(f["sticky"], "0", "{output}");
    assert_eq!(f["mode"], "1755", "{output}");
    assert_eq!(f["suid_err"], "Operation not permitted", "{output}");
    if sb.tools.setfattr.is_some() {
        assert_eq!(f["xattr"], "Operation not supported", "{output}");
    } else {
        eprintln!("note: no setfattr in the local store, xattr check skipped");
    }
}

#[test]
fn timeout_kills_the_namespace() {
    let Some(sb) = Sandbox::new() else { return };
    // The marker must be unique to this run: the check below scans every
    // process on the host, and a concurrent run of this test (another
    // `cargo test`, another worktree) has its own, legitimately alive,
    // `sleep`s and builder shell (docs/concerns.md #85).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let marker = format!("987.{}{nanos:09}", std::process::id());
    // A daemonised grandchild too: the PID namespace dies with PID 1.
    let script = format!(
        r#"
        ( (sleep {marker} &) & ) ; sleep {marker} & echo started; wait
    "#
    );
    let mut spec = sb.spec(&script, true);
    spec.timeout_secs = Some(1);
    let start = std::time::Instant::now();
    let out = run(&spec);
    assert!(start.elapsed() < std::time::Duration::from_secs(30));
    assert!(out.report.timed_out, "{:?}", out.report);
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Signaled {
            signal: 9,
            core_dumped: false
        })
    );
    assert_eq!(out.builder_output(), "started\n");
    // Nothing of this run survives anywhere.
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let cmdline = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        assert!(
            !cmdline
                .windows(marker.len())
                .any(|w| w == marker.as_bytes()),
            "{:?} survived: {:?} {:?}",
            e.path(),
            String::from_utf8_lossy(&cmdline),
            std::fs::read_to_string(e.path().join("status")).unwrap_or_default()
        );
    }
}

#[test]
fn fixed_output_derivations_share_the_network() {
    let Some(sb) = Sandbox::new() else { return };
    let script = r#"
        echo "ifaces=$(tail -n +3 /proc/net/dev | wc -l)"
        echo "nsswitch=$(cat /etc/nsswitch.conf | tr '\n' '|')"
        echo "resolv=$(test -e /etc/resolv.conf && echo yes || echo no)"
        echo "hostname=$(uname -n)"
    "#;
    let spec = sb.spec(script, false);
    let output = ok(&run(&spec));
    let f = fields(&output);
    assert_eq!(f["nsswitch"], "hosts: files dns|services: files|");
    assert_eq!(f["hostname"], "localhost");
    let host_resolv = Path::new("/etc/resolv.conf").exists();
    assert_eq!(f["resolv"], if host_resolv { "yes" } else { "no" });
    let host_ifaces = std::fs::read_to_string("/proc/net/dev")
        .unwrap()
        .lines()
        .count()
        - 2;
    assert_eq!(f["ifaces"], host_ifaces.to_string(), "{output}");
}

#[test]
fn setup_failures_are_reported() {
    let Some(sb) = Sandbox::new() else { return };
    let mut spec = sb.spec("echo should-not-run", true);
    if let Isolation::Namespaces(ns) = &mut spec.isolation {
        ns.bind("/missing", sb.dir.path().join("does-not-exist"));
    }
    let out = run(&spec);
    assert_eq!(out.report.status, None);
    let err = out.report.setup_error.unwrap();
    assert!(err.contains("does-not-exist"), "{err}");
    let log = String::from_utf8_lossy(&out.log);
    assert!(
        !log.contains("should-not-run") && !log.contains('\x02'),
        "{log}"
    );

    // Optional paths are skipped.
    let mut spec = sb.spec("test -e /missing || echo skipped", true);
    if let Isolation::Namespaces(ns) = &mut spec.isolation {
        ns.paths.push(ekabuild_sandbox::SandboxPath {
            target: "/missing".into(),
            source: sb.dir.path().join("does-not-exist"),
            optional: true,
        });
    }
    assert_eq!(ok(&run(&spec)), "skipped\n");
}

#[test]
fn probe_reports() {
    if !Command::new("unshare")
        .args(["-Ur", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("SKIPPED: `unshare -Ur true` fails here");
        return;
    }
    let probe = KernelProbe::run(Path::new(HELPER));
    assert!(probe.sandbox_available(), "{:?}", probe.problems());
    assert!(probe.cgroup.path.is_some() || probe.cgroup.detail.is_some());
    let missing = KernelProbe::run(Path::new("/nonexistent/ekabuild-sandbox"));
    assert!(!missing.sandbox_available());
    assert!(missing.problems()[0].contains("/nonexistent"));
}

/// Recursive Nix's `addDependency`: a path bound into the running sandbox
/// over the control channel is visible to the builder, read-only.
#[test]
fn control_add_path_reaches_the_running_builder() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    use ekabuild_sandbox::{ControlReply, ControlRequest, HelperLine, Report};

    let Some(sb) = Sandbox::new() else { return };
    let source = sb.dir.path().join("added-src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("f"), "added\n").unwrap();
    let target = "/nix/store/11111111111111111111111111111111-added";
    let script = format!(
        r#"
        echo waiting
        i=0; while [ ! -e {target}/f ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
        echo "content=$(cat {target}/f)"
        touch {target}/g 2>/dev/null; echo "write=$?"
        echo "mount=$(match '* {target} *' /proc/self/mountinfo | cut -d' ' -f6)"
        "#
    );
    let mut spec = sb.spec(&script, true);
    spec.lifeline = true;
    spec.control = true;
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&spec.to_line()).unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let req = ControlRequest::AddPath {
        source: source.clone(),
        target: target.into(),
    };
    let mut reply = |stdin: &mut std::process::ChildStdin| {
        stdin.write_all(&req.to_line()).unwrap();
        let mut line = Vec::new();
        stdout.read_until(b'\n', &mut line).unwrap();
        match HelperLine::parse(line.trim_ascii_end()).unwrap() {
            HelperLine::Reply(r) => r,
            HelperLine::Report(r) => panic!("early report {r:?}"),
        }
    };
    assert_eq!(reply(&mut stdin), ControlReply { control: Ok(()) });
    let again = reply(&mut stdin);
    assert!(
        again
            .control
            .as_ref()
            .is_err_and(|e| e.contains("already exists")),
        "{again:?}"
    );
    let status = child.wait().unwrap();
    drop(stdin);
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).unwrap();
    let report = Report::parse(&rest).unwrap();
    let mut log = Vec::new();
    child.stderr.take().unwrap().read_to_end(&mut log).unwrap();
    let out = Outcome {
        report,
        status,
        log,
    };
    let output = ok(&out);
    let f = fields(&output);
    assert_eq!(f["content"], "added", "{output}");
    assert_eq!(f["write"], "1", "{output}");
    let opts: BTreeSet<&str> = f["mount"].split(',').collect();
    assert!(opts.contains("ro") && opts.contains("nosuid"), "{output}");
    // Nothing was written to the host source.
    assert!(!source.join("g").exists());
    remove_chroot(&sb.chroot_parent()).unwrap();
}

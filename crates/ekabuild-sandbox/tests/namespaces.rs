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

/// util-linux's `unshare` from the local store, with `mount` beside it.
fn find_unshare() -> Option<PathBuf> {
    let with_mount = |p: &PathBuf| p.with_file_name("mount").is_file();
    if let Some(p) = resolve("unshare")
        && p.starts_with(STORE)
        && with_mount(&p)
    {
        return Some(p);
    }
    std::fs::read_dir(STORE)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.contains("-util-linux-") && n.ends_with("-bin")
        })
        .map(|p| p.join("bin/unshare"))
        .find(|p| p.is_file() && with_mount(p))
}

struct Tools {
    bash: PathBuf,
    coreutils_bin: PathBuf,
    setfattr: Option<PathBuf>,
    /// util-linux's `unshare` (with `mount` beside it), for nested
    /// namespaces (concern 237).
    unshare: Option<PathBuf>,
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
    let unshare = find_unshare();
    let mut roots = vec![store_root(&bash)?, store_root(&ls)?];
    roots.extend(setfattr.as_deref().and_then(store_root));
    roots.extend(unshare.as_deref().and_then(store_root));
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
        unshare,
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
        for s in [&self.tools.setfattr, &self.tools.unshare]
            .into_iter()
            .flatten()
        {
            path = format!("{path}:{}", s.parent().unwrap().display());
        }
        SandboxSpec {
            version: SPEC_VERSION,
            builder: self.tools.bash.clone(),
            args: vec!["-c".into(), format!("{PRELUDE}{script}").into()],
            env: BTreeMap::from([
                ("PATH".into(), path.into()),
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
            userns_fd_passed: false,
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
        loop {
            let mut line = Vec::new();
            stdout.read_until(b'\n', &mut line).unwrap();
            match HelperLine::parse(line.trim_ascii_end()).unwrap() {
                HelperLine::Reply(r) => return r,
                HelperLine::Started(_) => {}
                HelperLine::Report(r) => panic!("early report {r:?}"),
            }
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

/// Run `spec` with the build log going to a regular file outside the
/// chroot (as a pty would be): `/dev/stderr` must still reopen under
/// Landlock.
fn run_with_log_file(sb: &Sandbox, spec: &SandboxSpec) -> (ekabuild_sandbox::Report, String) {
    use std::io::Write;
    use std::process::Stdio;
    let log = sb.dir.path().join("build.log");
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&spec.to_line())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let report = ekabuild_sandbox::Report::parse(&out.stdout).unwrap();
    (report, std::fs::read_to_string(&log).unwrap())
}

/// Concern 52: Landlock's filesystem rules (`sandbox-landlock-filesystem`,
/// off by default since concern 237) allow everything the chroot offers
/// (inputs, build dir, outputs, `/etc`, `/dev`, `/proc`, the log) and deny
/// anything else, here a file in the chroot's root that no rule covers.
#[test]
fn landlock_denies_reads_outside_the_allowed_set() {
    let Some(sb) = Sandbox::new() else { return };
    let abi = ekabuild_sys::sandbox::landlock_abi().unwrap_or(0);
    if abi < 2 {
        eprintln!("SKIPPED: Landlock ABI {abi} (filesystem rules need 2)");
        return;
    }
    let script = r#"
        cat /secret >/dev/null 2>&1 && echo "secret=read" || echo "secret=denied"
        cat /etc/passwd >/dev/null && echo "etc=read"
        echo x > /build/f && mv /build/f /build/g && cat /build/g >/dev/null && echo "build=rw"
        mkdir "$out" && echo y > "$out/y" && echo "out=rw"
        echo z > /tmp/z && echo "tmp=rw"
        : >> /dev/stderr && echo "stderr=reopened"
        ls / >/dev/null && echo "ls=ok"
        head -c1 /dev/urandom >/dev/null && echo "dev=ok"
        echo "shell=$(/bin/sh -c 'echo ok')"
    "#;
    let mut results = Vec::new();
    for landlock in [true, false] {
        let mut spec = sb.spec(script, true);
        spec.hardening.landlock = true;
        spec.hardening.landlock_filesystem = landlock;
        std::fs::write(sb.root().join("secret"), "s\n").unwrap();
        let (report, log) = run_with_log_file(&sb, &spec);
        assert_eq!(
            report.status,
            Some(BuilderStatus::Exited { code: 0 }),
            "{report:?} {log}"
        );
        let output = log
            .split_once("\x02\n")
            .map(|(_, o)| o.to_owned())
            .unwrap_or_else(|| panic!("{log:?} {report:?}"));
        results.push(fields(&output));
    }
    let (with, without) = (&results[0], &results[1]);
    assert_eq!(with["secret"], "denied", "{with:?}");
    assert_eq!(without["secret"], "read", "{without:?}");
    for f in [with, without] {
        for (k, v) in [
            ("etc", "read"),
            ("build", "rw"),
            ("out", "rw"),
            ("tmp", "rw"),
            ("stderr", "reopened"),
            ("ls", "ok"),
            ("dev", "ok"),
            ("shell", "ok"),
        ] {
            assert_eq!(f.get(k).map(String::as_str), Some(v), "{k}: {f:?}");
        }
    }
}

/// Concern 237: a builder (not `uid-range`) may create a nested user and
/// mount namespace and mount in it, as upstream's may (bubblewrap,
/// `unshare -rm`, a nested sandboxed Nix): upstream applies only Landlock's
/// abstract-socket scope, no filesystem rules, and its seccomp filter
/// allows `unshare` and `mount`. With `sandbox-landlock-filesystem` the
/// kernel refuses the mount, which is why those rules are opt-in.
#[test]
fn nested_user_namespace_may_mount() {
    let Some(sb) = Sandbox::new() else { return };
    if sb.tools.unshare.is_none() {
        eprintln!("SKIPPED: util-linux (unshare, mount) is not in {STORE}");
        return;
    }
    let script = r#"
        echo "outer=$(id -u)"
        unshare -rm /bin/sh -c '
            echo "inner=$(id -u)"
            mount -t tmpfs none /tmp && echo x > /tmp/f && echo "tmpfs=$(cat /tmp/f)"
            mkdir -p /build/a /build/b && echo y > /build/a/y &&
                mount --bind /build/a /build/b && echo "bind=$(cat /build/b/y)"
        ' 2>&1 || echo "unshare=$?"
        [ -e /tmp/f ] && echo "after=leaked" || echo "after=clean"
    "#;
    let abi = ekabuild_sys::sandbox::landlock_abi().unwrap_or(0);
    for landlock_filesystem in [false, true] {
        if landlock_filesystem && abi < 2 {
            continue;
        }
        let mut spec = sb.spec(script, true);
        spec.hardening = Hardening::available();
        spec.hardening.landlock_filesystem = landlock_filesystem;
        let out = run(&spec);
        let f = fields(&ok(&out));
        assert_eq!(f["outer"], "1000", "{f:?}");
        if landlock_filesystem {
            // The kernel denies mount in a Landlock filesystem domain.
            assert_eq!(f.get("tmpfs"), None, "{f:?}");
            assert_eq!(f.get("bind"), None, "{f:?}");
        } else {
            assert_eq!(f["inner"], "0", "{f:?}");
            assert_eq!(f.get("tmpfs").map(String::as_str), Some("x"), "{f:?}");
            assert_eq!(f.get("bind").map(String::as_str), Some("y"), "{f:?}");
            assert_eq!(f.get("unshare"), None, "{f:?}");
            // The nested mount namespace's tmpfs stayed there.
            assert_eq!(f["after"], "clean", "{f:?}");
        }
    }
}

/// Decision 27's `fod-network = pasta`: a fixed-output build in its own
/// network namespace reaches a server through the network, but none of the
/// host's loopback services, and its resolver is reachable.
///
/// To be independent of the machine's network, the test runs itself again
/// inside an outer `pasta` namespace (the "host" of the sandbox) with a
/// fixed address, `10.77.0.2/24` via `10.77.0.1`; the outer `pasta` maps
/// `198.51.100.1` to the real host's loopback, where the "internet" server
/// listens. The host's loopback service is a listener on the outer
/// namespace's `0.0.0.0`. With [`PastaSpec::block_private`] (peers'
/// builds, concern 196) the LAN, link-local and unique-local destinations
/// are refused while the "internet" stays reachable.
///
/// [`PastaSpec::block_private`]: ekabuild_sandbox::pasta::PastaSpec::block_private
#[test]
fn fixed_output_derivations_under_pasta() {
    const INNER: &str = "EKABUILD_TEST_PASTA_INNER";
    let Some(pasta) = ekabuild_sandbox::pasta::find(None) else {
        eprintln!("SKIPPED: no pasta (set EKABUILD_PASTA or put it on PATH)");
        return;
    };
    if let Ok(port) = std::env::var(INNER) {
        return pasta_inner(&pasta, port.parse().unwrap());
    }
    if Sandbox::new().is_none() {
        return;
    }
    use std::io::{Read, Write};
    let internet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = internet.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in internet.incoming().flatten() {
            // The whole request, then the answer, then a clean close (an
            // unread request would make it a reset).
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello-from-the-network\n");
            let _ = c.shutdown(std::net::Shutdown::Write);
            while c.read(&mut buf).is_ok_and(|n| n > 0) {}
        }
    });
    let out = Command::new(&pasta)
        .args(["--config-net", "--quiet", "-a", "10.77.0.2", "-n", "24"])
        .args(["-g", "10.77.0.1", "-t", "none", "-u", "none", "-T", "none"])
        // "The internet" (this process's loopback) at a public-looking
        // address, so that the egress rules of peers' builds let it
        // through.
        .args(["-U", "none", "--map-host-loopback", "198.51.100.1", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "fixed_output_derivations_under_pasta",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INNER, port.to_string())
        .env("EKABUILD_PASTA", &pasta)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("pasta checks passed"), "{text}");
}

/// Add `addr`/32 to `lo` of this network namespace (`ip addr add`, by one
/// `RTM_NEWADDR`): one of the "host's" other public addresses.
fn add_address_to_lo(addr: [u8; 4]) {
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
    let attr = |ty: u16| {
        let mut a = 8u16.to_ne_bytes().to_vec();
        a.extend_from_slice(&ty.to_ne_bytes());
        a.extend_from_slice(&addr);
        a
    };
    let mut m = Vec::new();
    m.extend_from_slice(&40u32.to_ne_bytes());
    m.extend_from_slice(&20u16.to_ne_bytes()); // RTM_NEWADDR
    m.extend_from_slice(&(1u16 | 4 | 0x400 | 0x200).to_ne_bytes());
    m.extend_from_slice(&[0u8; 8]); // seq, pid
    m.extend_from_slice(&[2, 32, 0, 0]); // AF_INET, /32, flags, universe
    m.extend_from_slice(&1u32.to_ne_bytes()); // lo
    m.extend(attr(2)); // IFA_LOCAL
    m.extend(attr(1)); // IFA_ADDRESS
    assert_eq!(m.len(), 40);
    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::sendto(&fd, &m, SendFlags::empty(), &SocketAddrNetlink::new(0, 0)).unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = rustix::net::recv(&fd, &mut buf[..], RecvFlags::empty()).unwrap();
    assert!(n >= 20, "short netlink ack");
    let err = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    assert_eq!(err, 0, "RTM_NEWADDR: errno {}", -err);
}

/// A listener on `addr` counting its connections (a local proxy).
fn proxy_listener(addr: &str) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let l = std::net::TcpListener::bind(addr).unwrap();
    let local = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            let _ = writeln!(c, "proxy-{}", local.ip());
        }
    });
    let port = local.port();
    (port, hits)
}

fn pasta_inner(pasta: &Path, port: u16) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let sb = Sandbox::new().expect("the sandbox works in the outer namespace");
    // The host's loopback service, which no FOD may reach.
    let local = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let q = local.local_addr().unwrap().port();
    let reached = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&reached);
    std::thread::spawn(move || {
        for c in local.incoming() {
            if c.is_ok() {
                r.store(true, Ordering::SeqCst);
            }
        }
    });
    // Local proxies (Decision 40 (a), concern 249): an IPv4 and an IPv6
    // one on the host's loopback, named by the proxy variables, so their
    // ports are forwarded. `q` is named by none, so it stays closed.
    let (v4, v4_hits) = proxy_listener("127.0.0.1:0");
    let (v6, v6_hits) = proxy_listener("[::1]:0");
    let proxy_env = [
        ("http_proxy", format!("http://127.0.0.1:{v4}")),
        ("ALL_PROXY", format!("socks5h://[::1]:{v6}")),
        // Not loopback: nothing forwarded for it.
        ("https_proxy", "http://10.77.0.1:3128".to_owned()),
    ];
    let forwards = ekabuild_sandbox::pasta::proxy_ports(proxy_env.clone());
    let mut want = vec![v4, v6];
    want.sort_unstable();
    assert_eq!(forwards, want);
    let script = format!(
        r#"
        if exec 3<>/dev/tcp/198.51.100.1/{port}; then
          printf 'GET / HTTP/1.0\r\n\r\n' >&3
          while IFS= read -r l; do body=$l; done <&3
          echo "http=$body"
        else
          echo "http=failed"
        fi
        for to in 127.0.0.1/{q} 198.51.100.1/{q} 10.77.0.2/{q}; do
          (exec 3<>/dev/tcp/$to) 2>/dev/null && echo "$to=open" || echo "$to=closed"
        done
        echo "proxy=$http_proxy $ALL_PROXY"
        for to in 127.0.0.1/{v4} ::1/{v6} 127.0.0.1/{v6} ::1/{v4}; do
          l=none; {{ exec 3<>/dev/tcp/$to && read -r l <&3; }} 2>/dev/null
          echo "$to=$l"
        done
        echo "ifaces=$(tail -n +3 /proc/net/dev | wc -l)"
        loopback=no
        while read -r k v; do
          [[ $k == nameserver && ( $v == 127.* || $v == ::1 ) ]] && loopback=yes
        done < /etc/resolv.conf
        echo "loopback-resolver=$loopback"
    "#
    );
    let mut spec = sb.spec(&script, false);
    spec.env
        .extend(proxy_env.iter().map(|(k, v)| (k.into(), v.into())));
    if let Isolation::Namespaces(ns) = &mut spec.isolation {
        ns.pasta = Some(ekabuild_sandbox::pasta::PastaSpec {
            path: pasta.to_owned(),
            block_private: false,
            tcp_ns: forwards.clone(),
        });
    }
    let out = run(&spec);
    let output = ok(&out);
    let f = fields(&output);
    assert_eq!(f["http"], "hello-from-the-network", "{output}");
    for to in ["127.0.0.1", "198.51.100.1", "10.77.0.2"] {
        assert_eq!(f[&format!("{to}/{q}")], "closed", "{output}");
    }
    assert!(!reached.load(Ordering::SeqCst), "{output}");
    // The proxies' ports reach the host's loopback, each on its own
    // address family: the other family's port is forwarded too, but
    // nothing listens there on the host, so `pasta` drops the connection.
    assert_eq!(
        f["proxy"],
        format!("http://127.0.0.1:{v4} socks5h://[::1]:{v6}"),
        "{output}"
    );
    assert_eq!(f[&format!("127.0.0.1/{v4}")], "proxy-127.0.0.1", "{output}");
    assert_eq!(f[&format!("::1/{v6}")], "proxy-::1", "{output}");
    for to in [format!("127.0.0.1/{v6}"), format!("::1/{v4}")] {
        assert!(!f[&to].starts_with("proxy"), "{to}: {output}");
    }
    assert_eq!(v4_hits.load(Ordering::SeqCst), 1, "{output}");
    assert_eq!(v6_hits.load(Ordering::SeqCst), 1, "{output}");
    // Without proxy variables, nothing is forwarded.
    let mut spec = sb.spec(
        &format!(
            "for to in 127.0.0.1/{v4} ::1/{v6}; do \
               (exec 3<>/dev/tcp/$to) 2>/dev/null && echo \"$to=open\" || echo \"$to=closed\"; \
             done"
        ),
        false,
    );
    if let Isolation::Namespaces(ns) = &mut spec.isolation {
        ns.pasta = Some(ekabuild_sandbox::pasta::PastaSpec {
            path: pasta.to_owned(),
            block_private: false,
            tcp_ns: Vec::new(),
        });
    }
    let plain = ok(&run(&spec));
    let g = fields(&plain);
    assert_eq!(g[&format!("127.0.0.1/{v4}")], "closed", "{plain}");
    assert_eq!(g[&format!("::1/{v6}")], "closed", "{plain}");
    // `lo` and pasta's tap; no other host interface.
    assert_eq!(f["ifaces"], "2", "{output}");
    assert_eq!(f["loopback-resolver"], "no", "{output}");
    // `pasta` is gone with the build, and not counted as a straggler.
    assert_eq!(out.report.stragglers_killed, 0, "{:?}", out.report);

    // The "host" also has a public address on another interface (concern
    // 201), with a service there that this namespace reaches directly.
    add_address_to_lo([203, 0, 113, 7]);
    let public = std::net::TcpListener::bind("203.0.113.7:0").unwrap();
    let pq = public.local_addr().unwrap().port();
    let reached_public = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&reached_public);
    std::thread::spawn(move || {
        for c in public.incoming() {
            if c.is_ok() {
                r.store(true, Ordering::SeqCst);
            }
        }
    });
    std::net::TcpStream::connect(("203.0.113.7", pq)).unwrap();
    let t0 = std::time::Instant::now();
    while !reached_public.load(Ordering::SeqCst) {
        assert!(t0.elapsed().as_secs() < 10, "no accept");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    reached_public.store(false, Ordering::SeqCst);

    // A peer's or lease's FOD (concern 196): the internet yes; the LAN
    // (on-link and RFC 1918), link-local addresses (cloud metadata),
    // unique-local IPv6, NAT64 and the host's own other addresses
    // (concern 201) are refused by the egress rules (`EACCES`).
    let script = format!(
        r#"
        if exec 3<>/dev/tcp/198.51.100.1/{port}; then
          printf 'GET / HTTP/1.0\r\n\r\n' >&3
          while IFS= read -r l; do body=$l; done <&3
          echo "http=$body"
        else
          echo "http=failed"
        fi
        for to in 10.77.0.1/{q} 10.77.0.9/{q} 192.168.1.1/80 169.254.169.254/80 fd00::1/80 \
                  64:ff9b::a00:1/80 203.0.113.7/{pq} 127.0.0.1/{q}; do
          e=$( (exec 3<>/dev/tcp/$to) 2>&1 ) && e=": open"
          echo "$to=${{e##*: }}"
        done
        l=none; {{ exec 3<>/dev/tcp/127.0.0.1/{v4} && read -r l <&3; }} 2>/dev/null
        echo "proxy=$l"
    "#
    );
    let mut spec = sb.spec(&script, false);
    spec.env
        .extend(proxy_env.iter().map(|(k, v)| (k.into(), v.into())));
    if let Isolation::Namespaces(ns) = &mut spec.isolation {
        ns.pasta = Some(ekabuild_sandbox::pasta::PastaSpec {
            path: pasta.to_owned(),
            block_private: true,
            tcp_ns: forwards.clone(),
        });
    }
    let output = ok(&run(&spec));
    let f = fields(&output);
    assert_eq!(f["http"], "hello-from-the-network", "{output}");
    // The lender's local proxy works under the egress rules too; its
    // other loopback services do not.
    assert_eq!(f["proxy"], "proxy-127.0.0.1", "{output}");
    assert_eq!(
        f[&format!("127.0.0.1/{q}")],
        "Connection refused",
        "{output}"
    );
    for to in [
        format!("10.77.0.1/{q}"),
        format!("10.77.0.9/{q}"),
        "192.168.1.1/80".into(),
        "169.254.169.254/80".into(),
        "fd00::1/80".into(),
        "64:ff9b::a00:1/80".into(),
        format!("203.0.113.7/{pq}"),
    ] {
        assert_eq!(f[&to], "Permission denied", "{to}: {output}");
    }
    assert!(!reached.load(Ordering::SeqCst), "{output}");
    assert!(!reached_public.load(Ordering::SeqCst), "{output}");

    // Without pasta, the same FOD shares this ("host") namespace, so the
    // loopback service is reachable: the check above is meaningful.
    let spec = sb.spec(
        &format!("(exec 3<>/dev/tcp/127.0.0.1/{q}) && echo open"),
        false,
    );
    assert_eq!(ok(&run(&spec)), "open\n");
    // A sandboxed derivation still has only `lo`.
    let spec = sb.spec("echo $(tail -n +3 /proc/net/dev | cut -d: -f1)", true);
    assert_eq!(ok(&run(&spec)).trim(), "lo");
    println!("pasta checks passed");
}

/// Concern 290: with [`NamespaceSpec::build_dir`], the helper binds the
/// build directory the daemon created, and refuses to run when another
/// directory (or a symlink) has taken its name.
#[test]
fn build_dir_identity() {
    use std::os::unix::fs::MetadataExt;
    let Some(sb) = Sandbox::new() else { return };
    let top = sb.dir.path().join("top");
    let with_id = |mut spec: SandboxSpec, of: &Path| {
        let m = std::fs::metadata(of).unwrap();
        if let Isolation::Namespaces(ns) = &mut spec.isolation {
            ns.build_dir = Some(Box::new(ekabuild_sandbox::DirIdentity {
                path: top.clone(),
                dev: m.dev(),
                ino: m.ino(),
            }));
        }
        spec
    };
    let spec = with_id(sb.spec("echo x > /build/f; echo ok=1", true), &top);
    assert_eq!(ok(&run(&spec)).trim(), "ok=1");
    assert!(top.join("build/f").exists());

    // Renamed aside, another directory in its place: refused.
    let aside = sb.dir.path().join("aside");
    let spec = sb.spec("echo ran > /build/g", true);
    let spec = with_id(spec, &top);
    std::fs::rename(&top, &aside).unwrap();
    std::fs::create_dir_all(top.join("build")).unwrap();
    let out = run(&spec);
    let err = out.report.setup_error.clone().unwrap_or_default();
    assert!(err.contains("not the one the daemon created"), "{out:?}");
    assert!(!top.join("build/g").exists() && !aside.join("build/g").exists());

    // A symlink to it: refused too (opened without following it).
    std::fs::remove_dir_all(&top).unwrap();
    std::os::unix::fs::symlink(&aside, &top).unwrap();
    let out = run(&spec);
    assert!(out.report.setup_error.is_some(), "{out:?}");
    assert!(!aside.join("build/g").exists());
    std::fs::remove_file(&top).unwrap();
}

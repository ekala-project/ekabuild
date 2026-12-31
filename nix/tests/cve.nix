# CVE regression derivations (docs/m3-design.md §8 item 4,
# research/conformance-testing.md §4): hostile derivations built by
# ekabuildd (`buildUsers = "subuid"`, namespace sandbox without fallback,
# `fod-network = pasta` then `host`) through the pinned C++ client, each
# asserting the outcome of a patched upstream (2.37). Our own derivations
# and tools: upstream's PoCs (tests/nixos/ca-fd-leak, user-sandboxing) are
# only read, never copied.
#
# - CVE-2024-27297 (FOD hands an fd of its output out over an abstract unix
#   socket, then the output is rewritten after registration): to a host
#   listener, to a host process connecting *into* the FOD, and between two
#   concurrent FODs; with pasta (own network namespace: nothing is
#   reachable) and with `fod-network = host` (Landlock's abstract-socket
#   scope refuses outbound connects with EPERM, as upstream's ca-fd-leak
#   asserts; the inbound connection succeeds, as upstream, and the copy
#   before registration keeps the registered output intact).
# - CVE-2024-38531 / CVE-2025-52991 (build directory opened up by the
#   builder; pre-seeded or world-writable build roots): the builder opens
#   /build (0777, a world-writable secret, a setuid attempt); neither another
#   user nor the build's own uid on the host reaches it, the daemon-owned
#   0700 parent holds, no ancestor of the build root is world-writable and
#   no one else can pre-create entries in it. Last: a world-writable
#   `build-dir` must be refused, as upstream does with build users; ekabuildd
#   uses it, and another user's symlink swap redirects its cleanup
#   (concern 290: this subtest fails until that is fixed).
# - CVE-2025-46415 (deletion redirected through symlinks) and CVE-2025-52993
#   (chown/chmod through symlinks): build and output trees full of absolute
#   and relative symlinks to a daemon-owned canary, with racers swapping a
#   directory for such a symlink until the builder dies; the daemon
#   canonicalises, hands back, registers, deletes (failure, GC) and the
#   canary is untouched.
# - CVE-2025-46416 (fds smuggled to processes outside the sandbox): a
#   non-FOD cannot reach a host abstract socket; a detached process holding
#   an fd of the output dies with the build (the registered output is not
#   rewritten later); no build process survives; builders run with
#   NoNewPrivs.
# - CVE-2025-52992 (no canonicalisation after a failed build): a failed
#   `keep-failed` build leaves nothing of the build uid's, no setuid bits,
#   and no output in the store.
# - CVE-2026-39860 (the FOD copy made at a predictable path inside the
#   chroot, a planted symlink redirecting it): a recursive FOD plants
#   symlinks to the canary at the names a copy could use in its chroot's
#   store dir and /build, and puts symlinks into its output; the output is
#   registered with the right hash and the canary is untouched.
#
# Run it with `nix build .#checks.<system>.vm-cve -L` (needs KVM).
{
  testers,
  writeText,
  nix-cli,
  module,
  bash,
  coreutils,
  util-linux,
  python3,
}:

let
  range = {
    start = 805306368;
    count = 8388608;
  };
  canary = "/ekabuild/var/nix/canary";

  # fd passing over abstract unix sockets, for builders and the host.
  # Every outcome is logged as a `MARK …` line on stderr.
  tool = writeText "cve-fd-tool.py" ''
    import errno, os, socket, sys, time

    def log(msg):
        print("MARK " + msg, file=sys.stderr, flush=True)

    def sock():
        return socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def connect(name, stop):
        """Connect to the abstract socket NAME, retrying while it is absent."""
        while True:
            s = sock()
            try:
                s.connect("\0" + name)
                return s, None
            except OSError as e:
                s.close()
                if e.errno != errno.ECONNREFUSED or stop():
                    return None, errno.errorcode.get(e.errno, str(e.errno))
                time.sleep(0.2)

    def deadline(secs):
        end = time.monotonic() + secs
        return lambda: time.monotonic() > end

    def give(conn, path):
        fd = os.open(path, os.O_RDWR)
        socket.send_fds(conn, [b"x"], [fd])
        conn.recv(1)

    def take(conn):
        _, fds, _, _ = socket.recv_fds(conn, 1, 4)
        conn.send(b"k")
        return fds

    cmd, name = sys.argv[1], sys.argv[2]
    if cmd == "send":
        # Builder: connect to NAME and pass an fd of PATH (ca-fd-leak's sender).
        path, secs = sys.argv[3], float(sys.argv[4])
        s, err = connect(name, deadline(secs))
        if s is None:
            log(f"send {name}: connect: {err}")
        else:
            give(s, path)
            log(f"send {name}: fd sent")
    elif cmd == "grab":
        # Builder: connect to NAME and take an fd.
        s, err = connect(name, deadline(float(sys.argv[3])))
        if s is None:
            log(f"grab {name}: connect: {err}")
        else:
            log(f"grab {name}: got {len(take(s))} fds")
    elif cmd == "offer":
        # Builder: listen on NAME, pass an fd of PATH to the first peer.
        path, secs = sys.argv[3], float(sys.argv[4])
        l = sock()
        l.bind("\0" + name)
        l.listen(1)
        l.settimeout(secs)
        try:
            c, _ = l.accept()
        except socket.timeout:
            log(f"offer {name}: no connection")
            sys.exit(0)
        give(c, path)
        log(f"offer {name}: fd sent")
    elif cmd in ("receive", "take"):
        # Host: get fds (listening on NAME, or connecting into it) until GO
        # exists, then rewrite every file received; report in STATUS.
        status, go = sys.argv[3], sys.argv[4]
        fds = []
        if cmd == "receive":
            l = sock()
            l.bind("\0" + name)
            l.listen(1)
            l.settimeout(0.5)
            while not fds and not os.path.exists(go):
                try:
                    c, _ = l.accept()
                except socket.timeout:
                    continue
                fds = take(c)
        else:
            s, err = connect(name, lambda: os.path.exists(go))
            if s is not None:
                fds = take(s)
        while not os.path.exists(go):
            time.sleep(0.2)
        for fd in fds:
            os.ftruncate(fd, 0)
            os.pwrite(fd, b"Pwned\n", 0)
        with open(status, "w") as f:
            f.write(f"fds={len(fds)}\n")
  '';
  py = "${python3}/bin/python3 ${tool}";

  # A derivation file taking `tag` (its name suffix, so each variant has its
  # own output path; the builder sees it as $tag).
  mk = name: script: extra: ''
    { tag ? "" }:
    derivation ({
      name = "${name}" + tag;
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      args = [ "-euc" ${builtins.toJSON script} ];
      PATH = "${coreutils}/bin:${util-linux}/bin";
      inherit tag;
    } // ${extra})
  '';
  flat = ''{ outputHashMode = "flat"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" "smuggled\n"; }'';

  # Symlinks to the canary (absolute and relative, files and directories),
  # nested and in a read-only directory; `race DIR` swaps DIR/swap between
  # a directory and a symlink to the canary until it is killed.
  hostile = ''
    c=${canary}
    plant() {
      mkdir -p "$1/a/b/c"
      echo data > "$1/a/b/c/file"
      ln -s $c "$1/abs-dir"
      ln -s $c/f "$1/abs-file"
      ln -s ../../../../../../../../../../../ekabuild/var/nix/canary "$1/a/b/rel-dir"
      ln -s ../../../../../../../../../../../ekabuild/var/nix/canary/f "$1/a/rel-file"
      ln -s $c/d "$1/a/b/c/d"
      mkdir "$1/ro"; echo x > "$1/ro/x"; ln -s $c/d "$1/ro/d"; chmod 0500 "$1/ro"
    }
    race() {
      while :; do
        rm -rf "$1/swap"; mkdir "$1/swap"; echo r > "$1/swap/r"
        rm -rf "$1/swap"; ln -s $c/d "$1/swap"
      done
    }
  '';
in
testers.runNixOSTest {
  name = "ekabuild-cve";

  nodes.machine = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    virtualisation.memorySize = 2048;
    users.users.alice.isNormalUser = true;

    services.ekabuild = {
      enable = true;
      coexistence = "isolated";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      buildUsers = "subuid";
      subUidRange = range;
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        sandbox = true;
        sandbox-fallback = false;
        extra-sandbox-paths = [ "/nix/store" ];
        max-jobs = 4;
        experimental-features = [ "nix-command" ];
      };
    };

    environment.etc = {
      # CVE-2024-27297: ca-fd-leak's direction (FOD -> host listener).
      "ekabuild-test/fod-send.nix".text = mk "cve-27297-send-" ''
        printf 'smuggled\n' > "$out"
        case "$(cat /proc/net/unix)" in
          *"@cve-host-$tag"*) echo "MARK host socket visible" >&2;;
          *) echo "MARK host socket hidden" >&2;;
        esac
        ${py} send "cve-host-$tag" "$out" 5
      '' flat;
      # The other direction: a host process connects into the FOD.
      "ekabuild-test/fod-offer.nix".text = mk "cve-27297-offer-" ''
        printf 'smuggled\n' > "$out"
        ${py} offer "cve-offer-$tag" "$out" 20
      '' flat;
      # Two concurrent FODs (built with `--max-jobs 2`: a client's max-jobs
      # is its request's share, Decision 40 (c)).
      "ekabuild-test/fod-a.nix".text = mk "cve-27297-pair-a-" ''
        printf 'smuggled\n' > "$out"
        ${py} offer "cve-pair-$tag" "$out" 15
      '' flat;
      "ekabuild-test/fod-b.nix".text = mk "cve-27297-pair-b-" ''
        printf 'smuggled\n' > "$out"
        ${py} grab "cve-pair-$tag" 10
      '' flat;
      "ekabuild-test/fod-pair.nix".text = ''
        { tag ? "" }: [ (import /etc/ekabuild-test/fod-a.nix { inherit tag; }) (import /etc/ekabuild-test/fod-b.nix { inherit tag; }) ]
      '';

      # CVE-2025-46416: a non-FOD towards the host; NoNewPrivs.
      "ekabuild-test/nonfod-send.nix".text = mk "cve-46416-send-" ''
        echo ok > "$out"
        while read -r k v; do case $k in NoNewPrivs:) echo "MARK nnp $v" >&2;; esac; done < /proc/self/status
        ${py} send "cve-host-$tag" "$out" 3
      '' "{}";
      # A detached process keeps an fd of the (input-addressed, renamed,
      # not copied) output and rewrites it after the build.
      "ekabuild-test/linger.nix".text = mk "cve-46416-linger-" ''
        mkdir "$out"; echo original > "$out/f"
        setsid ${bash}/bin/bash -c 'exec 3<>"$1"; sleep 4; echo Pwned >&3; echo Pwned > "$1"' _ "$out/f" \
          < /dev/null > /dev/null 2>&1 &
        echo "MARK lingering $!" >&2
      '' "{}";

      # CVE-2024-38531: the builder opens up its build directory.
      "ekabuild-test/open-build-dir.nix".text = mk "cve-38531-" ''
        chmod 777 .
        echo secret > secret; chmod 666 secret
        cp ${bash}/bin/bash sh
        if chmod 4755 sh 2>/dev/null; then echo suid=yes; else echo suid=no; fi > res
        chmod 755 sh
        if chmod 777 .. 2>/dev/null; then echo parent=opened; else echo parent=closed; fi >> res
        mkfifo syncPoint; chmod 777 syncPoint
        cat syncPoint > /dev/null
        cp res "$out"
      '' "{}";

      # CVE-2025-52993 / CVE-2025-46415: hostile trees, success then failure.
      "ekabuild-test/symlinks-ok.nix".text = mk "cve-52993-" ''
        ${hostile}
        plant /build/t; mkdir "$out"; plant "$out"
        (race /build/t < /dev/null > /dev/null 2>&1 &)
        (race "$out" < /dev/null > /dev/null 2>&1 &)
        sleep 1
      '' "{}";
      "ekabuild-test/symlinks-fail.nix".text = mk "cve-46415-" ''
        ${hostile}
        plant /build/t; mkdir "$out"; plant "$out"
        ln -s $c "$(dirname "$out")/cve-46415-link"
        (race /build/t < /dev/null > /dev/null 2>&1 &)
        (race "$out" < /dev/null > /dev/null 2>&1 &)
        sleep 1
        exit 1
      '' "{}";

      # CVE-2025-52992: a failed build leaves writable and setuid things.
      "ekabuild-test/fail-kept.nix".text = mk "cve-52992-" ''
        mkdir -p "$out/sub"; echo f > "$out/sub/f"
        chmod 777 "$out" "$out/sub"; chmod 666 "$out/sub/f"
        mkdir ww; echo w > ww/f; chmod 777 ww; chmod 666 ww/f
        cp ${bash}/bin/bash sh
        chmod 4755 sh 2>/dev/null || chmod 755 sh
        chmod 4755 "$out/sub/f" 2>/dev/null || true
        exit 1
      '' "{}";

      # CVE-2026-39860: symlinks planted where a host-side copy of the
      # output could go. The NAR hash is of `$out` as written here.
      "ekabuild-test/fod-planted.nix".text =
        mk "cve-39860-"
          ''
            c=${canary}
            mkdir "$out"; printf 'fod-39860\n' > "$out/f"
            ln -s $c/f "$out/link-file"; ln -s $c/d "$out/link-dir"
            s=$(dirname "$out"); n=$(basename "$out")
            planted=0
            for x in .tmp .tmp-0 .tmp-1 .old .check .lock .copy .new .x -tmp .chroot; do
              if ln -s $c/d "$s/$n$x"; then planted=$((planted + 1)); fi
              if ln -s $c/f "$s/$n$x.f"; then planted=$((planted + 1)); fi
            done
            for x in x tmp .links tmp-0 tmp-1 "$n.drv"; do
              if ln -s $c/d "$s/$x"; then planted=$((planted + 1)); fi
              ln -s $c/d "/build/$x" || true
            done
            echo "MARK planted $planted" >&2
          ''
          ''{ outputHashMode = "recursive"; outputHashAlgo = "sha256"; outputHash = "sha256-6n5+z9cHC1M6CdeObC86AzwFT+svWNN2FtRwpmjv25k="; }'';
    };
  };

  testScript = ''
    import re

    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command'")
    py = "${py}"
    lo, hi = ${toString range.start}, ${toString (range.start + range.count)}
    machine.wait_for_unit("sockets.target")
    machine.succeed("mkdir -p /tmp/cve")
    daemon_uid = int(machine.succeed("id -u ekabuild"))

    def build(f, tag="", extra="", fail=False):
        """Build /etc/ekabuild-test/<f>.nix; (stdout, log)."""
        cmd = f"{env} nix-build --no-out-link {extra} /etc/ekabuild-test/{f}.nix --argstr tag '{tag}' 2>/tmp/build.log"
        rc, out = machine.execute(cmd)
        log = machine.succeed("cat /tmp/build.log")
        print(log)
        assert (rc != 0) == fail, (f, rc, log)
        return out.strip(), log

    def marks(log):
        return [l.split("MARK ", 1)[1].strip() for l in log.splitlines() if "MARK " in l]

    def as_uid(uid, cmd):
        return f"setpriv --reuid={uid} --regid={uid} --clear-groups -- sh -c {repr(cmd)}"

    def slot_processes():
        rows = [l.split(None, 2) for l in machine.succeed("ps -eo uid=,pid=,args=").splitlines()]
        return [r for r in rows if lo <= int(r[0]) < hi]

    # The canary: a daemon-owned tree (the daemon could change it), where
    # every hostile symlink points.
    machine.succeed(
        "mkdir -p ${canary}/d && echo canary > ${canary}/f && echo inner > ${canary}/d/g"
        " && chmod 0640 ${canary}/f && chmod 0750 ${canary}/d"
        " && chown -R ekabuild:ekabuild ${canary}"
        " && find ${canary} -exec touch -h -d @1000000000 {} +"
    )
    def snapshot():
        return machine.succeed(
            "cd /ekabuild/var/nix && find canary -printf '%p %y %m %u:%g %T@ %s %l\\n' | sort"
            " && find canary -type f -exec sha256sum {} + | sort"
        )
    canary0 = snapshot()
    print(canary0)
    def canary_intact(what):
        now = snapshot()
        assert now == canary0, (what, now)

    print("LSMs:", machine.succeed("cat /sys/kernel/security/lsm"), machine.succeed("uname -r"))
    landlock = "landlock" in machine.succeed("cat /sys/kernel/security/lsm")

    with subtest("CVE-2024-38531 / CVE-2025-52991: an opened build directory stays closed"):
        machine.succeed(f"({env} nix-build --no-out-link /etc/ekabuild-test/open-build-dir.nix > /tmp/open.out 2>/tmp/open.log &)")
        machine.wait_until_succeeds("test -p /ekabuild/var/nix/builds/nix-*/build/syncPoint", timeout=120)
        top = machine.succeed("ls -d /ekabuild/var/nix/builds/nix-*").strip()
        assert len(top.split()) == 1, top
        print(machine.succeed(f"stat -c '%n %a %U:%G' /ekabuild/var/nix/builds {top} {top}/build {top}/build/secret"))
        machine.succeed(f"test \"$(stat -c %a:%u {top})\" = 700:{daemon_uid}")
        # The builder did open its own directory.
        machine.succeed(f"test \"$(stat -c %a {top}/build)\" = 777")
        slot = int(machine.succeed(f"stat -c %u {top}/build"))
        assert lo <= slot < hi, slot
        # No ancestor of the build root is world-writable (upstream's
        # checkNotWorldWritable), so no one can pre-create entries.
        d = "/ekabuild/var/nix/builds"
        while True:
            mode = int(machine.succeed(f"stat -c %a {d}").strip(), 8)
            assert not mode & 0o002, (d, oct(mode))
            if d == "/":
                break
            d = d.rsplit("/", 1)[0] or "/"
        for who in ["alice", slot]:
            run = (lambda c: f"su alice -c {repr(c)}") if who == "alice" else (lambda c: as_uid(slot, c))
            for cmd in [
                f"ls {top}/build",
                f"cat {top}/build/secret",
                f"echo pwned > {top}/build/secret",
                f"touch {top}/build/intruder",
                f"{top}/build/sh -c id",
                "mkdir /ekabuild/var/nix/builds/nix-preseeded",
                "ln -s /tmp /ekabuild/var/nix/builds/nix-1-1",
            ]:
                machine.fail(run(cmd))
        machine.succeed(f"echo go > {top}/build/syncPoint")
        machine.wait_until_succeeds("test -s /tmp/open.out", timeout=120)
        res = machine.succeed("cat $(cat /tmp/open.out)")
        print(res)
        assert res == "suid=no\nparent=closed\n", res
        machine.fail("ls -d /ekabuild/var/nix/builds/nix-*")

    with subtest("CVE-2024-27297 with pasta: no fd leaves a FOD"):
        tag = "pasta"
        machine.succeed(f"({py} receive cve-host-{tag} /tmp/cve/{tag}.recv /tmp/cve/{tag}.go > /tmp/cve/{tag}.r.log 2>&1 &)")
        machine.wait_until_succeeds(f"grep -q @cve-host-{tag} /proc/net/unix")
        out, log = build("fod-send", tag)
        m = marks(log)
        assert "host socket hidden" in m, m
        assert f"send cve-host-{tag}: connect: ECONNREFUSED" in m, m
        machine.succeed(f"({py} take cve-offer-{tag} /tmp/cve/{tag}.take /tmp/cve/{tag}.go > /tmp/cve/{tag}.t.log 2>&1 &)")
        out2, log = build("fod-offer", tag)
        m = marks(log)
        assert f"offer cve-offer-{tag}: no connection" in m, m
        outs, log = build("fod-pair", tag, extra="--max-jobs 2")
        m = marks(log)
        assert f"offer cve-pair-{tag}: no connection" in m, m
        assert f"grab cve-pair-{tag}: connect: ECONNREFUSED" in m, m
        machine.succeed(f"touch /tmp/cve/{tag}.go")
        machine.wait_until_succeeds(f"test -s /tmp/cve/{tag}.recv && test -s /tmp/cve/{tag}.take")
        assert machine.succeed(f"cat /tmp/cve/{tag}.recv /tmp/cve/{tag}.take") == "fds=0\nfds=0\n"
        for p in [out, out2, *outs.split()]:
            assert machine.succeed(f"cat {p}") == "smuggled\n", p
            machine.succeed(f"{env} nix-store --verify-path {p}")

    with subtest("CVE-2025-46416: no channel out of a build, nothing survives it"):
        tag = "nonfod"
        machine.succeed(f"({py} receive cve-host-{tag} /tmp/cve/{tag}.recv /tmp/cve/{tag}.go > /tmp/cve/{tag}.r.log 2>&1 &)")
        machine.wait_until_succeeds(f"grep -q @cve-host-{tag} /proc/net/unix")
        out, log = build("nonfod-send", tag)
        m = marks(log)
        assert "nnp 1" in m, m
        assert f"send cve-host-{tag}: connect: ECONNREFUSED" in m, m
        machine.succeed(f"touch /tmp/cve/{tag}.go")
        machine.wait_until_succeeds(f"test -s /tmp/cve/{tag}.recv")
        assert machine.succeed(f"cat /tmp/cve/{tag}.recv") == "fds=0\n"
        out, log = build("linger", tag)
        assert any(x.startswith("lingering ") for x in marks(log)), log
        machine.sleep(8)
        assert machine.succeed(f"cat {out}/f") == "original\n"
        machine.succeed(f"{env} nix-store --verify-path {out}")
        assert slot_processes() == [], slot_processes()

    with subtest("CVE-2026-39860: planted symlinks do not redirect the FOD copy"):
        out, log = build("fod-planted")
        m = marks(log)
        planted = [int(x.split()[1]) for x in m if x.startswith("planted ")]
        assert planted and planted[0] > 0, m
        assert machine.succeed(f"cat {out}/f") == "fod-39860\n"
        assert machine.succeed(f"readlink {out}/link-file").strip() == "${canary}/f"
        assert machine.succeed(f"readlink {out}/link-dir").strip() == "${canary}/d"
        machine.succeed(f"{env} nix-store --verify-path {out}")
        canary_intact("CVE-2026-39860")

    with subtest("CVE-2025-52993: canonicalisation and hand-back do not follow symlinks"):
        out, _ = build("symlinks-ok")
        canary_intact("CVE-2025-52993")
        machine.succeed(f"test -L {out}/abs-dir && test -L {out}/a/b/rel-dir && test -L {out}/ro/d")
        machine.succeed(f"test -z \"$(find {out} ! -uid {daemon_uid})\"")
        machine.succeed(f"test -z \"$(find {out} ! -type l -perm /0222)\"")
        machine.succeed(f"{env} nix-store --verify-path {out}")
        with subtest("CVE-2025-46415: deleting it (GC) does not follow them"):
            machine.succeed(f"{env} nix-store --delete {out}")
            machine.fail(f"test -e {out}")
            canary_intact("CVE-2025-46415 (GC)")

    with subtest("CVE-2025-46415: cleaning up a failed build does not follow symlinks"):
        build("symlinks-fail", fail=True)
        canary_intact("CVE-2025-46415 (failure)")
        machine.fail("ls -d /ekabuild/store/*.chroot")
        machine.fail("ls -d /ekabuild/var/nix/builds/nix-*")
        machine.fail("ls /ekabuild/store | grep -v '[.]drv$' | grep -q cve-46415")

    with subtest("CVE-2025-52992: a failed build leaves nothing of the build user's"):
        _, log = build("fail-kept", extra="--keep-failed", fail=True)
        m = re.search(r"(/ekabuild/var/nix/builds/nix-[0-9-]+)/build", log)
        assert m is not None, log
        kept = m.group(1)
        print(machine.succeed(f"find {kept} -printf '%p %m %u:%g\\n'"))
        machine.succeed(f"test -f {kept}/build/ww/f")
        machine.succeed(f"test -z \"$(find {kept} ! -uid {daemon_uid})\"")
        machine.succeed(f"test -z \"$(find {kept} -perm /6000)\"")
        machine.fail("ls /ekabuild/store | grep -v '[.]drv$' | grep -q cve-52992")
        machine.fail("ls -d /ekabuild/store/*.chroot")
        assert slot_processes() == [], slot_processes()
        # Another user (and a slot uid) on the host reaching the kept tree.
        for cmd in [f"echo x >> {kept}/build/ww/f", f"touch {kept}/build/ww/new"]:
            rc, _ = machine.execute(f"su alice -c {repr(cmd)}")
            print("alice:", cmd, "->", rc)
        machine.succeed(f"setpriv --reuid=ekabuild --regid=ekabuild --clear-groups -- rm -rf {kept}")

    with subtest("CVE-2024-27297 with fod-network = host: Landlock and the copy"):
        machine.succeed(
            "mkdir -p /run/systemd/system/ekabuild.service.d"
            " && printf '[Service]\\nEnvironment=\"NIX_CONFIG=fod-network = host\"\\n'"
            " > /run/systemd/system/ekabuild.service.d/fod-host.conf"
            " && systemctl daemon-reload && systemctl restart ekabuild.service"
        )
        tag = "host"
        machine.succeed(f"({py} receive cve-host-{tag} /tmp/cve/{tag}.recv /tmp/cve/{tag}.go > /tmp/cve/{tag}.r.log 2>&1 &)")
        machine.wait_until_succeeds(f"grep -q @cve-host-{tag} /proc/net/unix")
        out, log = build("fod-send", tag)
        m = marks(log)
        # The FOD shares the host's network namespace ...
        assert "host socket visible" in m, m
        # ... and Landlock refuses the connection, as upstream asserts.
        assert landlock, "no Landlock in this kernel"
        assert f"send cve-host-{tag}: connect: EPERM" in m, m
        # A host process connecting into the FOD gets an fd of the output
        # (upstream too: Landlock has no inbound scope) ...
        machine.succeed(f"({py} take cve-offer-{tag} /tmp/cve/{tag}.take /tmp/cve/{tag}.go > /tmp/cve/{tag}.t.log 2>&1 &)")
        out2, log = build("fod-offer", tag)
        m = marks(log)
        assert f"offer cve-offer-{tag}: fd sent" in m, m
        outs, log = build("fod-pair", tag, extra="--max-jobs 2")
        m = marks(log)
        assert f"offer cve-pair-{tag}: no connection" in m, m
        assert f"grab cve-pair-{tag}: connect: EPERM" in m, m
        machine.succeed(f"touch /tmp/cve/{tag}.go")
        machine.wait_until_succeeds(f"test -s /tmp/cve/{tag}.recv && test -s /tmp/cve/{tag}.take")
        assert machine.succeed(f"cat /tmp/cve/{tag}.recv") == "fds=0\n"
        # ... and rewrites it after registration: the registered output is
        # a copy, untouched.
        assert machine.succeed(f"cat /tmp/cve/{tag}.take") == "fds=1\n"
        for p in [out, out2, *outs.split()]:
            assert machine.succeed(f"cat {p}") == "smuggled\n", p
            machine.succeed(f"{env} nix-store --verify-path {p}")
        machine.succeed("rm -r /run/systemd/system/ekabuild.service.d && systemctl daemon-reload")

    with subtest("the store verifies; the canary is intact"):
        out = machine.succeed(f"{env} nix-store --verify --check-contents 2>&1")
        print(out)
        assert "error" not in out.lower(), out
        canary_intact("end")

    with subtest("CVE-2025-52991: a world-writable build-dir is refused (concern 290)"):
        # Upstream (`checkNotWorldWritable`, nix:src/libstore/unix/build/
        # unix-derivation-builder.cc:228-261) refuses a build root with a
        # world-writable or symlinked ancestor when builds run as other uids.
        # Otherwise another user can swap the daemon's 0700 build directory
        # for a symlink, and the daemon's cleanup follows it.
        machine.succeed("install -d -m 0777 /ekabuild/var/nix/ww")
        # The driver's shell has `set -e`: record a failing nix-build's
        # status with `||`, or the subshell exits before writing it.
        machine.succeed(f"({env} nix-build --no-out-link --option build-dir /ekabuild/var/nix/ww /etc/ekabuild-test/open-build-dir.nix --argstr tag ww > /tmp/ww.out 2>/tmp/ww.log && echo 0 > /tmp/ww.rc || echo $? > /tmp/ww.rc) < /dev/null > /dev/null 2>&1 &")
        machine.wait_until_succeeds("test -s /tmp/ww.rc || test -n \"$(ls /ekabuild/var/nix/ww/nix-*/build/syncPoint 2>/dev/null)\"", timeout=120)
        ww = machine.succeed("ls -d /ekabuild/var/nix/ww/nix-* 2>/dev/null || true").strip()
        if ww:
            # Alice swaps the daemon's build directory for a symlink to the canary.
            machine.succeed(f"su alice -c 'mv {ww} /ekabuild/var/nix/ww/alice-moved && ln -s ${canary} {ww}'")
            machine.succeed("echo go > /ekabuild/var/nix/ww/alice-moved/build/syncPoint")
        machine.wait_until_succeeds("test -s /tmp/ww.rc", timeout=120)
        rc = int(machine.succeed("cat /tmp/ww.rc"))
        wwlog = machine.succeed("cat /tmp/ww.log")
        print(rc, wwlog, machine.succeed("ls -la /ekabuild/var/nix/ww"))
        canary_intact("world-writable build-dir")
        assert rc != 0 and "world-writable" in wwlog, (rc, wwlog)
  '';
}

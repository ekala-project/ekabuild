# M7a WP5 (docs/m7-design.md §2.4): per-build subuids in a VM.
#
# services.ekabuild with `buildUsers = "subuid"` (the NoNewPrivileges-free
# sibling unit maps the range, Decision 36), AppArmor on, and upstream's
# roots daemon (D2). Checks:
# - the daemon keeps NoNewPrivileges and got its namespace from the sibling,
#   then from systemd's fd store after a restart without the sibling;
# - two concurrent builds run as two distinct slot uids from the daemon
#   user's range; a process running as one slot's uid **on the host** (what
#   a namespace escape would yield) cannot signal, ptrace or read
#   /proc/<pid>/environ of the other build, cannot read or write either
#   build directory, the other build's outputs, the store or the state
#   directories; outputs end up owned by the daemon user;
# - a second ekabuildd of the daemon user on another store (concern 239)
#   builds meanwhile in a third slot: the slots are locked per user
#   (`~ekabuild/.local/state/ekabuild/uid-slots`), and the sandbox helper
#   holds its slot's lock;
# - ports of upstream's `user-sandboxing` (tests/nixos/user-sandboxing) and
#   `setuid` (tests/nixos/setuid.nix, sandboxed variants) tests;
# - a `uid-range` build is root over 65536 ids (upstream's `id-test.nix`
#   expectation) and can unshare its own mount namespace (concern 181);
# - `keep-failed` directories belong to the daemon user and are deletable;
# - the GC keeps a path another user's process holds open (runtime roots
#   through `nix store roots-daemon`, concern 36).
#
# Run it with `nix build .#checks.<system>.vm-uid-isolation -L` (needs KVM).
{
  testers,
  nix-cli,
  module,
  bash,
  coreutils,
  util-linux,
  strace,
}:

let
  range = {
    start = 805306368;
    count = 8388608;
  };
  mk = name: script: extra: ''
    derivation ({
      name = "${name}";
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      args = [ "-euc" ${builtins.toJSON script} ];
      PATH = "${coreutils}/bin:${util-linux}/bin";
    } // ${extra})
  '';
  # Waits on a world-writable fifo in its build directory (as upstream's
  # user-sandboxing builders), after leaving a secret, a secret environment
  # variable and an output behind.
  waiting = name: ''
    export SECRET_ENV=env-${name}
    echo secret-${name} > secret; chmod 600 secret
    mkdir -p $out; echo ${name} > $out/f
    chmod 700 .
    if chmod 700 .. 2>/dev/null; then echo "opened .."; exit 1; fi
    mkfifo syncPoint; chmod 777 syncPoint
    cat syncPoint > /dev/null
    test "$(cat $out/f)" = ${name}
  '';
in
testers.runNixOSTest {
  name = "ekabuild-uid-isolation";

  nodes.machine = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [
      nix-cli
      strace
    ];
    virtualisation.memorySize = 2048;
    security.apparmor.enable = true;
    users.users.alice.isNormalUser = true;
    # The broker's startup line (`per-build subuids: … from Sibling(…)`).
    systemd.services.ekabuild.environment.EKABUILD_LOG = "info";

    services.ekabuild = {
      enable = true;
      coexistence = "isolated";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      buildUsers = "subuid";
      subUidRange = range;
      rootsDaemon = {
        enable = true;
        package = nix-cli;
      };
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        sandbox = true;
        sandbox-fallback = false;
        extra-sandbox-paths = [ "/nix/store" ];
        max-jobs = 4;
        system-features = [ "uid-range" ];
        experimental-features = [ "nix-command" ];
      };
    };

    environment.etc = {
      "ekabuild-test/a.nix".text = mk "isolation-a" (waiting "a") "{}";
      "ekabuild-test/b.nix".text = mk "isolation-b" (waiting "b") "{}";
      "ekabuild-test/c.nix".text = mk "isolation-c" (waiting "c") "{}";
      # The identity probe's owner check: the daemon user's store paths
      # show as the overflow id inside, as upstream's with build users.
      "ekabuild-test/plain.nix".text = mk "plain" ''
        echo "uid=$(id -u) gid=$(id -g) store=$(stat -c %u:%g $depFile)" > $out
      '' ''{ depFile = ${mk "dep" ''echo dependency > "$out"'' "{}"}; }'';
      "ekabuild-test/uid-range.nix".text = mk "uid-range" ''
        mkdir -p $out
        id > $out/id
        echo x > $out/f; chown 1:2 $out/f
        mkdir $out/d; chown 65535:65535 $out/d
        while read -r k v; do case $k in CapEff:|CapBnd:) echo "$k $v";; esac; done < /proc/self/status > $out/caps
        unshare -m ${bash}/bin/bash -c 'mount -t tmpfs none /tmp && touch /tmp/x' 2> $out/mount-err \
          && echo mount=yes > $out/mount || echo mount=no > $out/mount
      '' ''{ requiredSystemFeatures = [ "uid-range" ]; }'';
      "ekabuild-test/kept.nix".text = mk "kept" ''
        mkdir -p sub/deep; echo s > sub/deep/f; chmod 700 sub; chmod 400 sub/deep/f
        exit 3
      '' "{}";
      "ekabuild-test/setuid.nix".text = mk "setuid" ''
        mkdir $out; cp ${coreutils}/bin/id $out/id
        chmod 0666 $out/id
        if chmod 4755 $out/id 2>/dev/null; then echo suid=yes; else echo suid=no; fi >> $out/r
        if chmod 2755 $out/id 2>/dev/null; then echo sgid=yes; else echo sgid=no; fi >> $out/r
        chmod 0555 $out/id
      '' "{}";
      "ekabuild-test/rooted.nix".text = mk "rooted" ''
        echo rooted > $out
      '' "{}";
    };
  };

  testScript = ''
    import re

    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command'")
    lo, hi = ${toString range.start}, ${toString (range.start + range.count)}
    machine.wait_for_unit("sockets.target")

    def build(f, extra=""):
        return machine.succeed(f"{env} nix-build --no-out-link {extra} /etc/ekabuild-test/{f}.nix").strip()

    def as_uid(uid, cmd):
        return f"setpriv --reuid={uid} --regid={uid} --clear-groups -- sh -c {repr(cmd)}"

    daemon_uid = int(machine.succeed("id -u ekabuild"))

    with subtest("the sibling maps the range; the daemon keeps NoNewPrivileges"):
        machine.succeed("grep -x 'ekabuild:${toString range.start}:${toString range.count}' /etc/subuid /etc/subgid")
        out = build("plain")
        assert machine.succeed(f"cat {out}").strip() == "uid=1000 gid=100 store=65534:65534"
        machine.succeed("systemctl is-active ekabuild-userns.service")
        pid = machine.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
        machine.succeed(f"grep -x 'NoNewPrivs:\t1' /proc/{pid}/status")
        machine.succeed("journalctl -u ekabuild.service | grep 'per-build subuids' | grep -q Sibling")
        machine.succeed(f"test \"$(stat -c %u {out})\" = {daemon_uid}")

    with subtest("AppArmor loaded the ekabuild profiles"):
        profiles = machine.succeed("cat /sys/kernel/security/apparmor/profiles")
        assert "ekabuildd" in profiles and "ekabuild-sandbox" in profiles, profiles

    with subtest("two concurrent builds: distinct slot uids, no cross access"):
        for n in ["a", "b"]:
            machine.succeed(f"({env} nix-build --no-out-link /etc/ekabuild-test/{n}.nix > /tmp/{n}.out 2>/tmp/{n}.log &)")
        machine.wait_until_succeeds("test $(ls /ekabuild/var/nix/builds/nix-*/build/syncPoint | wc -l) = 2", timeout=120)
        dirs = {}
        for d in machine.succeed("ls -d /ekabuild/var/nix/builds/nix-*").split():
            secret = machine.succeed(f"cat {d}/build/secret").strip()
            dirs[secret.removeprefix("secret-")] = d
        assert sorted(dirs) == ["a", "b"], dirs
        uid = {n: int(machine.succeed(f"stat -c %u {d}/build")) for n, d in dirs.items()}
        print("slot uids", uid)
        assert uid["a"] != uid["b"], uid
        for n, u in uid.items():
            assert lo <= u < hi and u != daemon_uid, (n, u)
        # The builders, seen from the host, run as their slot uid.
        pids = {}
        for n, u in uid.items():
            ps = machine.succeed(f"pgrep -u {u} -x cat").split()
            assert ps, (n, u)
            pids[n] = ps[0]
            machine.succeed(f"grep -q SECRET_ENV=env-{n} /proc/{pids[n]}/environ")
        chroot_out = {
            n: machine.succeed(f"ls -d /ekabuild/store/*-isolation-{n}.drv.chroot/root/ekabuild/store/*-isolation-{n}").strip()
            for n in dirs
        }
        a, b = uid["a"], uid["b"]
        # A process running as slot a's uid on the host (an escaped builder).
        for cmd in [
            f"kill -0 {pids['b']}",
            f"cat /proc/{pids['b']}/environ",
            f"strace -p {pids['b']} -e trace=none -o /dev/null & sleep 1; kill -0 $!",
            f"ls {dirs['b']}/build",
            f"cat {dirs['b']}/build/secret",
            f"touch {dirs['b']}/build/intruder",
            f"echo pwned > {chroot_out['b']}/f",
            f"touch {chroot_out['b']}/intruder",
            # Its own build directory is out of reach from outside, too
            # (upstream's "being able to execute stuff as the build user").
            f"ls {dirs['a']}/build",
            f"echo pwned > {dirs['a']}/build/secret",
            "touch /ekabuild/store/intruder",
            "touch /ekabuild/var/nix/intruder",
            "ls /ekabuild/var/nix/ekabuild",
            "touch /ekabuild/var/log/nix/drvs/intruder",
        ]:
            machine.fail(as_uid(a, cmd))
        # Another local user cannot reach either build directory.
        for d in dirs.values():
            machine.fail(f"su alice -c 'ls {d}/build'")
            machine.fail(f"su alice -c 'touch {d}/build/bar'")
            machine.fail(f"su alice -c 'cat {d}/build/secret'")

    with subtest("a second daemon of the user (another store) takes a third slot"):
        # Concern 239: an ekabuildd of the daemon user on another store
        # (as a `--stdio` store server would be), with the same range and
        # the sibling's namespace, while a and b hold their slots.
        main = machine.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
        exe = machine.succeed(f"readlink /proc/{main}/exe").strip()
        machine.succeed("install -d -o ekabuild -g ekabuild /ekabuild2 /ekabuild2/store /ekabuild2/tmp")
        machine.succeed(
            "systemd-run --unit ekabuild-second --uid=ekabuild --gid=ekabuild "
            "--setenv=NIX_STORE_DIR=/ekabuild2/store --setenv=NIX_STATE_DIR=/ekabuild2/var/nix "
            "--setenv=NIX_LOG_DIR=/ekabuild2/var/log/nix --setenv=NIX_CONF_DIR=/etc/ekabuild "
            "--setenv=EKABUILD_STATE_DIR=/ekabuild2/var/nix/ekabuild --setenv=TMPDIR=/ekabuild2/tmp "
            "--setenv=NIX_USER_CONF_FILES= --setenv=EKABUILD_LOG=info "
            f"{exe} --coexistence isolated --config-profile system --socket-path /ekabuild2/socket"
        )
        machine.wait_until_succeeds("test -S /ekabuild2/socket", timeout=60)
        env2 = ("NIX_STORE_DIR=/ekabuild2/store NIX_STATE_DIR=/ekabuild2/var/nix "
                "NIX_REMOTE=unix:///ekabuild2/socket")
        machine.succeed(f"({env2} nix-build --no-out-link /etc/ekabuild-test/c.nix > /tmp/c.out 2>/tmp/c.log &)")
        machine.wait_until_succeeds("test -p /ekabuild2/var/nix/builds/nix-*/build/syncPoint", timeout=120)
        d2 = machine.succeed("ls -d /ekabuild2/var/nix/builds/nix-*").strip()
        c = int(machine.succeed(f"stat -c %u {d2}/build"))
        print("second daemon's slot uid", c, "first daemon's", uid)
        assert lo <= c < hi and c not in uid.values(), (c, uid)
        print(machine.succeed("journalctl -u ekabuild-second | grep 'per-build subuids'"))
        locks = "/ekabuild/var/nix/ekabuild/.local/state/ekabuild/uid-slots/${toString range.start}-${toString range.count}-${toString range.start}-${toString range.count}"
        print(machine.succeed(f"ls -l {locks}"))
        # Each running build's helper holds its slot's lock (fds of the
        # helpers: `ekabuild-sandbox` processes).
        held = machine.succeed(
            f"for p in $(pgrep -x ekabuild-sandbo); do ls -l /proc/$p/fd; done | grep -o '{locks}/slot-[0-9]*' | sort -u"
        ).split()
        want = sorted(f"{locks}/slot-{u - lo}" for u in [*uid.values(), c])
        assert sorted(held) == want, (held, want)
        machine.succeed(f"echo go > {d2}/build/syncPoint")
        machine.wait_until_succeeds("test -s /tmp/c.out", timeout=120)
        out = machine.succeed("cat /tmp/c.out").strip()
        assert machine.succeed(f"cat {out}/f").strip() == "c"
        machine.succeed("systemctl stop ekabuild-second")

    with subtest("two concurrent builds finish; nothing is left behind"):
        for d in dirs.values():
            machine.succeed(f"echo go > {d}/build/syncPoint")
        for n in dirs:
            machine.wait_until_succeeds(f"test -s /tmp/{n}.out", timeout=120)
            out = machine.succeed(f"cat /tmp/{n}.out").strip()
            assert machine.succeed(f"cat {out}/f").strip() == n
            machine.succeed(f"test -z \"$(find {out} ! -uid {daemon_uid})\"")
        machine.fail("ls -d /ekabuild/store/*.chroot")
        machine.fail("ls -d /ekabuild/var/nix/builds/nix-*")

    with subtest("setuid: builds cannot create setuid or setgid files"):
        out = build("setuid")
        r = machine.succeed(f"cat {out}/r")
        assert "suid=no" in r and "sgid=no" in r, r
        machine.succeed(f"test \"$(stat -c %a {out}/id)\" = 555")

    with subtest("uid-range: root over 65536 ids"):
        out = build("uid-range")
        ids = machine.succeed(f"cat {out}/id").strip()
        print(ids)
        assert ids == "uid=0(root) gid=0(root) groups=0(root)", ids
        # Concern 181: the build's mount namespace belongs to the anchor,
        # not to the builder's user namespace; record whether a builder
        # can still mount in a mount namespace of its own.
        mount = machine.succeed(f"cat {out}/mount {out}/mount-err {out}/caps")
        print("uid-range builder, unshare -m + mount tmpfs:", mount)
        assert mount.startswith("mount=yes"), mount
        machine.succeed(f"test -z \"$(find {out} ! -uid {daemon_uid} -o ! -gid $(id -g ekabuild))\"")

    with subtest("keep-failed directories are the daemon user's and deletable"):
        err = machine.fail(f"{env} nix-build --no-out-link --keep-failed /etc/ekabuild-test/kept.nix 2>&1")
        print(err)
        assert "keeping build directory" in err, err
        m = re.search(r"(/ekabuild/var/nix/builds/nix-[0-9-]+)/build", err)
        assert m is not None, err
        kept = m.group(1)
        machine.succeed(f"test -f {kept}/build/sub/deep/f")
        machine.succeed(f"test -z \"$(find {kept} ! -uid {daemon_uid})\"")
        machine.succeed(f"test \"$(stat -c %a {kept})\" = 755")
        machine.succeed(f"test \"$(stat -c %a {kept}/build)\" = 755")
        machine.succeed(f"setpriv --reuid=ekabuild --regid=ekabuild --clear-groups -- rm -rf {kept}")
        machine.fail(f"test -e {kept}")

    with subtest("runtime roots of other users through the roots daemon"):
        out = build("rooted")
        machine.succeed(f"su alice -c 'exec 3<{out}; sleep 600' >/dev/null 2>&1 &")
        machine.wait_until_succeeds("pgrep -u alice sleep")
        machine.succeed(f"{env} nix-store --gc >&2")
        machine.succeed(f"test -e {out}")
        machine.succeed("pkill -u alice sleep")
        machine.wait_until_fails("pgrep -u alice sleep")
        machine.succeed(f"{env} nix-store --gc >&2")
        machine.fail(f"test -e {out}")

    with subtest("a restart takes the namespace from the fd store"):
        machine.succeed("systemctl stop ekabuild-userns.service")
        machine.succeed("systemctl restart ekabuild.service")
        # (The GC above deleted the earlier output, so this builds again.)
        out = build("plain")
        assert machine.succeed(f"cat {out}").strip() == "uid=1000 gid=100 store=65534:65534"
        machine.succeed("journalctl -u ekabuild.service | grep 'per-build subuids' | tail -n 1 | grep -q Inherited")
  '';
}

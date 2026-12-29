# NixOS VM test of services.ekabuild (nix/module.nix): ekabuildd boots in
# `isolated` mode on a VM-local store, socket-activated on the standard
# daemon socket, as the unprivileged `ekabuild` user, and serves the pinned
# C++ client's `nix-store --add`, `nix path-info` and `nix-store --gc`. The
# store dir is bind-mounted onto itself first, as NixOS mounts /nix/store
# (concern 57). A second machine runs in `owner` mode and keeps the fence
# in systemd's fd store across restarts (concern 56).
{
  testers,
  # nix-upstream.packages.${system}.nix-cli: the client.
  nix-cli,
  # The flake's NixOS module (sets services.ekabuild.package).
  module,
  bash,
  coreutils,
}:

let
  # A build that shows its cgroup, burns some CPU, and waits until the test
  # looked at its cgroup from outside (it runs the host's bash and
  # coreutils from /nix/store, bound by `extra-sandbox-paths`).
  cgroupBuild = name: script: ''
    derivation {
      name = "${name}";
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      args = [ "-euc" ${builtins.toJSON script} ];
      PATH = "${coreutils}/bin";
    }
  '';
in

testers.runNixOSTest {
  name = "ekabuild-module";

  nodes.owner = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    services.ekabuild = {
      enable = true;
      coexistence = "owner";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        experimental-features = [ "nix-command" ];
      };
    };
  };

  nodes.machine = {
    imports = [ module ];

    # ekabuild is the only daemon; the client comes from the pin.
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];

    services.ekabuild = {
      enable = true;
      coexistence = "isolated";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        experimental-features = [ "nix-command" ];
        extra-sandbox-paths = [ "/nix/store" ];
        # `use-cgroups` is on by default in the module.
        build-memory-max = "96M";
        # Root-only (concern 247): loaded with LoadCredential=; the netrc
        # does not exist (an empty one stands in).
        secret-key-files = [ "/etc/ekabuild-test-secrets/key" ];
        netrc-file = "/etc/ekabuild-test-secrets/netrc";
      };
    };
    virtualisation.memorySize = 1536;
    # The test instrumentation panics on any OOM, even a cgroup's
    # (`vm.panic_on_oom = 2`); the build-memory-max subtest causes one.
    boot.kernel.sysctl."vm.panic_on_oom" = 0;

    environment.etc."ekabuild-test/cgroup.nix".text = cgroupBuild "cgroup" ''
      echo "cgroup=$(cat /proc/self/cgroup)" > "$out"
      # A second or more of CPU.
      end=$((SECONDS + 2)); while [ $SECONDS -lt $end ]; do :; done
      touch /build/running
      while [ ! -e /build/go ] && [ $SECONDS -lt 60 ]; do sleep 0.1; done
      echo done >> "$out"
    '';
    environment.etc."ekabuild-test/oom.nix".text = cgroupBuild "oom" ''
      # More than build-memory-max.
      x=$(head -c 300000000 /dev/zero | tr '\0' a)
      printf %s "$x" | wc -c > "$out"
    '';

    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
    };
  };

  testScript = ''
    import json

    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command'")

    def as_alice(cmd):
        return f"su - alice -c {json.dumps(env + ' ' + cmd)}"

    machine.wait_for_unit("sockets.target")
    # A signing key only root can read, made before the daemon starts.
    machine.succeed(
        "mkdir -p -m 0700 /etc/ekabuild-test-secrets && "
        "NIX_CONFIG='experimental-features = nix-command' "
        "nix key generate-secret --key-name ekabuild-test-1 > /etc/ekabuild-test-secrets/key && "
        "chmod 0600 /etc/ekabuild-test-secrets/key")
    machine.succeed("systemctl is-active ekabuild.socket")
    # Socket activation: nothing runs until the first connection.
    machine.fail("systemctl is-active ekabuild.service")
    # As NixOS does with /nix/store (boot.nixStoreMountOpts): the store dir
    # becomes its own mount, so a rename into it from the state dir would
    # be EXDEV. Staging inside the store dir works (concern 57).
    machine.succeed("mount --bind /ekabuild/store /ekabuild/store")

    with subtest("add through the socket as an untrusted user"):
        machine.succeed("echo hello > /tmp/hello && chmod 644 /tmp/hello")
        p = machine.succeed(as_alice("nix-store --add /tmp/hello")).strip()
        assert p.startswith("/ekabuild/store/"), p
        machine.succeed(f"test \"$(cat {p})\" = hello")
        machine.succeed("systemctl is-active ekabuild.service")

    with subtest("the daemon is unprivileged and owns the store"):
        machine.succeed("test \"$(ps -o user= -C ekabuildd | sort -u)\" = ekabuild")
        machine.succeed(f"test \"$(stat -c %U {p})\" = ekabuild")
        machine.succeed("test \"$(stat -c %U:%a /ekabuild/store)\" = ekabuild:1775")
        # Delegate=yes + DelegateSubgroup: the daemon sits in a subgroup.
        machine.succeed("grep -q '/ekabuild.service/supervisor$' /proc/$(pidof ekabuildd)/cgroup")

    with subtest("a build runs in a cgroup of its own"):
        svc = "/sys/fs/cgroup/system.slice/ekabuild.service"
        machine.succeed(f"{env} nix-instantiate /etc/ekabuild-test/cgroup.nix")
        machine.succeed(f"({env} nix build --json --no-link -f /etc/ekabuild-test/cgroup.nix > /tmp/cg.json 2>/tmp/cg.err &)")
        cg = machine.wait_until_succeeds(f"ls -d {svc}/build-*", timeout=60).strip()
        # The helper and the builder are inside, the daemon is not.
        running = machine.wait_until_succeeds(
            "find /ekabuild/var/nix/builds /ekabuild/store -maxdepth 6 -name running | grep .", timeout=60
        ).strip().splitlines()[0]
        procs = machine.succeed(f"cat {cg}/cgroup.procs").split()
        assert len(procs) >= 2, procs
        daemon = machine.succeed("pidof ekabuildd").split()
        assert not set(daemon) & set(procs), (daemon, procs)
        machine.succeed(f"grep -qw memory {svc}/cgroup.subtree_control")
        assert machine.succeed(f"cat {cg}/memory.max").strip() == str(96 << 20)
        machine.succeed(f"touch $(dirname {running})/go")
        machine.wait_until_succeeds("test -s /tmp/cg.json", timeout=60)
        built = json.loads(machine.succeed("cat /tmp/cg.json"))[0]
        print(built)
        # cpu.stat's user_usec and system_usec, in seconds as `nix build
        # --json` prints them. The builder busy-loops for 2 s of wall time;
        # how the guest splits that between user and system varies with host
        # load (one run under load: 0.21 s user, 1.10 s system), so check the
        # total.
        assert "cpuSystem" in built, built
        assert built["cpuUser"] + built["cpuSystem"] >= 0.5, built
        out = built["outputs"]["out"]
        # Signed with the root-only key (LoadCredential=, concern 247).
        sigs = machine.succeed(f"{env} nix path-info --sigs {out}")
        assert "ekabuild-test-1:" in sigs, sigs
        machine.succeed("test -s /run/credentials/ekabuild.service/secret-key-0")
        # The missing netrc: SetCredential='s stand-in.
        machine.succeed("test \"$(cat /run/credentials/ekabuild.service/netrc)\" = '#missing'")
        text = machine.succeed(f"cat {out}")
        # The builder's cgroup namespace is rooted at its own cgroup.
        assert text.splitlines()[0] == "cgroup=0::/", text
        # Torn down: no build cgroup is left.
        machine.wait_until_fails(f"ls -d {svc}/build-*", timeout=30)

    with subtest("build-memory-max kills a build that needs more"):
        err = machine.fail(f"{env} nix-build --no-out-link /etc/ekabuild-test/oom.nix 2>&1")
        print(err)
        assert "builder failed" in err, err
        machine.wait_until_fails(f"ls -d {svc}/build-*", timeout=30)

    with subtest("path-info"):
        info = json.loads(machine.succeed(as_alice(f"nix path-info --json {p}")))
        print(info)
        entry = info[p] if isinstance(info, dict) else info[0]
        assert entry["narSize"] > 0, entry
        assert "narHash" in entry, entry

    with subtest("gc through the socket"):
        kept = machine.succeed(f"echo keep > /tmp/keep && {env} nix-store --add /tmp/keep").strip()
        machine.succeed(f"ln -s {kept} /ekabuild/var/nix/gcroots/keep")
        # An indirect root under /tmp (concern 234): the daemon must see the
        # host's /tmp, or it drops the gcroots/auto link and collects it.
        machine.succeed("echo tmproot > /tmp/tmproot && chmod 644 /tmp/tmproot")
        tq = machine.succeed(as_alice("nix-store --add /tmp/tmproot")).strip()
        machine.succeed(as_alice("mkdir -p /tmp/alice-r"))
        machine.succeed(as_alice(f"nix-store --realise {tq} --add-root /tmp/alice-r/result"))
        machine.succeed(f"{env} nix-store --gc")
        machine.succeed(f"test -e {tq}")
        machine.succeed("ls -l /ekabuild/var/nix/gcroots/auto | grep -q /tmp/alice-r/result")
        machine.fail(f"test -e {p}")
        machine.fail(as_alice(f"nix path-info {p}"))
        machine.succeed(f"test -e {kept}")
        machine.succeed(f"{env} nix path-info {kept}")

    with subtest("state survives a daemon restart"):
        machine.succeed("systemctl restart ekabuild.service")
        machine.succeed(f"{env} nix path-info {kept}")
        # No staging directory is left in the store dir.
        machine.fail("ls -A /ekabuild/store | grep -q '^tmp-'")

    big_lock = "/ekabuild/var/nix/db/big-lock"
    with subtest("owner: the fence is held and kept in the fd store"):
        owner.wait_for_unit("sockets.target")
        owner.succeed("echo owned > /tmp/owned")
        q = owner.succeed(f"{env} nix-store --add /tmp/owned").strip()
        owner.succeed("systemctl is-active ekabuild.service")
        owner.fail(f"flock -n -x {big_lock} true")
        # The fence and (buildUsers = "subuid", the default) the build
        # user namespace.
        owner.succeed("test \"$(systemctl show -P NFileDescriptorStore ekabuild.service)\" = 2")

    with subtest("owner: a restart adopts the stored fence"):
        owner.succeed("systemctl restart ekabuild.service")
        # The new daemon could not take the fence anew (systemd's copy
        # holds it), so serving at all means it adopted the stored fd.
        owner.succeed(f"{env} nix path-info {q}")
        owner.succeed("systemctl is-active ekabuild.service")
        owner.fail(f"flock -n -x {big_lock} true")
        # The fence and (buildUsers = "subuid", the default) the build
        # user namespace.
        owner.succeed("test \"$(systemctl show -P NFileDescriptorStore ekabuild.service)\" = 2")

    def fence_pids():
        # Pids /proc/locks shows for big-lock: the process that took the
        # lock, even after its fd moved through the fd store.
        ino = owner.succeed(f"stat -c %i {big_lock}").strip()
        return {l.split()[4] for l in owner.succeed("cat /proc/locks").splitlines()
                if l.split()[5].endswith(f":{ino}")}

    with subtest("owner: a crash keeps the fence (automatic restart)"):
        before = fence_pids()
        old = owner.succeed("systemctl show -P MainPID ekabuild.service").strip()
        owner.succeed("systemctl kill -s KILL ekabuild.service")
        owner.wait_until_succeeds(
            f"test \"$(systemctl show -P MainPID ekabuild.service)\" != {old} && "
            "test \"$(systemctl show -P MainPID ekabuild.service)\" != 0", timeout=60)
        owner.succeed(f"{env} nix path-info {q}")
        # The same open file description: the lock was never dropped.
        assert fence_pids() == before, (fence_pids(), before)
        owner.fail(f"flock -n -x {big_lock} true")

    with subtest("owner: stopping the daemon releases the fence (concern 222)"):
        owner.succeed("systemctl stop ekabuild.socket ekabuild.service")
        # FileDescriptorStorePreserve=restart: the fd store goes with a stop,
        # so a returning C++ daemon is not blocked (no manual step).
        owner.succeed("test \"$(systemctl show -P NFileDescriptorStore ekabuild.service)\" = 0")
        owner.succeed(f"flock -n -x {big_lock} true")
        owner.succeed("systemctl start ekabuild.socket")
        owner.succeed(f"{env} nix path-info {q}")
        owner.fail(f"flock -n -x {big_lock} true")
  '';
}

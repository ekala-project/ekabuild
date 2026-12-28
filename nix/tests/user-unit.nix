# M7a mode C (docs/m7-design.md §2.3, concern 194): the rootless
# `systemd --user` units of nix/user-unit.nix, booted for real.
#
# A normal user (alice, lingering, with the NixOS default subordinate range)
# installs `ekabuild-user-units` as the unit's header says (symlinks in
# ~/.config/systemd/user, `enable --now ekabuild.socket`) and builds through
# `$XDG_RUNTIME_DIR/ekabuild/socket`. Checks:
# - socket activation of the user service; the daemon has no
#   NoNewPrivileges, ran `newuidmap` itself (`build-userns-spawn`) and
#   keeps the namespace in the user manager's fd store;
# - sandboxed builds run in per-build subuids from alice's /etc/subuid range
#   (two concurrent builds get distinct ones), store inputs show as the
#   overflow id inside, and outputs are handed back to alice;
# - a restart takes the namespace from the fd store (`Inherited`) and builds
#   again;
# - `buildUsers = "single"` (the same units, other nix.conf) builds as alice.
#
# The store is relocated under alice's home (the VM's /nix/store is the
# host's, read-only), with /nix/store as a sandbox path for the builders'
# tools. Run it with `nix build .#checks.<system>.vm-user-unit -L` (KVM).
{
  testers,
  callPackage,
  nix-cli,
  ekabuild,
  bash,
  coreutils,
  util-linux,
}:

let
  home = "/home/alice";
  root = "${home}/ekb";
  storeDir = "${root}/store";
  stateDir = "${root}/var/nix";
  logDir = "${root}/var/log/nix";
  units =
    buildUsers:
    callPackage ../user-unit.nix {
      inherit
        ekabuild
        storeDir
        stateDir
        logDir
        buildUsers
        ;
      extraConfig = ''
        build-users-group =
        sandbox-fallback = false
        extra-sandbox-paths = /nix/store
        substituters =
        max-jobs = 4
        experimental-features = nix-command
      '';
    };
  subuidUnits = units "subuid";
  singleUnits = units "single";
  mk = name: script: ''
    derivation {
      name = "${name}";
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      args = [ "-euc" ${builtins.toJSON script} ];
      PATH = "${coreutils}/bin:${util-linux}/bin";
      depFile = derivation {
        name = "dep";
        system = builtins.currentSystem;
        builder = "${bash}/bin/bash";
        args = [ "-euc" "echo dependency > $out" ];
      };
      salt = builtins.getEnv "SALT";
    }
  '';
  # Who the builder is, inside and (uid_map's second field, read from the
  # builder's own namespace: the parent's view) outside.
  probe = ''
    mkdir $out
    echo "uid=$(id -u) gid=$(id -g) store=$(stat -c %u:%g $depFile)" > $out/id
    read -r inner outer count < /proc/self/uid_map
    echo "$inner $outer $count" > $out/uid_map
    # Concern 237: a builder may mount in a user namespace of its own, as
    # upstream's may (no Landlock filesystem rules by default).
    if unshare -Urm ${bash}/bin/bash -c 'mount -t tmpfs none /tmp' 2> $out/nested-err; then
      echo nested=yes > $out/nested
    else
      echo nested=no > $out/nested
    fi
    # (No `$` + `{`: the script is embedded in a Nix string.)
    if [ -n "$(printenv SLEEP)" ]; then sleep "$(printenv SLEEP)"; fi
  '';
in
testers.runNixOSTest {
  name = "ekabuild-user-unit";

  nodes.machine = {
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    virtualisation.memorySize = 2048;
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    environment.etc = {
      "ekabuild-test/probe.nix".text = mk "probe" probe;
      "ekabuild-test/slow-a.nix".text = mk "slow-a" ("export SLEEP=3\n" + probe);
      "ekabuild-test/slow-b.nix".text = mk "slow-b" ("export SLEEP=3\n" + probe);
    };
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("user@1000.service")

    def alice(cmd):
        return ("runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/1000 "
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
                f"bash -euc {shlex.quote(cmd)}")

    env = ("NIX_REMOTE=unix:///run/user/1000/ekabuild/socket "
           "NIX_STORE_DIR=${storeDir} NIX_STATE_DIR=${stateDir} "
           "NIX_CONFIG='experimental-features = nix-command'")

    def build(f, salt="", extra=""):
        return machine.succeed(alice(f"SALT={salt} {env} nix-build --no-out-link {extra} /etc/ekabuild-test/{f}.nix")).strip()

    def install(units):
        machine.succeed(alice(
            "mkdir -p ~/.config/systemd/user/ekabuild.service.d && "
            f"ln -sfn {units}/share/systemd/user/ekabuild.socket {units}/share/systemd/user/ekabuild.service ~/.config/systemd/user/ && "
            "printf '[Service]\\nEnvironment=EKABUILD_LOG=info\\n' > ~/.config/systemd/user/ekabuild.service.d/log.conf && "
            "systemctl --user daemon-reload && systemctl --user enable --now ekabuild.socket"))

    def journal():
        # (Only ekabuildd logs this line; the user manager's units log to
        # the system journal here.)
        return machine.succeed("journalctl --no-pager -o cat | grep 'per-build subuids' || true")

    alice_uid = int(machine.succeed("id -u alice"))
    sub = machine.succeed("grep '^alice:' /etc/subuid").strip().split(":")
    lo, hi = int(sub[1]), int(sub[1]) + int(sub[2])
    machine.succeed("grep -q '^alice:' /etc/subgid")
    print(f"alice's subordinate uids: [{lo}, {hi})")

    with subtest("install the rootless units as the header says"):
        install("${subuidUnits}")
        machine.succeed(alice("test -S $XDG_RUNTIME_DIR/ekabuild/socket"))
        # Socket activation: nothing runs before the first connection.
        machine.succeed(alice("! systemctl --user is-active ekabuild.service"))

    with subtest("a sandboxed build runs in a per-build subuid"):
        # The C++ client canonicalises NIX_STORE_DIR before it connects, so a
        # relocated store must exist before the socket-activated daemon has
        # created it (with the default /nix/store it always does).
        machine.succeed(alice("mkdir -p ${storeDir}"))
        out = build("probe")
        ident = machine.succeed(f"cat {out}/id").strip()
        assert ident == "uid=1000 gid=100 store=65534:65534", ident
        inner, outer, count = machine.succeed(f"cat {out}/uid_map").split()
        print("builder uid_map:", inner, outer, count)
        nested = machine.succeed(f"cat {out}/nested {out}/nested-err")
        print("builder nested userns + mount:", nested)
        assert "nested=yes" in nested, nested
        assert inner == "1000" and count == "1", (inner, count)
        assert lo <= int(outer) < hi, (outer, lo, hi)
        machine.succeed(f"test -z \"$(find {out} ! -uid {alice_uid})\"")
        pid = machine.succeed(alice("systemctl --user show -p MainPID --value ekabuild.service")).strip()
        machine.succeed(f"test $(stat -c %u /proc/{pid}) = {alice_uid}")
        machine.succeed(f"grep -x 'NoNewPrivs:\t0' /proc/{pid}/status")
        j = journal()
        assert "per-build subuids" in j and "Spawned" in j, j
        # Concern 239: the slot locks are per user, in the home (shared
        # with `--stdio` store servers of other stores).
        assert "slot locks in '/home/alice/.local/state/ekabuild/uid-slots/" in j, j
        machine.succeed(alice("test -f ~/.local/state/ekabuild/uid-slots/*/slot-0"))
        machine.succeed(alice("test -f ~/.config/ekabuild/nix.conf"))
        machine.succeed(alice("grep -qx 'build-uid-broker = subuid' ~/.config/ekabuild/nix.conf"))

    with subtest("two concurrent builds get distinct slots"):
        machine.succeed(alice(f"({env} nix-build --no-out-link /etc/ekabuild-test/slow-a.nix > /tmp/a.out 2>/tmp/a.log &)"))
        machine.succeed(alice(f"({env} nix-build --no-out-link /etc/ekabuild-test/slow-b.nix > /tmp/b.out 2>/tmp/b.log &)"))
        outers = []
        for n in ["a", "b"]:
            machine.wait_until_succeeds(f"test -s /tmp/{n}.out", timeout=120)
            o = machine.succeed(f"cat /tmp/{n}.out").strip()
            outers.append(int(machine.succeed(f"cat {o}/uid_map").split()[1]))
        print("slot uids:", outers)
        assert outers[0] != outers[1] and all(lo <= u < hi for u in outers), outers

    with subtest("a restart takes the namespace from the fd store"):
        machine.succeed(alice("systemctl --user restart ekabuild.service"))
        out = build("probe", salt="restart")
        assert lo <= int(machine.succeed(f"cat {out}/uid_map").split()[1]) < hi
        last = [l for l in journal().splitlines() if "per-build subuids" in l][-1]
        assert "Inherited" in last, last

    with subtest("buildUsers = single: builds run as alice"):
        machine.succeed(alice("systemctl --user stop ekabuild.service ekabuild.socket"))
        # nix.conf is seeded once; a switch of mode is the user's edit.
        machine.succeed(alice("rm ~/.config/ekabuild/nix.conf"))
        install("${singleUnits}")
        out = build("probe", salt="single")
        inner, outer, count = machine.succeed(f"cat {out}/uid_map").split()
        assert (inner, outer, count) == ("1000", str(alice_uid), "1"), (inner, outer, count)
        machine.succeed(f"test -z \"$(find {out} ! -uid {alice_uid})\"")
  '';
}

# Upstream's functional suite against ekabuildd in a NixOS VM, with
# `build-uid-broker = single` and then `subuid` (M7a exit, concern 195).
#
# The Nix build sandbox maps one uid, so `newuidmap` cannot work there and
# the `conformance-ekabuild` check can only run `single` (concern 195). This test reuses
# that check's configured meson tree instead: `tree` is the same derivation
# (nix/conformance.nix `testlog`), stopped before `meson test`, with its
# build directory, variables and functions saved. The VM copies the tree back
# to its sandbox path (/build), and a normal user (uid 1000 as the sandbox's
# build user, with the NixOS default /etc/subuid and /etc/subgid range and
# the setuid `newuidmap`) runs the check phase twice:
#
# - `single`: the shim of the sandboxed check, unchanged;
# - `subuid`: the same shim with `build-uid-broker = subuid` and
#   `build-userns-spawn = true` in every daemon's NIX_CONFIG (each test's
#   ekabuildd runs `newuidmap` itself, as rootless mode C does).
#
# The test fails when `subuid` regresses a test that passed (or was skipped)
# with `single` (conformance-vm-diff.py). Both runs are also compared with
# expectations.toml (`ekabuild-conformance compare`); those reports are
# recorded, not gated, since the VM is not the build sandbox: post-hook
# times out here, and a fresh VM's first run has had flakes (concern 236).
# `$out/<mode>/` holds testlog.json, testlog.txt and report.txt;
# `$out/diff.txt` the per-test differences.
#
#   nix build .#checks.x86_64-linux.vm-conformance-subuid -L   # KVM, ~30 min
{
  lib,
  testers,
  callPackage,
  # nix/conformance.nix's result for the ekabuild backend.
  conformance,
  # `upstream.nix-cli` (for the subuid shim).
  nix-cli,
  ekabuild,
  python3,
  expectations ? ../../conformance/upstream/expectations.toml,
  cores ? 8,
  # Run order (the first run is the gate's baseline).
  modes ? [
    "single"
    "subuid"
  ],
}:

let
  inherit (conformance) testlog;

  subuidShim = callPackage ../../conformance/upstream/shim.nix {
    inherit nix-cli ekabuild;
    daemonConfig = ''
      build-uid-broker = subuid
      build-userns-spawn = true
    '';
  };

  # Bash's own variables, which `declare -p` lists but cannot be restored.
  specials = lib.concatStringsSep "|" [
    "BASH[A-Z_]*"
    "SHELLOPTS"
    "EUID"
    "UID"
    "PPID"
    "FUNCNAME"
    "GROUPS"
    "PIPESTATUS"
    "DIRSTACK"
    "PWD"
    "OLDPWD"
    "SHLVL"
    "RANDOM"
    "SRANDOM"
    "SECONDS"
    "LINENO"
    "HISTCMD"
    "EPOCHREALTIME"
    "EPOCHSECONDS"
    "COMP_WORDBREAKS"
    "_"
  ];

  tree = testlog.overrideAttrs (prev: {
    pname = "${prev.pname}-tree";
    checkPhase = ''
      # What mesonCheckPhase would build first, then everything it needs.
      TERM=dumb ninja -j"$NIX_BUILD_CORES" meson-test-prereq
      mkdir -p $out
      pwd > $out/cwd
      {
        declare -p | grep -vE '^declare -[a-zA-Z-]* (${specials})(=|$)'
        declare -f
      } > $out/env.sh
      cp -a "$NIX_BUILD_TOP" $out/top
    '';
    installPhase = "true";
    # Byte-for-byte the sandbox's tree: no RPATH shrinking, shebang
    # patching or dangling-symlink check (upstream ships one on purpose).
    dontFixup = true;
  });

  run = mode: shim: ''
    # As stdenv's genericBuild: no `set -u` (hooks test unset variables).
    set -o pipefail
    cd "$(cat ${tree}/cwd)"
    # shellcheck disable=SC1091
    source ${tree}/env.sh
    export NIX_BUILD_CORES=${toString cores} NIX_DAEMON_PACKAGE=${shim}
    # The prerequisites were built with the tree.
    ninja() { :; }
    mesonCheckPhase || true
    mkdir -p /results/${mode}
    cp meson-logs/testlog.json meson-logs/testlog.txt /results/${mode}/
  '';

  # The subuid shim really reaches ekabuildd's settings: a daemon started
  # through it logs its broker (each start sets the broker up or fails).
  probeSubuid = ''
    d=$(mktemp -d)
    mkdir -p "$d/etc"
    printf 'build-users-group =\nsandbox = true\n' > "$d/etc/nix.conf"
    NIX_CONF_DIR=$d/etc NIX_STORE_DIR=$d/store NIX_STATE_DIR=$d/state \
      NIX_LOG_DIR=$d/log EKABUILD_STATE_DIR=$d/state/ekabuild \
      NIX_DAEMON_SOCKET_PATH=$d/socket EKABUILD_LOG=info \
      ${subuidShim}/bin/nix-daemon > "$d/log" 2>&1 &
    for _ in $(seq 100); do [ -S "$d/socket" ] && break; sleep 0.1; done
    kill %1
    grep 'per-build subuids' "$d/log"
  '';

  diff = ./conformance-vm-diff.py;
in
testers.runNixOSTest {
  name = "ekabuild-conformance-subuid";
  globalTimeout = 5 * 3600;

  nodes.machine = {
    nix.enable = false;
    virtualisation = {
      inherit cores;
      memorySize = 8192;
      diskSize = 20480;
    };
    users.users.tester = {
      isNormalUser = true;
      uid = 1000;
    };
    environment.systemPackages = [ ekabuild ];
    environment.etc = {
      "conformance/single.sh".text = run "single" testlog.shim;
      "conformance/subuid.sh".text = run "subuid" subuidShim;
      "conformance/probe-subuid.sh".text = probeSubuid;
    };
  };

  testScript = ''
    import json
    from datetime import timedelta

    machine.wait_for_unit("multi-user.target")
    machine.succeed("grep -q '^tester:' /etc/subuid /etc/subgid")
    machine.succeed("install -d -o tester -m 0755 /results")
    print(machine.succeed("runuser -u tester -- bash /etc/conformance/probe-subuid.sh"))

    for mode in ${builtins.toJSON modes}:
        with subtest(f"the suite with build-uid-broker = {mode}"):
            machine.succeed("rm -rf /build && cp -a ${tree}/top /build && chmod -R u+w /build && chown -R tester:users /build")
            status, _ = machine.execute(f"runuser -u tester -- bash /etc/conformance/{mode}.sh > /results/{mode}.log 2>&1", timeout=timedelta(hours=4))
            if status != 0:
                print(machine.succeed(f"tail -n 60 /results/{mode}.log"))
                raise Exception(f"the {mode} run failed ({status})")
            machine.succeed(f"ekabuild-conformance compare /results/{mode}/testlog.json ${expectations} > /results/{mode}/report.txt 2>&1 || true")
            print(machine.succeed(f"tail -n 5 /results/{mode}/testlog.txt; cat /results/{mode}/report.txt"))
            machine.copy_from_machine(f"/results/{mode}", "")
            # The tail of each failing test's output, in the build log.
            for line in (machine.out_dir / mode / "testlog.json").read_text().splitlines():
                t = json.loads(line)
                if t["result"] not in ("OK", "SKIP", "EXPECTEDFAIL"):
                    tail = "\n".join((t.get("stdout") or "").splitlines()[-25:])
                    print(f"--- {mode}: {t['name']}: {t['result']}\n{tail}")

    import subprocess
    out = machine.out_dir
    r = subprocess.run(["${python3.interpreter}", "${diff}", f"{out}/single/testlog.json", f"{out}/subuid/testlog.json"],
                       capture_output=True, text=True)
    (out / "diff.txt").write_text(r.stdout + r.stderr)
    print(r.stdout + r.stderr)
    assert r.returncode == 0, "subuid regresses tests that pass with single"
  '';
}

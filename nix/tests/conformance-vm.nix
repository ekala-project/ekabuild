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
# Each run is gated on expectations.toml (`ekabuild-conformance compare`),
# after one retry: tests that fail unexpectedly are run once more (in a
# fresh copy of the tree), and a test that passes then counts as passing
# and is listed in `flaky.txt` (a fresh VM's first run has had flakes, with
# a cold 9p store and 8 tests at a time; concern 236). The test also fails
# when `subuid` regresses a test that passed (or was skipped) with `single`
# (conformance-vm-diff.py, on the retried logs). `$out/<mode>/` holds
# testlog.json (first run), testlog-retried.json, testlog.txt, report.txt
# (the gate), report-first.txt and flaky.txt; `$out/diff.txt` the per-test
# differences.
#
#   nix build .#checks.x86_64-linux.vm-conformance-subuid -L   # KVM, ~7 min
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
  # Test names (meson selectors: `name`, globs allowed) to run instead of
  # the whole suite, e.g. [ "post-hook" ].
  selectTests ? [ ],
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

  # `run <results dir> [meson selectors...]`.
  run = shim: ''
    # As stdenv's genericBuild: no `set -u` (hooks test unset variables).
    set -o pipefail
    results=$1
    shift
    cd "$(cat ${tree}/cwd)"
    # shellcheck disable=SC1091
    source ${tree}/env.sh
    export NIX_BUILD_CORES=${toString cores} NIX_DAEMON_PACKAGE=${shim}
    # The prerequisites were built with the tree.
    ninja() { :; }
    mesonCheckFlags+=(${lib.escapeShellArgs selectTests} "$@")
    mesonCheckPhase || true
    mkdir -p "$results"
    cp meson-logs/testlog.json meson-logs/testlog.txt "$results"/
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
      "conformance/single.sh".text = run testlog.shim;
      "conformance/subuid.sh".text = run subuidShim;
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

    import re

    def fresh_tree():
        machine.succeed("rm -rf /build && cp -a ${tree}/top /build && chmod -R u+w /build && chown -R tester:users /build")

    def run_suite(mode, results, *selectors):
        fresh_tree()
        args = " ".join(f"'{s}'" for s in selectors)
        status, _ = machine.execute(f"runuser -u tester -- bash /etc/conformance/{mode}.sh {results} {args} > {results}.log 2>&1", timeout=timedelta(hours=4))
        if status != 0:
            print(machine.succeed(f"tail -n 60 {results}.log"))
            raise Exception(f"the {mode} run failed ({status})")

    import subprocess

    def expectations_for(log):
        # A subset run (`tests`) is compared with the expectations of the
        # tests that ran only.
        if not ${if selectTests != [ ] then "True" else "False"}:
            return "${expectations}"
        ran = {split(t["name"]) for t in entries(log)}
        keep, suite = [], None
        for line in open("${expectations}").read().splitlines():
            m = re.match(r'^\[\s*"?([^"\]]+)"?\s*\]', line)
            k = re.match(r'^"?([^"=\s]+)"?\s*=', line)
            if m:
                suite = m.group(1)
            elif k and (suite, k.group(1)) not in ran:
                continue
            keep.append(line)
        path = log.parent / "expectations-subset.toml"
        path.write_text("\n".join(keep) + "\n")
        return str(path)

    def compare(log, report):
        r = subprocess.run(["${ekabuild}/bin/ekabuild-conformance", "compare", str(log), expectations_for(log)],
                           capture_output=True, text=True)
        report.write_text(r.stdout + r.stderr)
        return r.returncode

    def split(name):
        # As ekabuild-conformance: "suite - project:name" or "suite:name".
        if " - " in name:
            suite, rest = name.split(" - ", 1)
            return suite.split("+")[0], rest.split(":")[-1]
        suite, rest = name.split(":", 1)
        return suite, rest

    def entries(path):
        return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]

    out = machine.out_dir
    gate = {}
    for mode in ${builtins.toJSON modes}:
        with subtest(f"the suite with build-uid-broker = {mode}"):
            run_suite(mode, f"/results/{mode}")
            machine.copy_from_machine(f"/results/{mode}", "")
            d = out / mode
            compare(d / "testlog.json", d / "report-first.txt")
            first = (d / "report-first.txt").read_text()
            # Unexpected failures get one more run, in a fresh tree.
            again = set(re.findall(r"^\s+([^:\s]+):(\S+): expected pass, got fail", first, re.M))
            retried = {}
            if again:
                run_suite(mode, f"/results/{mode}-retry",
                          *[x for s in sorted({s for s, _ in again}) for x in ("--suite", s)],
                          *sorted({n for _, n in again}))
                machine.copy_from_machine(f"/results/{mode}-retry", "")
                retried = {split(t["name"]): t for t in entries(out / f"{mode}-retry" / "testlog.json")}
            flaky, lines = [], []
            for t in entries(d / "testlog.json"):
                k = split(t["name"])
                if k in again and k in retried:
                    if retried[k]["result"] == "OK":
                        flaky.append(f"{k[0]}:{k[1]}")
                    t = retried[k]
                lines.append(json.dumps(t))
            (d / "testlog-retried.json").write_text("\n".join(lines) + "\n")
            (d / "flaky.txt").write_text("".join(f"{f}\n" for f in flaky))
            gate[mode] = compare(d / "testlog-retried.json", d / "report.txt")
            print(f"--- {mode}, first run:\n{first}--- retried {len(again)}, flaky: {flaky}\n--- gate:\n{(d / 'report.txt').read_text()}")
            # The tail of each failing test's output, in the build log.
            for t in entries(d / "testlog-retried.json"):
                if t["result"] not in ("OK", "SKIP", "EXPECTEDFAIL"):
                    tail = "\n".join((t.get("stdout") or "").splitlines()[-25:])
                    print(f"--- {mode}: {t['name']}: {t['result']}\n{tail}")

    assert all(rc == 0 for rc in gate.values()), f"unexpected outcomes (after one retry): {gate}"
    if set(gate) >= {"single", "subuid"}:
        r = subprocess.run(["${python3.interpreter}", "${diff}", f"{out}/single/testlog-retried.json", f"{out}/subuid/testlog-retried.json"],
                           capture_output=True, text=True)
        (out / "diff.txt").write_text(r.stdout + r.stderr)
        print(r.stdout + r.stderr)
        assert r.returncode == 0, "subuid regresses tests that pass with single"
  '';
}

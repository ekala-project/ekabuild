# The M3 VM test (docs/m3-design.md §8 item 4): ekabuildd as the system
# daemon (unprivileged, socket-activated, `isolated` on a VM-local store)
# builds derivations through the pinned C++ client with the namespace
# sandbox on (no fallback), then the store verifies.
#
# Run it with `nix build .#checks.<system>.vm-m3-builds -L` (needs KVM).
# The CVE regression drvs (CVE-2024-27297, 2024-38531, 2025-46415/6,
# 2025-52991/2/3, 2026-39860) are in nix/tests/cve.nix (`vm-cve`).
{
  testers,
  nix-cli,
  module,
  bash,
  coreutils,
}:

let
  # Builders run the host's bash and coreutils from /nix/store, which the
  # sandbox binds (`extra-sandbox-paths`): the logical store is elsewhere.
  mk = name: script: extra: ''
    derivation ({
      name = "${name}";
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      args = [ "-euc" ${builtins.toJSON script} ];
      PATH = "${coreutils}/bin";
    } // ${extra})
  '';
in
testers.runNixOSTest {
  name = "ekabuild-m3-builds";

  nodes.machine = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    virtualisation.memorySize = 2048;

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
        sandbox = true;
        # A host without the sandbox must fail the test, not fall back.
        sandbox-fallback = false;
        extra-sandbox-paths = [ "/nix/store" ];
        max-jobs = 2;
        experimental-features = [
          "nix-command"
          "ca-derivations"
        ];
      };
    };

    environment.etc = {
      "ekabuild-test/sandboxed.nix".text = mk "sandboxed" ''
        dep=$(cat $depFile)
        {
          echo "uid=$(id -u)"; echo "gid=$(id -g)"
          echo "map=$(tr -s ' ' < /proc/self/uid_map)"
          echo "host=$(cat /proc/sys/kernel/hostname)"
          echo "pid=$$"
          echo "pwd=$PWD"
          echo "ifaces=$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')"
          echo "dep=$dep"
          touch "$depFile" 2>/dev/null && echo "depwrite=yes" || echo "depwrite=no"
          chmod u+s /build 2>/dev/null && echo "suid=yes" || echo "suid=no"
        } > "$out"
      '' ''{ depFile = ${mk "dep" ''echo dependency > "$out"'' "{}"}; }'';

      "ekabuild-test/fod.nix".text = mk "fod" ''
        echo "ifaces=$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | sort | tr '\n' ' ')" >&2
        echo "fixed output" > "$out"
      '' ''{ outputHashMode = "flat"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" "fixed output\n"; }'';

      "ekabuild-test/failing.nix".text = mk "failing" ''
        echo "about to fail"
        exit 3
      '' "{}";

      "ekabuild-test/nochroot.nix".text = mk "nochroot" ''echo > "$out"'' "{ __noChroot = true; }";
    };
  };

  testScript = ''
    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command ca-derivations'")
    machine.wait_for_unit("sockets.target")

    def build(f):
        return machine.succeed(f"{env} nix-build --no-out-link /etc/ekabuild-test/{f}.nix").strip()

    with subtest("a sandboxed build with a dependency"):
        out = build("sandboxed")
        text = machine.succeed(f"cat {out}")
        print(text)
        f = dict(l.split("=", 1) for l in text.splitlines())
        uid = machine.succeed("id -u ekabuild").strip()
        assert f["uid"] == "1000" and f["gid"] == "100", f
        assert f["map"].split() == ["1000", uid, "1"], f
        assert f["host"] == "localhost", f
        assert f["pid"] == "1", f
        assert f["pwd"] == "/build", f
        assert f["ifaces"].split() == ["lo"], f
        assert f["dep"] == "dependency", f
        assert f["depwrite"] == "no", f
        assert f["suid"] == "no", f
        # The chroot is gone, the output belongs to the daemon user.
        machine.fail("ls -d /ekabuild/store/*.chroot")
        machine.succeed(f"test \"$(stat -c %U {out})\" = ekabuild")

    with subtest("a fixed-output build shares the host network"):
        # The build log reaches the client on stderr (-L is implied).
        logged = machine.succeed(f"{env} nix-build --no-out-link /etc/ekabuild-test/fod.nix 2>&1")
        print(logged)
        out = logged.strip().splitlines()[-1]
        machine.succeed(f"test \"$(cat {out})\" = 'fixed output'")
        ifaces = [l for l in logged.splitlines() if "ifaces=" in l][0].split("=", 1)[1].split()
        assert "lo" in ifaces and len(ifaces) > 1, ifaces

    with subtest("a failing build"):
        err = machine.fail(f"{env} nix-build --no-out-link /etc/ekabuild-test/failing.nix 2>&1")
        print(err)
        assert "builder failed with exit code 3" in err, err
        assert "about to fail" in err, err

    with subtest("__noChroot is refused with sandbox = true"):
        err = machine.fail(f"{env} nix-build --no-out-link /etc/ekabuild-test/nochroot.nix 2>&1")
        assert "'__noChroot' set" in err, err

    with subtest("the store verifies"):
        out = machine.succeed(f"{env} nix-store --verify --check-contents 2>&1")
        print(out)
        assert "error" not in out.lower(), out
        machine.fail("ls -A /ekabuild/store | grep -q '^tmp-'")

    with subtest("the daemon logged the sandbox probe"):
        machine.fail("journalctl -u ekabuild.service | grep -q 'namespace sandbox is NOT available'")
  '';
}

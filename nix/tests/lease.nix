# `vm-lease` (docs/m6-design.md §3, §9.3, M6 WP9): leases between VMs.
#
# - **lender** (ekabuildd, `peer.listen`, `peer.lease.lend`): issues
#   `ekalease2` tickets (`ekabuild lease issue`), signs what it builds
#   with `builder-1`, and trusts the borrower's key for staged inputs
#   (a borrower is never a trusted user there, §3.4).
# - **borrower** (ekabuildd, `max-jobs = 1`): accepts tickets
#   (`ekabuild lease accept --trust trusted`, the lender's key from the
#   ticket) and prefers the lease (`--speed 8`).
# - **stock**: the pin's C++ `nix daemon --stdio --force-untrusted` behind
#   an ekapkgs `ekalease1` lender (`ekabuild-ekalease1-lender`, ekapkgs's
#   `lease grant` protocol), signing with `builder-1`.
#
# 1. issue, accept, a build runs on the lender; usage is counted on both
#    sides;
# 2. drain: the next build is not placed on the lease (it builds at
#    home); revoke ends it on both sides;
# 3. a second lease, revoked by the lender in the middle of a build: the
#    build is lost there and completes at home;
# 4. a lease that expires in the middle of a build (issued for 340 s;
#    the build sleeps 15 min, but only on the lender, told apart by its
#    memory size): the lender ends it at expiry, the build is lost there
#    and completes at home;
# 5. an `ekalease1` ticket: a build runs on the stock lender and its
#    signed output is imported;
# 6. every import is signed; the borrower's store verifies.
{
  lib,
  pkgs,
  testers,
  module,
  nixPin,
  # The ekabuild package, for `ekabuild-ekalease1-lender` on the stock node.
  ekabuild,
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl) rl;
  inherit (rl) utils;

  # The borrower signs its staged inputs; the lender trusts this key.
  # TEST-ONLY snakeoil (`nix key generate-secret --key-name borrower-1`).
  # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
  borrowerSec = "borrower-1:T64WVYCpCcJ3prJnCGNHaMmAe/I/DCycx4SfdsO60n3J+8lswgDFTgMRW8b4xXyHm9k72Ol7Qu1DXT8By/Os/Q==";
  borrowerPub = "borrower-1:yfvJbMIAxU4DEVvG+MV8h5vZO9jpe0LtQ10/AcvzrP0=";

  expr = pkgs.writeText "ekabuild-lease.nix" ''
    { tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: script: derivation {
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
      };
    in {
      quick = mk "lease-quick-''${tag}" "echo built-on $(cat /proc/sys/kernel/hostname 2>/dev/null) > $out";
      slow = mk "lease-slow-''${tag}" "echo start; sleep 30; echo slow > $out";
      # Long only on the lender (2560 MiB of memory against 2048).
      expire = mk "lease-expire-''${tag}" "m=$(awk '/MemTotal/ {print $2}' /proc/meminfo); if [ $m -gt 2300000 ]; then echo on-the-lender; sleep 900; fi; echo expire > $out";
    }
  '';

  socketEnv = "NIX_DAEMON_SOCKET_PATH=${rl.socket}";
in
testers.runNixOSTest {
  name = "ekabuild-lease";

  nodes = {
    lender =
      { config, ... }:
      {
        imports = [
          (rl.ekabuildRelocated {
            extraSettings = {
              secret-key-files = [ "/etc/ekabuild-builder.sec" ];
              extra-platforms = [ "i686-linux" ];
              sandbox = true;
              trusted-public-keys = [ borrowerPub ];
            };
            logFilter = "warn,ekabuildd=info,ekabuild_peer=info";
          })
          (pl.nodeKeyEtc "a")
        ];
        services.ekabuild.peer = {
          listen = [ "0.0.0.0:${toString pl.port}" ];
          openFirewall = true;
          lease.lend = true;
        };
        environment.etc."ekabuild-builder.sec" = {
          text = rl.keys.builderSec;
          mode = "0400";
          user = "ekabuild";
          group = "ekabuild";
        };
        environment.systemPackages = [ config.services.ekabuild.package ];
        # More than the borrower: `expire` tells them apart by it.
        virtualisation.memorySize = 2560;
      };

    borrower =
      { config, ... }:
      {
        imports = [
          (rl.home {
            extraSettings = {
              max-jobs = 1;
              extra-platforms = [ "i686-linux" ];
              sandbox = true;
            };
          })
          (pl.nodeKeyEtc "home")
        ];
        environment.etc."ekabuild-borrower.sec" = {
          text = borrowerSec;
          mode = "0400";
        };
        environment.systemPackages = [
          config.services.ekabuild.package
          nixPin
        ];
        systemd.services.ekabuild.environment.EKABUILD_LOG = lib.mkForce "warn,ekabuild::place=debug,ekabuildd=info,ekabuild_peer=info";
        virtualisation.memorySize = 2048;
      };

    stock =
      { config, ... }:
      {
        imports = [ rl.stockBuilder ];
        virtualisation.additionalPaths = [ utils ];
        networking.firewall.allowedUDPPorts = [ 7470 ];
        systemd.services.ekalease1-lender = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          path = [ nixPin ];
          serviceConfig.ExecStart = lib.escapeShellArgs [
            "${ekabuild}/bin/ekabuild-ekalease1-lender"
            "--bind"
            "0.0.0.0:7470"
            "--addr"
            "${config.networking.primaryIPAddress}:7470"
            "--system"
            "i686-linux"
            "--system"
            "x86_64-linux"
            "--jobs"
            "2"
            "--ticket-file"
            "/run/ekalease1.ticket"
            "--"
            "${nixPin}/bin/nix"
            "--extra-experimental-features"
            "nix-command"
            "daemon"
            "--stdio"
            "--force-untrusted"
          ];
        };
      };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    ENV = "${socketEnv}"

    start_all()
    seed_home(borrower)
    lender.wait_for_unit("ekabuild.service")
    lender.wait_until_succeeds(f"ss -uln | grep -q ':{PORT} '")
    stock.wait_for_unit("ekalease1-lender.service")
    stock.wait_until_succeeds("test -s /run/ekalease1.ticket")

    # The borrower signs busybox, which it stages to the lender: a
    # borrower's inputs need a signature the lender trusts (§3.4).
    borrower.succeed(eka("nix store sign --key-file /etc/ekabuild-borrower.sec ${utils}"))

    def lease(m, *args):
        return must(m, f"{ENV} ekabuild lease {' '.join(args)}").strip()

    def listing(m):
        return json.loads(lease(m, "list", "--json"))

    def find(entries, key, value):
        for e in entries:
            if value in str(e.get(key, "")):
                return e
        raise Exception(f"no {key}={value} in {entries}")

    def issue(duration="1h"):
        t = must(lender, f"{ENV} ekabuild lease issue --for {duration} --jobs 2 --system i686-linux --addr {ip(lender)}:{PORT} 2>/tmp/issue.err").strip()
        err = lender.succeed("cat /tmp/issue.err")
        found = re.search(r"lease (\S+) until", err)
        assert found, err
        lid = found.group(1)
        assert t.startswith("ekalease2"), t
        return t, lid

    def build(attr, tag):
        return must(borrower, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag {tag}")).strip()

    # Validity on the lender is asked of its daemon (`eka`): a root
    # `nix-store --store 'local?root=…'` would take its store directory
    # over (root:nixbld 1775) and lock the daemon out of it.
    def held(m, path, root="${rl.root}"):
        return m.execute(f"test -e {root}{path}")[0] == 0

    results = {}

    with subtest("issue, accept, build on the lease"):
        ticket, lid = issue()
        acc = lease(borrower, "accept", "--trust", "trusted", "--speed", "8", ticket)
        print(acc)
        assert "lease:" in acc and "trust trusted" in acc, acc
        out = build("quick", "one")
        assert held(lender, out), "the build did not run on the lender"
        assert held(borrower, out)
        l = find(listing(lender)["lent"], "id", lid)
        assert l["state"] == "active" and l["usage"]["builds"] >= 1, l
        bl = find(listing(borrower)["borrowed"], "executor", lid)
        assert bl["state"] == "active", bl
        results["lease"] = {"lent": l, "borrowed": bl}

    with subtest("drain: no new builds on the lease; revoke ends it"):
        print(lease(lender, "drain", lid))
        borrower.wait_until_succeeds(f"{ENV} ekabuild lease list --json | grep -q '\"draining\"'", timeout=60)
        out = build("quick", "two")
        assert not held(lender, out), "placed on a draining lease"
        assert held(borrower, out)
        print(lease(lender, "revoke", lid))
        borrower.wait_until_succeeds(f"{ENV} ekabuild lease list --json | grep -q '\"revoked\"'", timeout=60)
        assert find(listing(lender)["lent"], "id", lid)["state"] == "revoked"

    with subtest("a lease revoked mid-build: the build completes at home"):
        ticket, lid2 = issue()
        lease(borrower, "accept", "--trust", "trusted", "--speed", "8", ticket)
        borrower.succeed(f"({EKA} nix-build --no-out-link ${expr} -A slow --argstr tag three > /tmp/slow.out 2> /tmp/slow.err; echo $? > /tmp/slow.rc) >/dev/null 2>&1 &")
        lender.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=180)
        print(lease(lender, "revoke", lid2))
        borrower.wait_until_succeeds("test -s /tmp/slow.rc", timeout=600)
        print(borrower.succeed("tail -20 /tmp/slow.err"))
        assert borrower.succeed("cat /tmp/slow.rc").strip() == "0"
        out = borrower.succeed("cat /tmp/slow.out").strip()
        assert held(borrower, out)
        lender.fail(eka(f"nix-store -q --hash {out}"))

    with subtest("a lease expiring mid-build: the build completes at home"):
        ticket, lid3 = issue("340s")
        lease(borrower, "accept", "--trust", "trusted", "--speed", "8", ticket)
        t0 = time.time()
        borrower.succeed(f"({EKA} nix-build --no-out-link ${expr} -A expire --argstr tag five > /tmp/expire.out 2> /tmp/expire.err; echo $? > /tmp/expire.rc) >/dev/null 2>&1 &")
        try:
            lender.wait_until_succeeds("pgrep -f 'slee[p] 900'", timeout=120)
        except Exception:
            print(borrower.succeed("cat /tmp/expire.err; cat /tmp/expire.rc || true"))
            print(borrower.succeed("journalctl -u ekabuild --no-pager | tail -40"))
            print(lender.succeed("journalctl -u ekabuild --no-pager | tail -40; ps aux | grep -v ']$' | tail -30"))
            raise
        placed = round(time.time() - t0, 1)
        borrower.wait_until_succeeds("test -s /tmp/expire.rc", timeout=900)
        print(borrower.succeed("tail -20 /tmp/expire.err"))
        assert borrower.succeed("cat /tmp/expire.rc").strip() == "0"
        done = round(time.time() - t0, 1)
        out = borrower.succeed("cat /tmp/expire.out").strip()
        assert held(borrower, out)
        assert borrower.succeed(f"cat ${rl.root}{out}").strip() == "expire"
        lender.fail(eka(f"nix-store -q --hash {out}"))
        lender.wait_until_fails("pgrep -f 'slee[p] 900'", timeout=60)
        assert find(listing(lender)["lent"], "id", lid3)["state"] == "expired"
        b3 = find(listing(borrower)["borrowed"], "executor", lid3)
        print(b3)
        assert done < 340 + 300, f"took {done} s"
        results["expiry"] = {"leaseSeconds": 340, "placedAfter": placed, "completedAfter": done,
                             "borrowerState": b3["state"]}

    with subtest("an ekalease1 ticket from an ekapkgs lender"):
        t1 = stock.succeed("cat /run/ekalease1.ticket").strip()
        assert t1.startswith("ekalease1"), t1
        acc = lease(borrower, "accept", "--trust", "trusted", "--speed", "8", "--key", "${rl.keys.builderPub}", t1)
        print(acc)
        assert "ekalease1" in acc, acc
        out = build("quick", "four")
        stock.succeed(f"test -e {out}")
        info = json.loads(borrower.succeed(eka(f"nix path-info --json {out}")))
        print(info)
        assert "builder-1:" in json.dumps(info), info
        results["ekalease1"] = {"ticket": t1[:16] + "…", "output": out}

    with subtest("signed imports only; the borrower's store verifies"):
        i = imports(borrower, 2)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        out = borrower.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        save_results("lease", results)
  '';
}

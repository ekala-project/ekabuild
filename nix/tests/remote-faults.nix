# `vm-remote-faults` (docs/m5-design.md §6 and §8.1 item 4, the peer-loss
# part): ekabuildd orchestrating two stock builders over `ssh://`, and a
# builder lost while it runs a build.
#
# 1. The remote session dies mid-build (its `nix-store --serve` is
#    SIGKILLed): `Lost(Running)`, the job is placed again and the request
#    succeeds.
# 2. The whole builder dies mid-build (`builder1.crash()`, the VM is
#    killed): the ssh keepalives (`ServerAliveInterval=15`,
#    `ServerAliveCountMax=3`) end the session, the job is placed again on
#    builder2, and the request succeeds.
#
# 3. The link to builder1 is dropped mid-stage (iptables `DROP` on home
#    while a 48 MiB home-only input is copied, home's egress shaped to
#    20 Mbit/s): the staging is lost, the job placed again, the request
#    succeeds.
# 4. The link is dropped mid-copy-back (a 48 MiB output, builder1's egress
#    shaped): the copy-back is lost, the job is re-placed or the output
#    copied again, the request succeeds with the whole output.
# 5. Remote GC between probe and build: (a) builder1 collects garbage
#    after home's inventory saw an input there (its sessions, and with
#    them home's pins, killed first); the next build placed by that
#    inventory re-stages it (staging always re-queries), over a pin
#    connection that is re-opened rather than losing the run; (b)
#    `nix-collect-garbage` runs in a loop on builder1 while home stages
#    and builds: home's pins (temp roots) keep the inputs, the request
#    succeeds.
#
# Every import is signed, nothing partial becomes valid at home, and the
# home store verifies. builder1 has `speedFactor = 2`, so placement puts
# the first attempt there.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  slow =
    tag:
    pkgs.writeText "slow-${tag}.nix" ''
      let utils = builtins.storePath ${utils}; in
      derivation {
        name = "slow-${tag}";
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" "echo start-${tag}; sleep 30; mkdir $out; echo ${tag} > $out/host" ];
      }
    '';

  # `consume` reads a home-only input (after a pause, so that a GC on the
  # builder has a window between staging and reading); `bigout` writes
  # a large output.
  expr = pkgs.writeText "ekabuild-remote-faults.nix" ''
    { input ? null, tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: script: env: derivation ({
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
      } // env);
    in {
      consume = mk "consume-''${tag}" "sleep 3; wc -c < $input > $out; sha256sum $input >> $out" {
        input = builtins.storePath input;
      };
      bigout = mk "bigout-''${tag}" "head -c 50331648 /dev/urandom > $out" { };
    }
  '';
in
testers.runNixOSTest {
  name = "ekabuild-remote-faults";

  nodes = {
    builder1 = {
      imports = [ rl.stockBuilder ];
      virtualisation.memorySize = 2048;
    };
    builder2 = {
      imports = [ rl.stockBuilder ];
      virtualisation.memorySize = 2048;
    };
    client = {
      imports = [ (rl.home { extraSettings.max-jobs = 0; }) ];
      environment.systemPackages = [ pkgs.iptables ];
      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 2048;
      services.ekabuild.machines = [
        "ssh://root@builder1 i686-linux ${sshKey} 1 2"
        "ssh://root@builder2 i686-linux ${sshKey} 1 1"
      ];
      services.ekabuild.builderKeys = {
        builder1 = [ rl.keys.builderPub ];
        builder2 = [ rl.keys.builderPub ];
      };
    };
  };

  testScript = ''
    # fmt: off
    ${rl.pythonHelpers}

    start_all()
    seed_home(client)
    wait_for_ssh(client, [builder1, builder2])

    def build_in_background(tag, f):
        client.succeed(f"({EKA} nix-build --no-out-link {f} > /tmp/{tag}.out 2> /tmp/{tag}.err; echo $? > /tmp/{tag}.rc) >/dev/null 2>&1 &")

    def finished(tag):
        client.wait_until_succeeds(f"test -s /tmp/{tag}.rc", timeout=600)
        print(client.succeed(f"cat /tmp/{tag}.err"))
        assert client.succeed(f"cat /tmp/{tag}.rc").strip() == "0"
        return client.succeed(f"cat /tmp/{tag}.out").strip()

    with subtest("the remote session dies mid-build: placed again"):
        build_in_background("a", "${slow "a"}")
        builder1.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=120)
        builder1.succeed("pkill -KILL -f 'nix-stor[e] --serve'")
        out = finished("a")
        on = [b.name for b in (builder1, builder2) if b.execute(f"test -e {out}")[0] == 0]
        print(f"slow-a is on {on}")
        assert on, out

    def ip(m):
        return m.succeed("ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1").strip()

    # Host names resolve to IPv6 too (the test network's /etc/hosts), so
    # every rule is set for both families.
    def ip6(m):
        return m.succeed("ip -6 -o addr show dev eth1 scope global | awk '{print $4}' | cut -d/ -f1 | head -1").strip()

    IPS = {b.name: [("iptables", ip(b)), ("ip6tables", ip6(b))] for b in (builder1, builder2)}
    for t in ("iptables", "ip6tables"):
        client.succeed(f"{t} -N EKACNT", f"{t} -I INPUT 1 -j EKACNT", f"{t} -I OUTPUT 1 -j EKACNT")
    for addrs in IPS.values():
        for t, a in addrs:
            if a:
                client.succeed(f"{t} -A EKACNT -s {a}", f"{t} -A EKACNT -d {a}")

    def link_bytes(b):
        # (bytes from b, bytes to b) since the last reset, both families.
        rx = tx = 0
        for t, a in IPS[b.name]:
            if not a:
                continue
            out = client.succeed(f"{t}-save -c -t filter | grep -- '-A EKACNT' || true")
            for line in out.splitlines():
                parts = line.split()
                n = int(parts[0].strip("[]").split(":")[1])
                if parts[4].split("/")[0] == a:
                    if parts[3] == "-s":
                        rx += n
                    elif parts[3] == "-d":
                        tx += n
        return rx, tx

    def reset_counters():
        client.succeed("iptables -Z EKACNT", "ip6tables -Z EKACNT")

    def drop_link(b, seconds):
        for t, a in IPS[b.name]:
            if a:
                client.succeed(f"{t} -I INPUT 1 -s {a} -j DROP", f"{t} -I OUTPUT 1 -d {a} -j DROP")
        time.sleep(seconds)
        for t, a in IPS[b.name]:
            if a:
                client.succeed(f"{t} -D INPUT -s {a} -j DROP", f"{t} -D OUTPUT -d {a} -j DROP")

    def wait_bytes(direction, at_least, tag, timeout=300):
        # The builder whose link carried `at_least` bytes in `direction`
        # (0: received from it, 1: sent to it).
        for _ in range(timeout * 2):
            for b in (builder1, builder2):
                n = link_bytes(b)[direction]
                if n >= at_least:
                    return b, n
            if client.execute(f"test -s /tmp/{tag}.rc")[0] == 0:
                raise Exception(f"{tag} ended (rc {client.succeed(f'cat /tmp/{tag}.rc').strip()}) before {at_least} bytes, "
                                f"links {[link_bytes(b) for b in (builder1, builder2)]}: {client.succeed(f'cat /tmp/{tag}.err')}")
            time.sleep(0.5)
        raise Exception(f"too few bytes after {timeout} s")

    def build_expr_in_background(tag, args):
        client.succeed(f"({EKA} nix-build --no-out-link ${expr} {args} > /tmp/{tag}.out 2> /tmp/{tag}.err; echo $? > /tmp/{tag}.rc) >/dev/null 2>&1 &")

    def held(b, path):
        return b.execute(f"test -e {path}")[0] == 0

    def add_blob(name, mib):
        client.succeed(f"head -c {mib * 1048576} /dev/urandom > /tmp/{name}")
        return client.succeed(eka(f"nix-store --add /tmp/{name}")).strip()

    results = {}

    with subtest("the link drops mid-stage: placed again, the request succeeds"):
        blob = add_blob("stage-blob", 48)
        client.succeed("tc qdisc add dev eth1 root tbf rate 20mbit burst 256kb latency 400ms")
        reset_counters()
        t0 = time.time()
        build_expr_in_background("stage", f"-A consume --argstr input {blob} --argstr tag stage")
        victim, sent = wait_bytes(1, 12 << 20, "stage")
        drop_link(victim, 75)
        out = finished("stage")
        client.succeed("tc qdisc del dev eth1 root")
        on = [b.name for b in (builder1, builder2) if held(b, out)]
        assert on, out
        assert client.succeed(f"head -1 ${rl.root}{out}").strip() == str(48 << 20)
        results["midStage"] = {"dropped": victim.name, "sentBeforeDrop": sent, "builtOn": on, "seconds": round(time.time() - t0, 1)}
        print(client.succeed("journalctl -u ekabuild --no-pager | grep -iE 'lost|placed again|staging|copying' | tail -15 || true"))

    with subtest("the link drops mid-copy-back: the request succeeds with the whole output"):
        for b in (builder1, builder2):
            b.succeed("tc qdisc add dev eth1 root tbf rate 20mbit burst 256kb latency 400ms")
        drv = client.succeed(eka("nix-instantiate ${expr} -A bigout --argstr tag back")).strip()
        bigout = client.succeed(eka(f"nix-store -q --outputs {drv}")).strip()
        reset_counters()
        t0 = time.time()
        build_expr_in_background("back", "-A bigout --argstr tag back")
        victim, got = wait_bytes(0, 12 << 20, "back")
        assert held(victim, bigout), "copy-back bytes before the output exists"
        drop_link(victim, 75)
        out = finished("back")
        for b in (builder1, builder2):
            b.succeed("tc qdisc del dev eth1 root")
        assert out == bigout, (out, bigout)
        assert client.succeed(f"wc -c < ${rl.root}{out}").strip() == str(48 << 20)
        client.succeed(eka(f"nix-store --verify-path {out}"))
        client.fail("ls -A ${rl.root}/nix/store | grep -q '^tmp-'")
        results["midCopyBack"] = {"dropped": victim.name, "receivedBeforeDrop": got, "seconds": round(time.time() - t0, 1)}
        print(client.succeed("journalctl -u ekabuild --no-pager | grep -iE 'lost|placed again|copy' | tail -15 || true"))

    with subtest("remote GC between probe and build: re-staged"):
        small = add_blob("gc-blob", 1)
        build_expr_in_background("gc1", f"-A consume --argstr input {small} --argstr tag gc1")
        out1 = finished("gc1")
        holder = builder1 if held(builder1, small) else builder2
        # Home pins what it staged (temp roots on its pin connection,
        # until the next `remote-pin-rotate`): end those sessions first,
        # as a remote restart or a rotation would.
        holder.succeed("pkill -f 'nix-stor[e] --serve' || true")
        holder.succeed("nix-collect-garbage >&2")
        assert not held(holder, small), "the input survived the remote GC"
        # Home's inventory still says `holder` has it; staging re-queries.
        build_expr_in_background("gc2", f"-A consume --argstr input {small} --argstr tag gc2")
        out2 = finished("gc2")
        assert client.succeed(f"head -1 ${rl.root}{out2}").strip() == str(1 << 20)
        results["gcAfterProbe"] = {"collectedOn": holder.name,
                                   "rebuiltOn": [b.name for b in (builder1, builder2) if held(b, out2)]}

    with subtest("remote GC in a loop during staging and build: pins hold"):
        blob = add_blob("gc-loop-blob", 8)
        for b in (builder1, builder2):
            b.succeed("(while true; do nix-collect-garbage >/dev/null 2>&1; sleep 0.3; done) >/dev/null 2>&1 & echo $! > /tmp/gc-loop.pid")
        build_expr_in_background("gcloop", f"-A consume --argstr input {blob} --argstr tag gcloop")
        out = finished("gcloop")
        for b in (builder1, builder2):
            b.succeed("kill $(cat /tmp/gc-loop.pid)")
        assert client.succeed(f"head -1 ${rl.root}{out}").strip() == str(8 << 20)
        results["gcLoop"] = {"output": out}
        print(json.dumps(results, indent=1))

    with subtest("the builder dies mid-build: placed again on builder2"):
        build_in_background("b", "${slow "b"}")
        builder1.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=120)
        builder1.crash()
        out = finished("b")
        client.succeed(f"test -e ${rl.root}{out}/host")
        builder2.succeed(f"test -e {out}")
        print(client.succeed(f"cat {STATE}/remote/machines.json"))

    with subtest("signed imports only; the home store verifies"):
        i = imports(client, 7)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0 and i["bySignature"] >= 7, i
        out = client.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        client.fail("ls -A ${rl.root}/nix/store | grep -q '^tmp-'")
  '';
}

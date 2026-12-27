# Upgrade path (docs/m7-design.md §3.2 item 5, M7b WP8): one store and state
# dir, populated and used by successively newer ekabuildd releases, then
# opened by this tree's (HEAD) `services.ekabuild`.
#
# `old` lists earlier builds, oldest first, as `{ name; rev; package; }`
# (built from their commits by conformance/upgrade/run.sh; the default
# chain is M2b `03e87d1` with ekabuild-store schema v1, M3b `917e913` v2,
# M6 `bc81948` v5 plus the lease domain, then HEAD's v7). Each era:
#
# - starts its ekabuildd (as the `ekabuild` user, isolated, on the same
#   /ekabuild store and state) with only the settings that era knew;
# - adds files and trees (`nix-store --add`), roots some, and collects
#   garbage; from M3 on also builds in the namespace sandbox and
#   substitutes from a `file://` cache; from M4 on, GC sends dead paths to
#   the cold tier;
# - records the narHash of every rooted path.
#
# HEAD then must: apply every migration in order (`schema_migrations`:
# ekabuild-db v1, ekabuild-store v1–v7, ekabuild-lease v1); keep every
# rooted path of every era valid with the same narHash (`nix-store
# --verify --check-contents`); keep deleted paths deleted; start the
# inventory journal (v4) and record new paths in it; build, substitute and
# collect garbage; and pass `ekabuild-store-check check` on the stopped
# store.
#
#   conformance/upgrade/run.sh      (builds the old releases, then this)
{
  lib,
  testers,
  module,
  nix-cli,
  sqlite,
  pkgsStatic,
  writeText,
  old,
}:

let
  utils = pkgsStatic.busybox;
  store = "/ekabuild/store";
  state = "/ekabuild/var/nix";
  # A sandboxed build with busybox from the VM's /nix/store
  # (extra-sandbox-paths), as nix/tests/m3-builds.nix.
  buildExpr = writeText "upgrade-build.nix" ''
    { era, n ? "0" }:
    derivation {
      name = "upgrade-build-''${era}-''${n}";
      system = "x86_64-linux";
      builder = "${utils}/bin/sh";
      PATH = "${utils}/bin";
      args = [ "-c" "mkdir -p $out/sub; echo ''${era} ''${n} > $out/era; ln -s era $out/link; i=0; while [ $i -lt 200 ]; do echo $i > $out/sub/f$i; i=$((i+1)); done; head -c 3000000 /dev/zero | tr '\\0' x > $out/big" ];
    }
  '';
  eras = map (o: o.name) old;
in
testers.runNixOSTest {
  name = "ekabuild-upgrade";

  nodes.machine =
    { config, ... }:
    {
      imports = [ module ];
      nix.enable = false;
      virtualisation = {
        memorySize = 2048;
        diskSize = 4096;
        additionalPaths = [ utils ] ++ map (o: o.package) old;
      };
      environment.systemPackages = [
        nix-cli
        sqlite
        config.services.ekabuild.package
      ];
      environment.etc."upgrade/build.nix".source = buildExpr;
      # What every era's ekabuildd reads (only settings all of them know).
      environment.etc."upgrade-old/nix.conf".text = ''
        trusted-users = root
        build-users-group =
        substituters =
        sandbox = true
        extra-sandbox-paths = /nix/store
        experimental-features = nix-command
      '';
      services.ekabuild = {
        enable = true;
        coexistence = "isolated";
        storeDir = store;
        stateDir = state;
        logDir = "/ekabuild/var/log/nix";
        settings = {
          trusted-users = [ "root" ];
          build-users-group = "";
          substituters = [ ];
          sandbox = true;
          sandbox-fallback = false;
          extra-sandbox-paths = [ "/nix/store" ];
          experimental-features = [ "nix-command" ];
        };
      };
      # HEAD starts only when the test says so.
      systemd.sockets.ekabuild.wantedBy = lib.mkForce [ ];
    };

  testScript = ''
    # fmt: off
    import json

    OLD = json.loads(${builtins.toJSON (builtins.toJSON old)})
    STORE, STATE = "${store}", "${state}"
    DB = f"{STATE}/ekabuild/db/ekabuild.sqlite"
    OLD_SOCKET = "/run/ekabuild-old/socket"
    CLIENT = f"NIX_STORE_DIR={STORE} NIX_CONFIG='experimental-features = nix-command'"

    def client(sock):
        return f"{CLIENT} NIX_REMOTE=unix://{sock}"

    def must(cmd, timeout=900):
        rc, out = machine.execute(f"{{ {cmd} ; }} 2>/tmp/must.err", timeout=timeout)
        if rc != 0:
            print(out)
            print(machine.succeed("tail -n 40 /tmp/must.err"))
            raise Exception(f"command failed ({rc}): {cmd}")
        return out

    def migrations():
        out = machine.succeed(f"sqlite3 -readonly {DB} 'select domain, version, name from schema_migrations order by domain, version'")
        return [tuple(l.split("|")) for l in out.split()]

    def start_old(o):
        machine.succeed(
            "systemd-run --unit ekabuild-old --property=User=ekabuild --property=Group=ekabuild "
            "--property=RuntimeDirectory=ekabuild-old "
            f"--setenv=NIX_STORE_DIR={STORE} --setenv=NIX_STATE_DIR={STATE} "
            f"--setenv=EKABUILD_STATE_DIR={STATE}/ekabuild --setenv=NIX_LOG_DIR=/ekabuild/var/log/nix "
            "--setenv=NIX_CONF_DIR=/etc/upgrade-old --setenv=NIX_USER_CONF_FILES= "
            f"{o['package']}/bin/ekabuildd --coexistence isolated --socket-path {OLD_SOCKET}"
        )
        machine.wait_until_succeeds(f"test -S {OLD_SOCKET}", timeout=60)

    def stop_old():
        machine.succeed("systemctl stop ekabuild-old.service")
        machine.wait_until_fails("systemctl is-active ekabuild-old.service")

    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl stop ekabuild.socket ekabuild.service")
    machine.succeed("mkdir -p /var/lib/upgrade/roots /var/lib/upgrade/data")

    rooted = {}      # path -> narHash, every era's rooted paths
    deleted = []     # paths a GC removed
    built_eras = []
    for i, o in enumerate(OLD):
        era = o["name"]
        with subtest(f"era {era} ({o['rev']})"):
            start_old(o)
            c = client(OLD_SOCKET)
            print(machine.succeed(f"{o['package']}/bin/ekabuildd --version"))
            # Files and a tree with a symlink and an executable.
            d = f"/var/lib/upgrade/data/{era}"
            machine.succeed(
                f"mkdir -p {d}/tree/sub && echo {era} > {d}/file && echo tree {era} > {d}/tree/sub/a",
                f"printf '#!/bin/sh\\necho {era}\\n' > {d}/tree/run && chmod +x {d}/tree/run && ln -s sub/a {d}/tree/link",
                f"echo dead {era} > {d}/dead",
            )
            kept = must(f"{c} nix-store --add {d}/file {d}/tree").split()
            must(f"{c} nix-store -r --add-root /var/lib/upgrade/roots/{era}-add {' '.join(kept)} > /dev/null")
            dead = must(f"{c} nix-store --add {d}/dead").strip()
            # Builds and substitution where the era has them.
            if o.get("builds"):
                out = must(f"{c} nix-build --no-out-link /etc/upgrade/build.nix --argstr era {era}").strip()
                must(f"{c} nix-store -r --add-root /var/lib/upgrade/roots/{era}-build {out} > /dev/null")
                kept.append(out)
                # A cache with this era's store dir, the build pushed, the
                # path collected, then substituted back.
                sub = must(f"{c} nix-build --no-out-link /etc/upgrade/build.nix --argstr era {era} --argstr n sub").strip()
                must(f"{c} nix copy --to file:///var/lib/upgrade/cache-{era} {sub}")
                must(f"{c} nix-store --delete {sub}")
                must(f"{c} nix-store -r --option substituters 'file:///var/lib/upgrade/cache-{era}?trusted=1' "
                     f"--add-root /var/lib/upgrade/roots/{era}-sub {sub} > /dev/null")
                kept.append(sub)
                built_eras.append(era)
            must(f"{c} nix-store --gc >&2")
            machine.fail(f"test -e {dead}")
            deleted.append(dead)
            for p in kept:
                rooted[p] = must(f"{c} nix-store -q --hash {p}").strip()
            for p, h in rooted.items():
                assert must(f"{c} nix-store -q --hash {p}").strip() == h, (era, p)
            # (VerifyStore is not in every era: only HEAD's verify counts.)
            print(machine.execute(f"{c} nix-store --verify --check-contents 2>&1")[1])
            stop_old()
            print(era, migrations())

    with subtest("HEAD opens the store: every migration applies"):
        machine.succeed("systemctl start ekabuild.socket")
        c = client("/nix/var/nix/daemon-socket/socket")
        must(f"{c} nix-store -q --hash {next(iter(rooted))} >&2")
        m = migrations()
        print(m)
        doms = {}
        for dom, v, _ in m:
            doms.setdefault(dom, []).append(int(v))
        assert doms["ekabuild-db"] == [1], doms
        assert doms["ekabuild-store"] == list(range(1, 8)), doms
        assert doms["ekabuild-lease"] == [1], doms

    with subtest("HEAD: every era's rooted path is valid with its narHash"):
        for p, h in rooted.items():
            assert must(f"{c} nix-store -q --hash {p}").strip() == h, p
        out = must(f"{c} nix-store --verify --check-contents 2>&1")
        assert "modified" not in out and "error" not in out.lower(), out
        for p in deleted:
            machine.fail(f"{c} nix-store --check-validity {p} 2>/dev/null")
        roots = must(f"{c} nix-store --gc --print-roots")
        for era in [o["name"] for o in OLD]:
            assert f"/var/lib/upgrade/roots/{era}-add" in roots, (era, roots)

    with subtest("HEAD: the inventory journal starts and records new paths"):
        epoch = machine.succeed(f"sqlite3 -readonly {DB} 'select epoch from inventory_meta'").strip()
        assert epoch not in ("", "0"), epoch
        before = int(machine.succeed(f"sqlite3 -readonly {DB} 'select count(*) from inventory_journal'"))
        machine.succeed("echo head > /var/lib/upgrade/data/head")
        new = must(f"{c} nix-store --add /var/lib/upgrade/data/head").strip()
        must(f"{c} nix-store -r --add-root /var/lib/upgrade/roots/head-add {new} > /dev/null")
        after = int(machine.succeed(f"sqlite3 -readonly {DB} 'select count(*) from inventory_journal'"))
        assert after > before, (before, after)
        assert machine.succeed(f"sqlite3 -readonly {DB} \"select valid from inventory_journal where base_name = '{new.split('/')[-1]}'\"").strip() == "1"

    with subtest("HEAD: builds, substitution from an old era's cache, GC with the cold tier"):
        out = must(f"{c} nix-build --no-out-link /etc/upgrade/build.nix --argstr era head").strip()
        must(f"{c} nix-store -r --add-root /var/lib/upgrade/roots/head-build {out} > /dev/null")
        if built_eras:
            era = built_eras[0]
            sub = must(f"{c} nix-build --no-out-link /etc/upgrade/build.nix --argstr era {era} --argstr n sub2 --option substitute false").strip()
            must(f"{c} nix copy --to file:///var/lib/upgrade/cache-head {sub}")
            must(f"{c} nix-store --delete {sub}")
            must(f"{c} nix-store -r --option substituters 'file:///var/lib/upgrade/cache-head?trusted=1' {sub} > /dev/null")
        # An old era's root dropped: its paths go to the cold tier.
        first = OLD[0]["name"]
        machine.succeed(f"rm /var/lib/upgrade/roots/{first}-add*")
        must(f"{c} nix-store --gc >&2")
        cold = int(machine.succeed(f"sqlite3 -readonly {DB} 'select count(*) from cold_paths'"))
        print(f"cold paths: {cold}")
        assert cold >= 1, cold
        out = must(f"{c} nix-store --verify --check-contents 2>&1")
        assert "modified" not in out and "error" not in out.lower(), out

    with subtest("HEAD: ekabuild-store-check on the stopped store"):
        machine.succeed("systemctl stop ekabuild.socket ekabuild.service")
        out = must(f"setpriv --reuid=ekabuild --regid=ekabuild --clear-groups -- "
                   f"ekabuild-store-check check --state {STATE}/ekabuild --store-dir {STORE} 2>&1")
        print(out)
        assert "0 problems" in out, out
  '';
}

# Owner mode on the machine's real /nix/store, takeover from and rollback
# to the C++ nix-daemon, and remote orchestration from an owner store
# (docs/m7-design.md M7b WP8, §3.2 item 3; concern 170). The procedure
# exercised here is the one docs/release-readiness.md gives as the
# dev-machine rollback guide; keep the two in step.
#
# `home` boots as a stock NixOS machine (C++ nix-daemon) from a full disk
# image (`useBootLoader`): its /nix/store is on its ext4 root, not the host
# store over 9p, so ekabuild can own it (`chown -R`, concern 170). The specialisation `ekabuild` is the owner
# configuration (`services.ekabuild.coexistence = "owner"`: nix-daemon's
# units masked, the socket taken over, `store = daemon`), switched to and
# from with `switch-to-configuration test`, as `nixos-rebuild test` would.
#
# 1. C++ era: C++ builds a rooted and an unrooted path.
# 2. Takeover: stop nix-daemon, wait for no `big-lock` holder, `chown -R`
#    the store and state to the daemon user, switch, import every
#    C++-valid path (`nix copy --all` from the read-only local store:
#    ekabuild ingests each and adopts the identical tree in place).
# 3. Owner era: local sandboxed builds; builds orchestrated on `builder`
#    (a stock nix-daemon over ssh, signing; concern 170), imported into
#    /nix/store by signature; the fence keeps `--store local` out; a GC
#    through ekabuild keeps every root (the system, the C++ root) and
#    deletes dead paths, including a C++-era one.
# 4. Rollback: `nix-store --dump-db` through ekabuild, switch back (ekabuild
#    stops, the fence is released, nix-daemon returns), `chown -R root`,
#    `nix-store --load-db`, `nix-store --verify --check-contents`; C++'s
#    `--print-dead` lists no rooted ekabuild path; C++ builds on an
#    ekabuild output without rebuilding it; a C++ GC.
# 5. Forward again: as 2, then `nix-store --verify --check-contents
#    --repair` through ekabuild (paths the C++ GC removed are invalidated),
#    and build again, locally and remotely.
#
# Needs KVM: `nix build .#checks.<system>.vm-owner -L`.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  # A derivation built by whoever serves /nix/store; `system` picks local
  # (x86_64-linux) or the remote builder (i686-linux, home cannot).
  drv =
    {
      name,
      system ? "x86_64-linux",
      dep ? null,
    }:
    pkgs.writeText "${name}.nix" ''
      { salt ? "" }:
      let utils = builtins.storePath ${utils}; in
      derivation {
        name = "${name}";
        system = "${system}";
        builder = "''${utils}/bin/sh";
        PATH = "''${utils}/bin";
        inherit salt;
        ${lib.optionalString (dep != null) "dep = import ${dep} { };"}
        args = [ "-c" "mkdir $out; echo ${name} $salt > $out/name; cat /proc/sys/kernel/hostname > $out/host; ${
          lib.optionalString (dep != null) "cat $dep/name > $out/dep;"
        } head -c 1048576 /dev/zero > $out/blob" ];
      }
    '';
  exprs = rec {
    cppRooted = drv { name = "cpp-rooted"; };
    cppDead = drv { name = "cpp-dead"; };
    ekaLocal = drv { name = "eka-local"; };
    ekaDead = drv { name = "eka-dead"; };
    ekaRemote = drv {
      name = "eka-remote";
      system = "i686-linux";
    };
    # Built by C++ after the rollback, on top of an ekabuild-built path.
    cppOnEka = drv {
      name = "cpp-on-eka";
      dep = ekaLocal;
    };
  };
in
testers.runNixOSTest {
  name = "ekabuild-owner";

  nodes = {
    builder = rl.stockBuilder;

    home =
      { config, lib, ... }:
      {
        imports = [ module ];
        virtualisation = {
          # A full disk image (ext4 root holding /nix/store), as an
          # installed machine: ekabuild can own the store, unlike the host
          # store over 9p.
          useBootLoader = true;
          # The import holds the closure twice (trees and CAS): grow the
          # image's root to diskSize.
          fileSystems."/".autoResize = true;
          memorySize = 2048;
          diskSize = 12288;
          cores = 2;
          additionalPaths = [ utils ];
        };
        boot.growPartition = true;
        nix.settings = {
          substituters = lib.mkForce [ ];
          experimental-features = [ "nix-command" ];
        };
        programs.ssh.knownHosts.builder = {
          hostNames = [ "builder" ];
          publicKey = rl.keys.hostSshPub;
        };
        programs.ssh.extraConfig = "ConnectTimeout 30";
        environment.systemPackages = [ pkgs.jq pkgs.sqlite ];
        users.users.alice.isNormalUser = true;

        # The daemon user exists in both configurations, with a fixed id,
        # so switching never deletes it (its files outlive a rollback).
        users.users.ekabuild = {
          isSystemUser = true;
          uid = 400;
          group = "ekabuild";
          home = "/nix/var/nix/ekabuild";
        };
        users.groups.ekabuild.gid = 400;
        environment.etc = lib.mapAttrs' (
          n: e: lib.nameValuePair "owner-test/${n}.nix" { source = e; }
        ) exprs // {
          "ekabuild-ssh/id_ed25519" = {
            text = rl.keys.clientSsh;
            mode = "0400";
            user = "ekabuild";
            group = "ekabuild";
          };
        };

        specialisation.ekabuild.configuration = {
          services.ekabuild = {
            enable = true;
            coexistence = "owner";
            machines = [ "ssh-ng://root@builder i686-linux ${sshKey} 1 1" ];
            useNixBuildMachines = false;
            builderKeys.builder = [ rl.keys.builderPub ];
            settings = {
              trusted-users = [ "root" ];
              build-users-group = "";
              substituters = lib.mkForce [ ];
              sandbox = true;
              sandbox-fallback = false;
              max-jobs = 2;
              # i686 builds must go to the builder (x86_64 accepts them).
              extra-platforms = [ ];
              experimental-features = [ "nix-command" ];
            };
          };
          systemd.services.ekabuild.environment.EKABUILD_LOG = "info";
        };
      };
  };

  testScript =
    { nodes }:
    let
      toplevel = nodes.home.system.build.toplevel;
    in
    ''
      # fmt: off
      import json
      import shlex
      import time

      SPEC = "${toplevel}/specialisation/ekabuild"

      def rw_store(cmd):
          # NixOS bind-mounts /nix/store read-only (nix.readOnlyStore); a
          # private mount namespace remounts it writable for `cmd` only.
          return "unshare -m sh -c " + shlex.quote("mount -o remount,rw,bind /nix/store && " + cmd)
      BASE = "${toplevel}"

      def must(cmd, timeout=900):
          rc, out = home.execute(f"{{ {cmd} ; }} 2>/tmp/must.err", timeout=timeout)
          if rc != 0:
              print(out)
              print(home.succeed("tail -n 60 /tmp/must.err"))
              raise Exception(f"command failed ({rc}): {cmd}")
          return out

      def build(name, extra="", root=None):
          link = f"-o {root}" if root else "--no-out-link"
          return must(f"nix-build /etc/owner-test/{name}.nix {link} {extra}").strip()

      def big_lock_holders():
          # /proc/locks lines for db/big-lock's inode.
          ino = home.succeed("stat -c %i /nix/var/nix/db/big-lock").strip()
          return [l for l in home.succeed("cat /proc/locks").splitlines() if l.split()[5].endswith(f":{ino}")]

      def takeover():
          # The rollback guide's takeover, step by step.
          home.succeed("systemctl stop nix-daemon.socket nix-daemon.service")
          home.wait_until_fails("pgrep -x nix-daemon", timeout=60)
          assert big_lock_holders() == [], big_lock_holders()
          # `local?read-only=true` opens db.sqlite immutable, ignoring its
          # WAL: checkpoint it first, or the newest C++ paths are missed.
          home.succeed("sqlite3 /nix/var/nix/db/db.sqlite 'pragma wal_checkpoint(TRUNCATE)'")
          home.succeed("test ! -s /nix/var/nix/db/db.sqlite-wal")
          t0 = time.monotonic()
          home.succeed(rw_store("chown -R ekabuild:ekabuild /nix/store"), "chown -R ekabuild:ekabuild /nix/var/nix")
          print(f"chown -R of the store: {time.monotonic() - t0:.1f} s")
          home.succeed(f"{SPEC}/bin/switch-to-configuration test >&2")
          print(home.succeed("systemctl show -p LoadState,ActiveState nix-daemon.socket nix-daemon.service"))
          home.fail("systemctl is-active nix-daemon.socket")
          home.fail("systemctl is-active nix-daemon.service")
          home.wait_for_unit("ekabuild.socket")
          must("nix store ping --store daemon >&2")
          # The fence: ekabuildd holds big-lock exclusively.
          pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
          locks = big_lock_holders()
          assert any(l.split()[4] == pid and "WRITE" in l for l in locks), (pid, locks)
          # Every C++-valid path, imported (ingested, the tree adopted).
          t0 = time.monotonic()
          must("nix copy --extra-experimental-features read-only-local-store --no-check-sigs --all --from 'local?read-only=true' --to daemon", timeout=1800)
          n = len(must("nix path-info --store daemon --all").split())
          cpp = len(must("nix path-info --extra-experimental-features read-only-local-store "
                         "--store 'local?read-only=true' --all").split())
          assert n >= cpp, (n, cpp)
          print(f"import of {n} paths: {time.monotonic() - t0:.1f} s")

      def owner_checks(cpp_root):
          # `store = daemon`: root's nix goes through ekabuild.
          assert "store = daemon" in home.succeed("cat /etc/nix/nix.conf")
          must(f"nix path-info {cpp_root} >&2")
          # The fence keeps the C++ local store out.
          rc, out = home.execute("timeout 10 nix-store --store local --gc --print-dead 2>&1")
          print(out)
          assert rc == 124, (rc, out)
          # (Its LocalStore re-owned the store dir to root:nixbld first;
          # the daemon user is in nixbld, concern 214.)
          print(home.succeed("stat -c '%U:%G %a' /nix/store"))
          home.succeed("id -nG ekabuild | grep -qw nixbld")

      home.start()
      builder.start()
      home.wait_for_unit("multi-user.target")
      builder.wait_for_unit("sshd")
      store_owner = home.succeed("stat -c %U:%G /nix/store").strip()
      # Indirect roots where the unprivileged daemon can read them: links
      # in an unreadable directory (e.g. /root, 0700 homes) are skipped
      # ("cannot read potential root"), so their paths are collected
      # (concern 215).
      home.succeed("mkdir -p -m 0755 /var/lib/owner-roots")

      with subtest("C++ era: rooted and dead C++ paths"):
          cpp_rooted = build("cppRooted", root="/var/lib/owner-roots/cpp-rooted")
          cpp_dead = build("cppDead")
          print(cpp_rooted, cpp_dead)

      with subtest("takeover: chown, switch, import, fence"):
          takeover()
          owner_checks(cpp_rooted)
          home.succeed(f"test \"$(stat -c %U {cpp_rooted})\" = ekabuild")

      with subtest("owner era: local, remote (concern 170) and untrusted builds"):
          eka_local = build("ekaLocal", root="/var/lib/owner-roots/eka-local")
          eka_dead = build("ekaDead")
          eka_remote = build("ekaRemote", root="/var/lib/owner-roots/eka-remote")
          # (Sandboxes name every host `localhost`: placement shows in the
          # builder's store.)
          builder.succeed(f"test -e {eka_remote}")
          builder.fail(f"test -e {eka_local}")
          for p in [eka_local, eka_remote]:
              home.succeed(f"test \"$(stat -c %U {p})\" = ekabuild")
          info = json.loads(must(f"nix path-info --json {eka_remote}"))
          sigs = (info[eka_remote] if isinstance(info, dict) else info[0])["signatures"]
          assert any(s.startswith("builder-1:") for s in sigs), sigs
          # The status file is rewritten every 2 s.
          for _ in range(15):
              imports = json.loads(home.succeed("cat /nix/var/nix/ekabuild/remote/machines.json"))["imports"]
              if imports["bySignature"] >= 1:
                  break
              time.sleep(1)
          print(imports)
          assert imports["unchecked"] == 0 and imports["bySignature"] >= 1, imports
          # An untrusted user builds through the owner daemon too.
          alice_out = must("su alice -c 'nix-build /etc/owner-test/ekaRemote.nix --argstr salt alice --no-out-link'").strip()
          home.succeed(f"test -e {alice_out}/name")

      with subtest("owner era: GC keeps roots, deletes dead paths"):
          sys_before = must("nix-store -qR /run/current-system | wc -l").strip()
          must("nix-store --gc >&2")
          for p in [cpp_rooted, eka_local, eka_remote, "/run/current-system/sw/bin/bash"]:
              home.succeed(f"test -e {p}")
          for p in [cpp_dead, eka_dead, alice_out]:
              home.fail(f"test -e {p}")
          assert must("nix-store -qR /run/current-system | wc -l").strip() == sys_before
          out = must("nix-store --verify --check-contents 2>&1")
          assert "modified" not in out and "error" not in out.lower(), out
          # A restart keeps the fence (fd store, concern 56).
          home.succeed("systemctl restart ekabuild.service")
          must("nix store ping --store daemon >&2")
          owner_checks(cpp_rooted)

      with subtest("rollback: dump, switch back, chown, load-db, verify"):
          must("nix-store --dump-db > /root/ekabuild-validity.dump")
          dumped = int(home.succeed("grep -c '^/nix/store/' /root/ekabuild-validity.dump || true"))
          print(f"dump: {dumped} lines naming paths")
          home.succeed(f"grep -qx {eka_remote} /root/ekabuild-validity.dump")
          # The fence fd outlives the daemon in systemd's fd store
          # (FileDescriptorStorePreserve=yes): stop, then drop it, or
          # big-lock stays held and the C++ daemon waits forever.
          home.succeed("systemctl stop ekabuild.socket ekabuild.service")
          home.succeed("systemctl clean --what=fdstore ekabuild.service")
          assert big_lock_holders() == [], big_lock_holders()
          home.succeed(f"{BASE}/bin/switch-to-configuration test >&2")
          home.fail("systemctl is-active ekabuild.service")
          assert big_lock_holders() == [], big_lock_holders()
          home.succeed(
              rw_store(f"chown -R root:root /nix/store && chown {store_owner} /nix/store && chmod 1775 /nix/store"),
              "chown -R root:root /nix/var/nix",
          )
          home.succeed("nix-store --load-db < /root/ekabuild-validity.dump")
          out = must("nix-store --verify --check-contents 2>&1")
          print(out)
          assert "modified" not in out, out
          home.wait_for_unit("nix-daemon.socket")
          dead = must("nix-store --gc --print-dead 2>/dev/null").split()
          for p in [cpp_rooted, eka_local, eka_remote]:
              assert p not in dead, p
          for p in must("nix-store -qR /run/current-system").split():
              assert p not in dead, p
          # C++ uses the ekabuild-built dependency (valid by load-db, same
          # narHash) without rebuilding it.
          h = home.succeed(f"nix-store -q --hash {eka_local}").strip()
          out = must("nix-build /etc/owner-test/cppOnEka.nix -o /var/lib/owner-roots/cpp-on-eka 2>&1")
          assert "eka-local.drv" not in out, out
          on_eka = home.succeed("readlink -f /var/lib/owner-roots/cpp-on-eka").strip()
          assert home.succeed(f"cat {on_eka}/dep").strip() == "eka-local", on_eka
          assert home.succeed(f"nix-store -q --hash {eka_local}").strip() == h
          # The window: C++ deletes an ekabuild-era path and adds new ones.
          home.succeed("rm /var/lib/owner-roots/eka-remote")
          must("nix-store --gc >&2")
          home.fail(f"test -e {eka_remote}")
          cpp_window = build("cppRooted", extra="--argstr salt window", root="/var/lib/owner-roots/cpp-window")

      with subtest("forward again: takeover, verify --repair, build"):
          takeover()
          out = must("nix-store --verify --check-contents --repair 2>&1")
          print(out)
          assert f"path '{eka_remote}' disappeared" in out, out
          must(f"nix path-info {cpp_window} {on_eka} {eka_local} >&2")
          home.fail(f"nix path-info {eka_remote} 2>/dev/null")
          owner_checks(cpp_rooted)
          again = build("ekaRemote", extra="--argstr salt again")
          builder.succeed(f"test -e {again}")
          local = build("ekaLocal", extra="--argstr salt again")
          home.succeed(f"test -e {local}/blob")
          must("nix-store --gc >&2")
          out = must("nix-store --verify --check-contents 2>&1")
          assert "modified" not in out and "error" not in out.lower(), out
          home.succeed("test -e /run/current-system/sw/bin/bash")
    '';
}

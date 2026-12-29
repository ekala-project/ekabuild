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
# 1. C++ era: C++ builds a rooted and an unrooted path, one rooted from
#    /root (an indirect root the daemon user cannot read, concern 221), and
#    adds a content-addressed path.
# 2. Takeover: stop nix-daemon, wait for no `big-lock` holder, `chown -R`
#    the store and state to the daemon user, import every C++-valid path
#    in place as the daemon user (`ekabuild-store-check import-nix-db`:
#    db.sqlite read-only with its WAL, every tree ingested where it is,
#    metadata kept; concern 210), switch.
# 3. Owner era: local sandboxed builds; builds orchestrated on `builder`
#    (a stock nix-daemon over ssh, signing; concern 170), imported into
#    /nix/store by signature; the fence keeps `--store local` out; a GC
#    through ekabuild keeps every root (the system, the C++ root, links in
#    /root and in alice's 0700 home, resolved by `ekabuild-roots`, which the
#    module runs by default: Decision 37 (a)) and deletes dead paths,
#    including a C++-era one. ekabuild adds content-addressed paths (a
#    `nix-store --add`, a `.drv`). db.sqlite and its WAL stay byte-for-byte
#    as C++ left them for the whole owner era (Decision 12).
# 4. Rollback: `ekabuild-store-check export-validity`, switch back
#    (stopping ekabuild releases the fence, nix-daemon returns), `chown -R
#    root`, `nix-store --load-db` of the paths C++ lacks, `nix store
#    copy-sigs`, `ekabuild rollback --to-nix` (the CA fields of
#    ekabuild-era paths; Decision 37 (b), concern 211), `nix-store --verify
#    --check-contents`; C++'s `--print-dead` lists no rooted ekabuild path;
#    signatures and every CA field survive (`nix store verify
#    --sigs-needed 1` trusts the ekabuild-era CA paths); C++ builds on an
#    ekabuild output without rebuilding it; a C++ GC.
# 5. Forward again: as 2, then `nix-store --verify --check-contents
#    --repair` through ekabuild (paths the C++ GC removed are invalidated),
#    and build again, locally and remotely.
#
# Owner mode runs with the module's default `ownerStoreView = "idmapped"`
# (concern 256): outside the daemon the store shows as root:root, on disk
# (`/run/ekabuild-store-rw`, the daemon's namespace) it is the daemon
# user's; the rollback's switch removes the view before the `chown`.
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
        environment.systemPackages = [
          pkgs.jq
          pkgs.sqlite
          # `ekabuild-store-check` for the takeover import and the rollback
          # export, in both configurations.
          config.services.ekabuild.package
        ];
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
          # Runtime roots and every permanent root come from the default
          # `rootsDaemon` (`ekabuild-roots`, Decision 37 (a), concern 221).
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

      def du(path):
          return int(home.succeed(f"(du -sb {path} 2>/dev/null || echo 0) | cut -f1").split()[0])

      def top_store_opts():
          # Per-mount options of the topmost mount on /nix/store.
          return home.succeed("awk '$5 == \"/nix/store\" { o = $6 } END { print o }' /proc/self/mountinfo").strip()

      def owners(paths, base="/nix/store"):
          names = " ".join(base + "/" + p.split("/")[-1] for p in paths)
          return set(home.succeed(f"stat -c %U:%G {names}").split())

      def view_checks(paths):
          # Concern 256: the idmapped read-only view shows the daemon's
          # files as root's to root and users; on disk (the daemon's
          # writable view) they are the daemon user's.
          opts = top_store_opts().split(",")
          assert "idmapped" in opts and "ro" in opts, opts
          assert owners(paths) == {"root:root"}, owners(paths)
          names = " ".join(paths)
          assert home.succeed(f"su alice -c 'stat -c %U:%G {names}'").split() == ["root:root"] * len(paths)
          assert owners(paths, "/run/ekabuild-store-rw") == {"ekabuild:ekabuild"}, owners(paths, "/run/ekabuild-store-rw")
          pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
          if pid != "0":
              got = home.succeed(f"nsenter -t {pid} -m stat -c %U:%G {names}").split()
              assert got == ["ekabuild:ekabuild"] * len(paths), got
          home.succeed("systemctl is-active ekabuild-store-view.service")
          home.fail("touch /nix/store/.root-write-test")

      def nix_db_digest():
          # Contents of C++'s DB and WAL (Decision 12: ekabuild never writes them).
          return home.succeed("cd /nix/var/nix/db && sha256sum db.sqlite; sha256sum db.sqlite-wal 2>/dev/null || true")

      nix_db_at_takeover = None

      def takeover():
          global nix_db_at_takeover
          # The rollback guide's takeover, step by step.
          home.succeed("systemctl stop nix-daemon.socket nix-daemon.service")
          home.wait_until_fails("pgrep -x nix-daemon", timeout=60)
          assert big_lock_holders() == [], big_lock_holders()
          nix_db_at_takeover = nix_db_digest()
          # No WAL checkpoint: the import reads db.sqlite with its WAL.
          print("WAL: " + home.succeed("stat -c %s /nix/var/nix/db/db.sqlite-wal 2>/dev/null || echo none"))
          t0 = time.monotonic()
          home.succeed(rw_store("chown -R ekabuild:ekabuild /nix/store"), "chown -R --from=root ekabuild:ekabuild /nix/var/nix")
          print(f"chown -R of the store: {time.monotonic() - t0:.1f} s")
          # Every C++-valid path adopted in place, as the daemon user, with
          # the daemon's fence and owner rules (concern 210).
          cas0 = du("/nix/var/nix/ekabuild/cas")
          store_bytes = du("/nix/store")
          t0 = time.monotonic()
          out = must("runuser -u ekabuild -- ekabuild-store-check import-nix-db", timeout=1800)
          dt = time.monotonic() - t0
          print(out)
          cas = du("/nix/var/nix/ekabuild/cas") - cas0
          print(f"import-nix-db: {dt:.1f} s; extra disk {cas / 2**20:.1f} MiB in the CAS "
                f"(store {store_bytes / 2**20:.1f} MiB, {100 * cas / max(store_bytes, 1):.0f}%)")
          assert " 0 failed" in out, out
          home.fail("test -e /nix/var/nix/ekabuild/takeover-import.incomplete")
          # The fence was the tool's only while it ran.
          assert big_lock_holders() == [], big_lock_holders()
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
          # Every C++-valid path is valid through ekabuild.
          n = len(must("nix path-info --store daemon --all").split())
          cpp = len(must("nix path-info --extra-experimental-features read-only-local-store "
                         "--store 'local?read-only=true' --all").split())
          assert n >= cpp, (n, cpp)
          print(f"{n} paths valid through ekabuild, {cpp} in C++'s DB")

      def owner_checks(cpp_root):
          # `store = daemon`: root's nix goes through ekabuild.
          assert "store = daemon" in home.succeed("cat /etc/nix/nix.conf")
          must(f"nix path-info {cpp_root} >&2")
          # The fence keeps the C++ local store out.
          rc, out = home.execute("timeout 10 nix-store --store local --gc --print-dead 2>&1")
          print(out)
          assert rc == 124, (rc, out)
          # (Its LocalStore re-owned the store dir to root:nixbld first;
          # the daemon user is in nixbld, concern 220.)
          print(home.succeed("stat -c '%U:%G %a' /nix/store"))
          home.succeed("id -nG ekabuild | grep -qw nixbld")

      home.start()
      builder.start()
      home.wait_for_unit("multi-user.target")
      builder.wait_for_unit("sshd")
      store_owner = home.succeed("stat -c %U:%G /nix/store").strip()
      home.succeed("mkdir -p -m 0755 /var/lib/owner-roots")
      assert home.succeed("stat -c %a /root").strip() == "700"
      assert home.succeed("stat -c %a /home/alice").strip() == "700"

      with subtest("C++ era: rooted and dead C++ paths"):
          cpp_rooted = build("cppRooted", root="/var/lib/owner-roots/cpp-rooted")
          cpp_dead = build("cppDead")
          # Rooted only by a link in /root (0700): the unprivileged daemon
          # cannot resolve it (concern 221).
          cpp_root_home = build("cppRooted", extra="--argstr salt root-home", root="/root/result")
          # A content-addressed path (`ca` in C++'s DB).
          cpp_ca = must("echo ca > /tmp/ca && nix-store --add /tmp/ca").strip()
          home.succeed(f"ln -s {cpp_ca} /nix/var/nix/gcroots/cpp-ca")
          print(cpp_rooted, cpp_dead, cpp_root_home, cpp_ca)
          ca_field = json.loads(must(f"nix path-info --json {cpp_ca}"))
          ca_field = (ca_field[cpp_ca] if isinstance(ca_field, dict) else ca_field[0])["ca"]
          assert ca_field, ca_field

      with subtest("takeover: chown, switch, import, fence"):
          takeover()
          owner_checks(cpp_rooted)
          view_checks([cpp_rooted])

      with subtest("owner era: local, remote (concern 170) and untrusted builds"):
          eka_local = build("ekaLocal", root="/var/lib/owner-roots/eka-local")
          eka_dead = build("ekaDead")
          eka_remote = build("ekaRemote", root="/var/lib/owner-roots/eka-remote")
          # (Sandboxes name every host `localhost`: placement shows in the
          # builder's store.)
          builder.succeed(f"test -e {eka_remote}")
          builder.fail(f"test -e {eka_local}")
          # New outputs show as root's at once, outside the daemon.
          view_checks([eka_local, eka_remote])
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
          # Rooted by links in 0700 homes, registered through ekabuild.
          alice_rooted = must("su - alice -c 'nix-build /etc/owner-test/ekaLocal.nix --argstr salt alice-root -o /home/alice/result'").strip()
          eka_root_home = build("ekaLocal", extra="--argstr salt root-home", root="/root/result-eka")
          home.fail("runuser -u ekabuild -- test -e /root/result-eka")
          # Content-addressed paths registered by ekabuild: a fixed:r add
          # and a text-hashed .drv, rooted (their CA fields must survive
          # the rollback, Decision 37 (b)).
          eka_ca = must("echo eka-ca > /tmp/eka-ca && nix-store --add /tmp/eka-ca").strip()
          home.succeed(f"ln -s {eka_ca} /nix/var/nix/gcroots/eka-ca")
          must("nix-instantiate /etc/owner-test/ekaLocal.nix --argstr salt ca-drv "
               "--add-root /var/lib/owner-roots/eka-drv >&2")
          eka_drv = home.succeed("readlink /var/lib/owner-roots/eka-drv").strip()
          assert eka_drv.endswith(".drv"), eka_drv
          eka_ca_fields = {}
          for p in [eka_ca, eka_drv]:
              i = json.loads(must(f"nix path-info --json {p}"))
              eka_ca_fields[p] = (i[p] if isinstance(i, dict) else i[0])["ca"]
              assert eka_ca_fields[p], (p, i)
          print(eka_ca_fields)

      with subtest("owner era: GC keeps roots, deletes dead paths"):
          sys_before = must("nix-store -qR /run/current-system | wc -l").strip()
          home.succeed("systemctl is-active ekabuild-roots.socket")
          must("nix-store --gc >&2")
          # Roots in /root and in a 0700 home survive (concern 221).
          for p in [cpp_rooted, eka_local, eka_remote, cpp_root_home, alice_rooted,
                    eka_root_home, "/run/current-system/sw/bin/bash"]:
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

          # Without an answer from the root-run resolver, a deleting GC
          # refuses rather than collect what /root/result protects (fail
          # closed; the unit tests cover the unreadable-root rule itself).
          home.succeed("systemctl stop ekabuild-roots.socket ekabuild-roots.service")
          rc, out = home.execute("nix-store --gc 2>&1")
          print(out)
          assert rc != 0, out
          home.succeed(f"test -e {cpp_root_home}")
          home.succeed("systemctl start ekabuild-roots.socket")
          must("nix-store --gc --print-dead >/dev/null")

      with subtest("rollback: export, switch back, chown, load-db, copy-sigs, verify"):
          t0 = time.monotonic()
          export = "/nix/var/nix/ekabuild/rollback"
          print(must(f"runuser -u ekabuild -- ekabuild-store-check export-validity --to {export}"))
          dumped = int(home.succeed(f"grep -c '^/nix/store/' {export}/validity.dump || true"))
          print(f"dump: {dumped} lines naming paths")
          home.succeed(f"grep -qx {eka_remote} {export}/validity.dump")
          # C++-era paths C++ still has unchanged are not re-registered
          # (--load-db would reset their signatures and CA fields).
          home.fail(f"grep -qx {cpp_ca} {export}/validity.dump")
          # Stopping ekabuild releases the fence (fd store `restart`,
          # concern 222): no manual step.
          home.succeed("systemctl stop ekabuild.socket ekabuild.service")
          assert big_lock_holders() == [], big_lock_holders()
          # The owner era never wrote C++'s DB (Decision 12).
          assert nix_db_digest() == nix_db_at_takeover, (nix_db_digest(), nix_db_at_takeover)
          home.succeed(f"{BASE}/bin/switch-to-configuration test >&2")
          home.fail("systemctl is-active ekabuild.service")
          assert big_lock_holders() == [], big_lock_holders()
          # The switch removed the idmapped view (and the writable one):
          # the store shows its real owner until the chown.
          assert "idmapped" not in top_store_opts().split(","), top_store_opts()
          home.fail("systemctl is-active ekabuild-store-view.service ekabuild-store-rw.service")
          home.fail("mountpoint -q /run/ekabuild-store-rw")
          assert owners([eka_local, cpp_rooted]) == {"ekabuild:ekabuild"}, owners([eka_local, cpp_rooted])
          home.succeed(
              rw_store(f"chown -R root:root /nix/store && chown {store_owner} /nix/store && chmod 1775 /nix/store"),
              "chown -R --from=ekabuild root:root /nix/var/nix",
          )
          assert owners([eka_local, cpp_rooted, eka_ca]) == {"root:root"}, owners([eka_local, cpp_rooted, eka_ca])
          assert home.succeed("stat -c %U:%G /nix/store").strip() == store_owner
          home.fail("find /nix/store -xdev ! -user root -print -quit | grep .")
          home.succeed(f"nix-store --load-db < {export}/validity.dump")
          print(must(f"nix store copy-sigs --all -s file://{export}/cache 2>&1"))
          # --load-db drops the CA fields of ekabuild-era paths: C++ does
          # not trust them without a signature yet.
          home.fail(f"nix store verify --sigs-needed 1 {eka_ca} {eka_drv}")
          # Decision 37 (b): the explicit write-back, ekabuild stopped, the
          # fence held by the command.
          out = must("ekabuild rollback --to-nix")
          print(out)
          assert " 0 CA fields set" not in out, out
          out = must("ekabuild rollback --to-nix")
          assert " 0 CA fields set" in out and "0 rows gained signatures" in out, out
          assert big_lock_holders() == [], big_lock_holders()
          print(f"rollback registration: {time.monotonic() - t0:.1f} s")
          out = must("nix-store --verify --check-contents 2>&1")
          print(out)
          assert "modified" not in out, out
          # Signatures of ekabuild-era paths and C++'s CA field survive
          # (concern 211).
          def path_info(p):
              i = json.loads(must(f"nix path-info --json {p}"))
              return i[p] if isinstance(i, dict) else i[0]
          sigs = path_info(eka_remote)["signatures"]
          assert any(s.startswith("builder-1:") for s in sigs), sigs
          assert path_info(cpp_ca)["ca"] == ca_field, path_info(cpp_ca)
          # ekabuild-era CA fields too (Decision 37 (b)): C++ now trusts
          # those paths by content address.
          for p, ca in eka_ca_fields.items():
              assert path_info(p)["ca"] == ca, (p, path_info(p))
          must(f"nix store verify --sigs-needed 1 {eka_ca} {eka_drv} >&2")
          home.wait_for_unit("nix-daemon.socket")
          dead = must("nix-store --gc --print-dead 2>/dev/null").split()
          for p in [cpp_rooted, eka_local, eka_remote, cpp_root_home, alice_rooted, eka_root_home]:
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
          view_checks([cpp_window, on_eka, eka_local])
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

# Common Nix tooling against an owner-mode store (roadmap §7 open item 5,
# research/privilege-model.md §6.1): does anything assume a root-owned
# /nix/store or C++ Nix's db.sqlite? The findings, per tool, are in
# privilege-model.md §6.1 and docs/release-readiness.md §4.6; keep the
# three in step.
#
# `home` boots as a stock NixOS machine (C++ nix-daemon) from a full disk
# image, as `vm-owner` does, with three binary cache servers: harmonia
# (`services.harmonia`, the pin's 3.x), nix-serve (`services.nix-serve`)
# and harmonia 1.0.2 (nixos-24.11, a daemon client), each signing with
# `cache-1`. The C++ era serves a control; then the takeover of
# docs/release-readiness.md §4.2 (legacy user-owned dirs under
# /nix/var/nix and a Hydra-style root dir must keep their owners), and in
# the owner era, through ekabuildd:
#
# - the caches serve an ekabuild-era path and no longer serve a C++-era
#   path ekabuild collected (harmonia 3.x reads C++'s frozen db.sqlite
#   directly: the known failure, concern 255, asserted so a change shows);
# - programs that check the owner of store files they read: OpenSSH (root
#   and users, so `nix copy` *from* the owner) and logrotate work over the
#   module's default idmapped view (`ownerStoreView = "idmapped"`, concern
#   256: the store shows as root:root to root and users, new paths at once,
#   while the daemon's namespace and `/run/ekabuild-store-rw` show the
#   daemon user); in a mount namespace without the view they fail (the
#   control), sudo works either way;
# - `cachix watch-store`'s trigger: `<path>.lock` removed once the path is
#   valid, for builds, adds and copies (an inotify watcher);
# - `nix copy` to and from `client` (a stock NixOS) over ssh-ng:// and
#   ssh://, both directions (unsigned paths need --no-check-sigs, as in
#   the C++-era control);
# - `nix-store --optimise`, `--verify --check-contents`, `nix why-depends`,
#   `nix path-info --closure-size`, substitution from a signed `file://`
#   cache, `nix profile install` (root, and alice
#   in her 0700 home), a legacy `profiles/per-user/alice` profile, Hydra's
#   regular-file GC roots, `nix-collect-garbage -d`;
# - `nixos-rebuild switch`'s steps (`nix-env -p .../profiles/system --set`,
#   `switch-to-configuration boot`) into the owner configuration, a reboot
#   into it (tmpfiles on the daemon-owned layout, the view mounted again
#   before sysinit.target), and the caches and ssh again.
#
# Needs KVM: `nix build .#checks.<system>.vm-owner-tooling -L`.
{
  lib,
  pkgs,
  testers,
  module,
  # A harmonia that talks to the daemon (1.x links libnixstore), as the
  # workaround for harmonia 3.x.
  harmoniaDaemonClient,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils;

  # TEST-ONLY snakeoil binary cache key (`nix key generate-secret
  # --key-name cache-1`). Never use it anywhere else.
  # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
  cacheSec = "cache-1:5T9j/mVKvwwUSIYmI8HlYp40SnaWMFORrF1FRi4eKnBF7VozPRZbKDjo9oHNtvtRKSW9hs1o4PGYTu/EgdOhpA==";
  cachePub = "cache-1:Re1aMz0WWyg46PaBzbb7USklvYbNaODxmE7vxIHToaQ=";

  # `cachix watch-store`'s trigger (cachix:src/Cachix/Client/WatchStore.hs):
  # a `<path>.lock` (not `.drv.lock`) removed from /nix/store, then the
  # path's info from the store. Logs "valid"/"invalid" per event.
  lockWatch = pkgs.writeShellScript "lock-watch" ''
    ${pkgs.inotify-tools}/bin/inotifywait -m -q -e delete --format %f /nix/store |
      while read -r f; do
        case "$f" in
          *.drv.lock) ;;
          *.lock)
            p=/nix/store/''${f%.lock}
            if /run/current-system/sw/bin/nix-store -q --hash "$p" >/dev/null 2>&1; then
              echo "valid $p"
            else
              echo "invalid $p"
            fi >> /tmp/lock-watch.log ;;
        esac
      done
  '';

  ports = {
    harmonia = 5000;
    nixServe = 5001;
    harmonia1 = 5002;
  };

  # A derivation with an optional dependency; `same` gives several outputs
  # one identical file (for `--optimise`).
  drv = pkgs.writeText "tooling.nix" ''
    { name, salt ? "", dep ? null }:
    let utils = builtins.storePath ${utils}; in
    derivation {
      inherit name salt;
      system = "x86_64-linux";
      builder = "''${utils}/bin/sh";
      PATH = "''${utils}/bin";
      dep = if dep == null then "" else dep;
      args = [ "-c" "mkdir $out; echo $name $salt > $out/name; head -c 65536 /dev/zero > $out/same; if [ -n \"$dep\" ]; then echo $dep/name > $out/ref; fi" ];
    }
  '';

  common =
    { lib, ... }:
    {
      imports = [ rl.sshd ];
      nix.settings = {
        substituters = lib.mkForce [ ];
        experimental-features = [ "nix-command" ];
        trusted-public-keys = [ cachePub ];
      };
      environment.etc."tooling/drv.nix".source = drv;
      environment.etc."tooling-ssh/id_ed25519" = {
        text = rl.keys.clientSsh;
        mode = "0400";
      };
      programs.ssh.knownHosts.tooling = {
        hostNames = [
          "home"
          "client"
        ];
        publicKey = rl.keys.hostSshPub;
      };
      # root's `nix copy` over ssh.
      programs.ssh.extraConfig = ''
        ConnectTimeout 30
        IdentityFile /etc/tooling-ssh/id_ed25519
      '';
      environment.systemPackages = [
        pkgs.jq
        pkgs.curl
      ];
    };
in
testers.runNixOSTest {
  name = "ekabuild-owner-tooling";

  nodes = {
    client =
      { ... }:
      {
        imports = [ common ];
        virtualisation.writableStore = true;
        virtualisation.additionalPaths = [ utils ];
      };

    home =
      { config, lib, ... }:
      {
        imports = [
          module
          common
        ];
        virtualisation = {
          useBootLoader = true;
          fileSystems."/".autoResize = true;
          memorySize = 2048;
          diskSize = 12288;
          cores = 2;
          additionalPaths = [ utils ];
        };
        boot.growPartition = true;
        environment.systemPackages = [ config.services.ekabuild.package ];
        # In the disk image's closure.
        environment.etc."tooling/lock-watch".source = lockWatch;
        users.users.alice = {
          isNormalUser = true;
          extraGroups = [ "wheel" ];
        };
        security.sudo.wheelNeedsPassword = false;
        # (Off in test VMs by default.) It checks its config's owner.
        services.logrotate.enable = true;
        # Hydra's queue runner and evaluator: regular-file roots in a
        # group-writable dir of their own (hydra.nix: 2775 hydra:hydra).
        users.users.hydra = {
          isSystemUser = true;
          group = "hydra";
        };
        users.groups.hydra = { };
        users.users.ekabuild = {
          isSystemUser = true;
          uid = 400;
          group = "ekabuild";
          home = "/nix/var/nix/ekabuild";
        };
        users.groups.ekabuild.gid = 400;
        networking.firewall.allowedTCPPorts = lib.attrValues ports;

        environment.etc."tooling/cache.sec" = {
          text = cacheSec;
          mode = "0400";
        };
        services.harmonia.cache = {
          enable = true;
          signKeyPaths = [ "/etc/tooling/cache.sec" ];
          settings.bind = "[::]:${toString ports.harmonia}";
        };
        services.nix-serve = {
          enable = true;
          port = ports.nixServe;
          secretKeyFile = "/etc/tooling/cache.sec";
        };
        # harmonia 1.x as its own module ran it (a daemon client).
        systemd.services.harmonia1 = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          environment = {
            NIX_REMOTE = "daemon";
            HOME = "/run/harmonia1";
            CONFIG_FILE = pkgs.writeText "harmonia1.toml" ''
              bind = "[::]:${toString ports.harmonia1}"
            '';
            SIGN_KEY_PATHS = "%d/cache-1";
          };
          serviceConfig = {
            ExecStart = "${harmoniaDaemonClient}/bin/harmonia";
            DynamicUser = true;
            RuntimeDirectory = "harmonia1";
            LoadCredential = "cache-1:/etc/tooling/cache.sec";
            Restart = "on-failure";
          };
        };

        specialisation.ekabuild.configuration = {
          services.ekabuild = {
            enable = true;
            coexistence = "owner";
            settings = {
              # As the dev-machine guide: extra-, so services' own
              # nix.settings (Hydra, nix-serve) still apply.
              extra-trusted-users = [ "root" ];
              build-users-group = "";
              substituters = lib.mkForce [ ];
              sandbox = true;
              sandbox-fallback = false;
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

      SPEC = "${toplevel}/specialisation/ekabuild"
      PORTS = {"harmonia": ${toString ports.harmonia}, "nix-serve": ${toString ports.nixServe}, "harmonia1": ${toString ports.harmonia1}}
      results = []

      def rw_store(cmd):
          return "unshare -m sh -c " + shlex.quote("mount -o remount,rw,bind /nix/store && " + cmd)

      def must(m, cmd, timeout=900):
          rc, out = m.execute(f"{{ {cmd} ; }} 2>/tmp/must.err", timeout=timeout)
          if rc != 0:
              print(out)
              print(m.succeed("tail -n 60 /tmp/must.err"))
              raise Exception(f"command failed ({rc}): {cmd}")
          return out

      def build(m, name, salt="", dep=None, root=None, user=None):
          args = f"--argstr name {name} --argstr salt '{salt}'"
          if dep:
              args += f" --arg dep 'builtins.storePath {dep}'"
          link = f"-o {root}" if root else "--no-out-link"
          cmd = f"nix-build /etc/tooling/drv.nix {args} {link}"
          if user:
              cmd = f"su - {user} -c {shlex.quote(cmd)}"
          return must(m, cmd).strip()

      def record(tool, era, ok, detail=""):
          results.append((tool, era, ok, detail))
          print(f"RESULT {tool} [{era}]: {'ok' if ok else 'FAILS'} {detail}")

      def narinfo(server, path):
          h = path.split("/")[-1].split("-")[0]
          rc, out = client.execute(f"curl -sf http://home:{PORTS[server]}/{h}.narinfo")
          return out if rc == 0 else None

      def fetch(server, path):
          # A substitution from the cache, signature checked (cache-1).
          rc, out = client.execute(f"nix copy --from http://home:{PORTS[server]} {path} 2>&1")
          return rc == 0, out

      def caches_serve(era, path, servers=("harmonia", "nix-serve", "harmonia1")):
          ok = {}
          for s in servers:
              ni = narinfo(s, path)
              got, out = fetch(s, path) if ni else (False, "no narinfo")
              signed = ni is not None and "Sig: cache-1:" in ni
              ok[s] = got and signed
              if got:
                  client.succeed(f"nix-store --verify-path {path}")
                  client.succeed(f"nix-store --delete {path} >&2")
              record(s, era, ok[s], f"{path}: narinfo={'yes' if ni else 'no'} signed={signed} fetched={got} {out.strip()[-200:] if not got else ""}")
          return ok

      def strict_owner_tools(era, without_view=False):
          # Programs that refuse files in /nix/store not owned by root:
          # OpenSSH (an `Include`d config file; NixOS includes systemd's
          # ssh-proxy config from the store), logrotate (its config); sudo
          # (plugin owner checks) as a control that passes. `without_view`:
          # in a mount namespace where the idmapped view is unmounted, so
          # the store shows its real owner (the daemon user).
          def run(cmd):
              if without_view:
                  cmd = "unshare -m sh -c " + shlex.quote("umount -l /nix/store && " + cmd)
              return home.execute(cmd + " </dev/null 2>&1")
          res = {}
          rc, out = run("ssh -o BatchMode=yes root@client true")
          res["ssh (root)"] = (rc == 0, out.replace("\r", "").strip()[-200:])
          # A user's ssh reads the same system config (`-G`: parse only).
          rc, out = run("su - alice -c 'ssh -G client >/dev/null'")
          res["ssh (user)"] = (rc == 0, out.strip()[-200:])
          rc, out = run("su - alice -c 'sudo -n true'")
          res["sudo"] = (rc == 0, out.strip()[-200:])
          if without_view:
              # The unit's own command line, in the namespace.
              cmd = home.succeed("systemctl show -P ExecStart logrotate.service | sed -n 's/.*argv\\[\\]=\\([^;]*\\);.*/\\1/p'").strip()
              rc, out = run(cmd)
          else:
              rc, _ = home.execute("systemctl start logrotate.service")
              out = home.succeed("journalctl -b -u logrotate.service --no-pager | tail -n 3")
          res["logrotate"] = (rc == 0, out.strip()[-200:])
          for k, (ok, d) in res.items():
              record(k + (" (no view)" if without_view else ""), era, ok, d)
          return {k: ok for k, (ok, _) in res.items()}

      def top_store_opts():
          # Per-mount options of the topmost mount on /nix/store.
          return home.succeed("awk '$5 == \"/nix/store\" { o = $6 } END { print o }' /proc/self/mountinfo").strip()

      def owners(paths, base="/nix/store"):
          names = " ".join(base + "/" + p.split("/")[-1] for p in paths)
          return home.succeed(f"stat -c %U:%G {names}").split()

      def view_checks(paths):
          # Concern 256: the read-only idmapped view shows the daemon's
          # files as root's, to root and to users; on disk (the daemon's
          # writable view, and its namespace) they are the daemon user's.
          opts = top_store_opts().split(",")
          assert "idmapped" in opts and "ro" in opts, opts
          home.succeed("systemctl is-active ekabuild-store-view.service")
          n = len(paths)
          assert owners(paths) == ["root:root"] * n, owners(paths)
          names = " ".join(paths)
          assert home.succeed(f"su - alice -c 'stat -c %U:%G {names}'").split() == ["root:root"] * n
          assert owners(paths, "/run/ekabuild-store-rw") == ["ekabuild:ekabuild"] * n, owners(paths, "/run/ekabuild-store-rw")
          pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
          if pid != "0":
              got = home.succeed(f"nsenter -t {pid} -m stat -c %U:%G {names}").split()
              assert got == ["ekabuild:ekabuild"] * n, got
          home.fail("touch /nix/store/.root-write-test")

      def big_lock_holders():
          ino = home.succeed("stat -c %i /nix/var/nix/db/big-lock").strip()
          return [l for l in home.succeed("cat /proc/locks").splitlines() if l.split()[5].endswith(f":{ino}")]

      def owner_up():
          home.wait_for_unit("ekabuild.socket")
          must(home, "nix store ping --store daemon >&2")
          home.fail("systemctl is-active nix-daemon.socket")
          pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
          if pid == "0":
              must(home, "nix path-info /run/current-system >/dev/null")
              pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
          assert any(l.split()[4] == pid and "WRITE" in l for l in big_lock_holders()), big_lock_holders()

      start_all()
      home.wait_for_unit("multi-user.target")
      client.wait_for_unit("sshd")
      for s in ["harmonia.socket", "nix-serve.service", "harmonia1.service"]:
          home.wait_for_unit(s)
      for p in PORTS.values():
          home.wait_for_open_port(p)
      store_owner = home.succeed("stat -c %U:%G /nix/store").strip()
      home.succeed("systemd-run --unit lock-watch /etc/tooling/lock-watch")

      def watched(path):
          # The watcher saw `path`'s lock go after the path became valid.
          home.wait_until_succeeds(f"grep -qx 'valid {path}' /tmp/lock-watch.log", timeout=30)

      with subtest("C++ era: the caches serve the store (control)"):
          cpp_rooted = build(home, "cpp-rooted", root="/var/lib/cpp-rooted")
          cpp_dead = build(home, "cpp-dead")
          ok = caches_serve("C++", cpp_rooted)
          assert all(ok.values()), ok
          watched(cpp_rooted)
          cpp_added = must(home, "echo cpp-added > /tmp/cpp-added && nix-store --add /tmp/cpp-added").strip()
          watched(cpp_added)
          # Control for the owner era: an unsigned path pushed without
          # --no-check-sigs is refused by the C++ daemon too.
          c0 = build(client, "client-0")
          rc, out = client.execute(f"nix copy --to ssh-ng://root@home {c0} 2>&1")
          assert rc != 0 and "lacks a signature by a trusted key" in out, (rc, out)
          # Legacy layout (Nix < 2.14 and NixOS's own modules): per-user
          # dirs owned by their user, Hydra's root dir.
          home.succeed(
              "install -d -o alice -m 0755 /nix/var/nix/profiles/per-user/alice /nix/var/nix/gcroots/per-user/alice",
              "install -d -o hydra -g hydra -m 2775 /nix/var/nix/gcroots/hydra",
          )
          assert all(strict_owner_tools("C++").values())
          legacy_before = home.succeed("stat -c '%n %U:%G %a' /nix/var/nix/profiles/per-user/alice /nix/var/nix/gcroots/per-user/alice /nix/var/nix/gcroots/hydra")

      with subtest("takeover (docs/release-readiness.md §4.2)"):
          # Long-lived daemon clients (nix-serve's and harmonia 1.x's
          # workers keep their connections) keep C++ workers alive after
          # nix-daemon.service stops (KillMode=process): stop them first.
          home.succeed("systemctl stop nix-daemon.socket nix-daemon.service")
          rc, _ = home.execute("timeout 20 sh -c 'while pgrep -x nix-daemon >/dev/null; do sleep 1; done'")
          lingering = home.succeed("pgrep -x nix-daemon | wc -l").strip()
          print(f"C++ workers still running 20 s after the stop: {lingering}")
          assert rc != 0 and int(lingering) > 0, "expected lingering workers of nix-serve/harmonia1"
          record("takeover with daemon clients running", "takeover", False,
                 f"{lingering} nix-daemon workers outlive the stop while nix-serve/harmonia1 stay connected")
          home.succeed("systemctl stop nix-serve.service harmonia1.service")
          home.wait_until_fails("pgrep -x nix-daemon", timeout=60)
          # The guide's chown: root-owned entries only, so user-owned dirs
          # under the state dir keep their owners.
          home.succeed(
              rw_store("chown -R ekabuild:ekabuild /nix/store"),
              "chown -R --from=root ekabuild:ekabuild /nix/var/nix",
          )
          out = must(home, "runuser -u ekabuild -- ekabuild-store-check import-nix-db", timeout=1800)
          assert " 0 failed" in out, out
          home.succeed(f"{SPEC}/bin/switch-to-configuration test >&2")
          owner_up()
          # The switch mounted the root-owned view (before the daemon's
          # namespace was made).
          view_checks([cpp_rooted, cpp_added])
          print(home.succeed("findmnt -o TARGET,SOURCE,PROPAGATION,VFS-OPTIONS -T /nix/store; findmnt -o TARGET,PROPAGATION,VFS-OPTIONS /run/ekabuild-store-rw; stat -c '%n %U:%G %a' /nix/store /run/ekabuild-store-rw"))
          print(home.succeed("journalctl -b -u ekabuild-store-view.service --no-pager"))
          home.succeed("systemctl start nix-serve.service harmonia1.service")
          legacy_after = home.succeed("stat -c '%n %U:%G %a' /nix/var/nix/profiles/per-user/alice /nix/var/nix/gcroots/per-user/alice /nix/var/nix/gcroots/hydra")
          assert legacy_after == legacy_before, (legacy_before, legacy_after)
          print(home.succeed("stat -c '%n %U:%G %a' /nix/store /nix/var/nix /nix/var/nix/db /nix/var/nix/db/db.sqlite /nix/var/nix/profiles /nix/var/nix/gcroots /nix/var/nix/gcroots/auto"))

      with subtest("owner era: building, profiles, roots"):
          eka = build(home, "eka", root="/var/lib/eka")
          eka_top = build(home, "eka-top", dep=eka, root="/var/lib/eka-top")
          eka_added = must(home, "echo eka-added > /tmp/eka-added && nix-store --add /tmp/eka-added").strip()
          # New paths show as root's to others at once.
          view_checks([eka, eka_top, eka_added])
          # nix profile, as root (profiles/per-user/root) and as alice
          # (~/.local/state, 0700 home: the roots daemon resolves it).
          prof_root = build(home, "prof-root")
          must(home, f"nix profile install {prof_root} >&2")
          prof_alice = build(home, "prof-alice", user="alice")
          must(home, f"su - alice -c 'nix profile install {prof_alice}' >&2")
          # A legacy per-user profile (~/.nix-profile of an old install).
          legacy = build(home, "legacy-alice", user="alice")
          must(home, f"su - alice -c 'nix-env -p /nix/var/nix/profiles/per-user/alice/profile --set {legacy}' >&2")
          # Hydra: `registerRoot` / `State::addRoot` write an empty file
          # named after the path.
          hydra_out = build(home, "hydra-out")
          home.succeed(f"runuser -u hydra -- touch /nix/var/nix/gcroots/hydra/{hydra_out.split('/')[-1]}")
          # nixos-rebuild's steps, as root through the daemon.
          spec = home.succeed(f"readlink -f {SPEC}").strip()
          gen_before = home.succeed("readlink /nix/var/nix/profiles/system").strip()
          sys_before = home.succeed("readlink -f /nix/var/nix/profiles/system").strip()
          must(home, f"nix-env -p /nix/var/nix/profiles/system --set {spec} >&2")
          gen_after = home.succeed("readlink /nix/var/nix/profiles/system").strip()
          assert gen_after != gen_before, gen_after
          must(home, "/nix/var/nix/profiles/system/bin/switch-to-configuration boot >&2")
          print(home.succeed("ls -l /nix/var/nix/profiles /nix/var/nix/profiles/per-user/root"))

      with subtest("owner era: GC keeps every root, collects the C++-era dead path"):
          must(home, "nix-store --gc >&2")
          for p in [cpp_rooted, eka, eka_top, prof_root, prof_alice, legacy, hydra_out, sys_before, spec]:
              home.succeed(f"test -e {p}")
          home.fail(f"test -e {cpp_dead}")
          # nix-collect-garbage -d: old generations go (root, in the
          # daemon-owned profiles dir), the current ones stay.
          must(home, "nix-collect-garbage -d >&2")
          home.succeed(f"test -e {spec} && test -e {prof_root}")
          home.fail(f"test -e /nix/var/nix/profiles/{gen_before}")
          record("nix-collect-garbage -d", "owner", True)

      with subtest("owner era: store queries and maintenance through ekabuildd"):
          out = must(home, f"nix why-depends {eka_top} {eka}")
          assert "eka" in out, out
          out = must(home, f"nix why-depends --precise {eka_top} {eka}")
          assert "ref" in out, out
          record("nix why-depends", "owner", True)
          info = json.loads(must(home, f"nix path-info --json --closure-size {eka_top}"))
          info = info[eka_top] if isinstance(info, dict) else info[0]
          closure = json.loads(must(home, f"nix path-info --json -r {eka_top}"))
          rows = closure.values() if isinstance(closure, dict) else closure
          assert info["closureSize"] == sum(r["narSize"] for r in rows), (info, closure)
          record("nix path-info --closure-size", "owner", True)
          # --optimise: identical `same` files become one inode in .links,
          # owned by the daemon user, modes kept.
          before = home.succeed(f"stat -c %i {eka}/same {eka_top}/same").split()
          out = must(home, "nix-store --optimise 2>&1")
          print(out)
          rw = "/run/ekabuild-store-rw"
          after = home.succeed(f"stat -c '%i %U %a %h' {rw}/{eka.split('/')[-1]}/same {rw}/{eka_top.split('/')[-1]}/same").splitlines()
          print(before, after)
          assert after[0].split()[0] == after[1].split()[0], after
          assert after[0].split()[1:3] == ["ekabuild", "444"], after
          home.succeed(f"test \"$(stat -c %U {rw}/.links)\" = ekabuild")
          # ...shown as root's outside.
          assert home.succeed(f"stat -c %U:%G {eka}/same /nix/store/.links").split() == ["root:root"] * 2
          record("nix-store --optimise", "owner", True, f"{after[0]}")
          out = must(home, "nix-store --verify --check-contents 2>&1")
          assert "modified" not in out and "error" not in out.lower(), out
          record("nix-store --verify --check-contents", "owner", True)
          # Substitution by ekabuildd from a signed file:// cache.
          sub = build(home, "subst")
          must(home, f"nix copy --to 'file:///var/lib/tooling-cache?secret-key=/etc/tooling/cache.sec' {sub} >&2")
          must(home, f"nix-store --delete {sub} >&2")
          home.fail(f"test -e {sub}")
          must(home, f"nix-store -r {sub} --option substituters file:///var/lib/tooling-cache >&2")
          view_checks([sub])
          must(home, f"nix-store --verify-path {sub}")
          record("substitution (file:// cache)", "owner", True)

      with subtest("owner era: binary caches"):
          ok = caches_serve("owner", eka)
          # nix-serve and harmonia 1.x ask the daemon: they serve it.
          assert ok["nix-serve"] and ok["harmonia1"], ok
          # harmonia 3.x reads /nix/var/nix/db/db.sqlite itself (no daemon
          # connection), which ekabuild never writes (Decision 12): an
          # ekabuild-era path is unknown to it.
          assert not ok["harmonia"], ok
          assert narinfo("harmonia", eka) is None
          # ...and a C++-era path ekabuild collected still has a narinfo,
          # but no NAR.
          stale = narinfo("harmonia", cpp_dead)
          print(f"harmonia narinfo of collected {cpp_dead}: {stale!r}")
          assert stale is not None
          got, out = fetch("harmonia", cpp_dead)
          assert not got, out
          for s in ["nix-serve", "harmonia1"]:
              assert narinfo(s, cpp_dead) is None, s
          # C++-era paths ekabuild still has are served by all three.
          assert all(caches_serve("owner", cpp_rooted).values())

      with subtest("owner era: nix copy over ssh, both directions"):
          c1 = build(client, "client-1")
          c2 = build(client, "client-2")
          # client -> home over ssh-ng: home's `nix-daemon --stdio` (C++)
          # forwards to ekabuildd (`store = daemon`).
          rc, out = client.execute(f"nix copy --to ssh-ng://root@home {c1} 2>&1")
          assert rc != 0 and "lacks a signature by a trusted key" in out, (rc, out)
          must(client, f"nix copy --no-check-sigs --to ssh-ng://root@home {c1} >&2")
          view_checks([c1])
          must(home, f"nix path-info {c1} >&2")
          record("nix copy --to ssh-ng://<owner>", "owner", True)
          # home -> client over ssh://: home's `nix-store --serve`.
          must(client, f"nix copy --no-check-sigs --from ssh://root@home {eka_top} >&2")
          client.succeed(f"test -e {eka}/name && nix-store --verify-path {eka_top}")
          record("nix copy --from ssh://<owner>", "owner", True)
          # home as the client: to and from a stock store (root's ssh reads
          # its store-linked config through the root-owned view).
          for cmd in [f"nix copy --no-check-sigs --to ssh-ng://root@client {cpp_rooted}",
                      f"nix copy --no-check-sigs --from ssh://root@client {c2}",
                      f"nix copy --no-check-sigs --from ssh-ng://root@client {c2}"]:
              must(home, f"{cmd} </dev/null >&2")
              record(f"home (owner) as client: {cmd.split(' ')[3]} {cmd.split(' ')[4]}", "owner", True)
          client.succeed(f"nix-store --verify-path {cpp_rooted}")
          view_checks([c2])

      with subtest("owner era: programs that want root-owned store files"):
          ok = strict_owner_tools("owner")
          print(ok)
          # Concern 256, fixed by the idmapped view: all work.
          assert all(ok.values()), ok
          # The control: without the view (a private mount namespace with it
          # unmounted) they refuse the daemon-owned store files.
          ok = strict_owner_tools("owner", without_view=True)
          print(ok)
          assert not ok["ssh (root)"] and not ok["ssh (user)"] and not ok["logrotate"] and ok["sudo"], ok
          rc, out = home.execute("unshare -m sh -c 'umount -l /nix/store && ssh -G client' 2>&1 >/dev/null")
          assert "Bad owner or permissions" in out, out
          record("idmapped /nix/store view (concern 256)", "owner", True)

      with subtest("owner era: the view across daemon restarts"):
          # A restarted daemon's namespace is made with the view below its
          # own writable bind: it still writes, and others see root.
          home.succeed("systemctl restart ekabuild.service")
          must(home, "nix store ping >&2")
          idm = build(home, "idmapped")
          view_checks([idm])
          must(home, "nix-store --verify --check-contents >&2")

      with subtest("owner era: cachix watch-store's trigger"):
          # Built, added, copied in over ssh-ng:// and ssh://: each path's
          # `.lock` disappears once it is valid, as with C++ Nix.
          for p in [eka, eka_top, eka_added, c1]:
              watched(p)
          print(home.succeed("cat /tmp/lock-watch.log"))
          home.fail("grep '^invalid' /tmp/lock-watch.log")
          record("cachix watch-store trigger (.lock removal)", "owner", True)

      with subtest("reboot into the owner configuration"):
          home.shutdown()
          home.start()
          home.wait_for_unit("multi-user.target")
          assert home.succeed("readlink -f /run/current-system").strip() == spec
          owner_up()
          home.succeed("systemctl is-active ekabuild-roots.socket")
          out = home.succeed("journalctl -b -u systemd-tmpfiles-setup.service -u systemd-tmpfiles-resetup.service --no-pager")
          print(out)
          assert "nsafe path transition" not in out, out
          print(home.succeed("systemctl --failed --no-legend || true"))
          home.fail("systemctl is-failed ekabuild.service ekabuild-roots.socket ekabuild-store-rw.service ekabuild-store-view.service systemd-tmpfiles-setup.service")
          # The view is back from early boot, before the daemon's namespace.
          print(home.succeed("journalctl -b -u ekabuild-store-view.service -u ekabuild-store-rw.service --no-pager; systemd-analyze critical-chain ekabuild-store-view.service || true"))
          view_checks([cpp_rooted, eka, c1])
          ok = strict_owner_tools("owner, after reboot")
          assert all(ok.values()), ok
          must(home, "nix-store --gc >&2")
          for p in [cpp_rooted, eka, eka_top, prof_root, prof_alice, legacy, hydra_out, spec]:
              home.succeed(f"test -e {p}")
          after_reboot = build(home, "after-reboot")
          for s in ["nix-serve.service", "harmonia1.service", "harmonia.socket"]:
              home.wait_for_unit(s)
          view_checks([after_reboot])
          # ssh from the owner after the reboot.
          must(home, f"nix copy --no-check-sigs --to ssh-ng://root@client {after_reboot} </dev/null >&2")
          client.succeed(f"nix-store --verify-path {after_reboot}")
          ok = caches_serve("owner, after reboot", after_reboot, servers=("nix-serve", "harmonia1"))
          assert all(ok.values()), ok
          print(home.succeed("stat -c '%n %U:%G %a' /nix/store /nix/var/nix /nix/var/nix/profiles /nix/var/nix/gcroots /nix/var/nix/gcroots/booted-system"))

      print("\n".join(f"RESULT {t} [{e}]: {'ok' if ok else 'FAILS'} {d}" for t, e, ok, d in results))
    '';
}

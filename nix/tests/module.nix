# NixOS VM test of services.ekabuild (nix/module.nix): ekabuildd boots in
# `isolated` mode on a VM-local store, socket-activated on the standard
# daemon socket, as the unprivileged `ekabuild` user, and serves the pinned
# C++ client's `nix-store --add`, `nix path-info` and `nix-store --gc`. The
# store dir is bind-mounted onto itself first, as NixOS mounts /nix/store
# (concern 57). A second machine runs in `owner` mode and keeps the fence
# in systemd's fd store across restarts (concern 56).
{
  testers,
  # nix-upstream.packages.${system}.nix-cli: the client.
  nix-cli,
  # The flake's NixOS module (sets services.ekabuild.package).
  module,
}:

testers.runNixOSTest {
  name = "ekabuild-module";

  nodes.owner = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    services.ekabuild = {
      enable = true;
      coexistence = "owner";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        experimental-features = [ "nix-command" ];
      };
    };
  };

  nodes.machine = {
    imports = [ module ];

    # ekabuild is the only daemon; the client comes from the pin.
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];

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
        experimental-features = [ "nix-command" ];
      };
    };

    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
    };
  };

  testScript = ''
    import json

    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command'")

    def as_alice(cmd):
        return f"su - alice -c {json.dumps(env + ' ' + cmd)}"

    machine.wait_for_unit("sockets.target")
    machine.succeed("systemctl is-active ekabuild.socket")
    # Socket activation: nothing runs until the first connection.
    machine.fail("systemctl is-active ekabuild.service")
    # As NixOS does with /nix/store (boot.nixStoreMountOpts): the store dir
    # becomes its own mount, so a rename into it from the state dir would
    # be EXDEV. Staging inside the store dir works (concern 57).
    machine.succeed("mount --bind /ekabuild/store /ekabuild/store")

    with subtest("add through the socket as an untrusted user"):
        machine.succeed("echo hello > /tmp/hello && chmod 644 /tmp/hello")
        p = machine.succeed(as_alice("nix-store --add /tmp/hello")).strip()
        assert p.startswith("/ekabuild/store/"), p
        machine.succeed(f"test \"$(cat {p})\" = hello")
        machine.succeed("systemctl is-active ekabuild.service")

    with subtest("the daemon is unprivileged and owns the store"):
        machine.succeed("test \"$(ps -o user= -C ekabuildd | sort -u)\" = ekabuild")
        machine.succeed(f"test \"$(stat -c %U {p})\" = ekabuild")
        machine.succeed("test \"$(stat -c %U:%a /ekabuild/store)\" = ekabuild:1775")
        # Delegate=yes + DelegateSubgroup: the daemon sits in a subgroup.
        machine.succeed("grep -q '/ekabuild.service/supervisor$' /proc/$(pidof ekabuildd)/cgroup")

    with subtest("path-info"):
        info = json.loads(machine.succeed(as_alice(f"nix path-info --json {p}")))
        print(info)
        entry = info[p] if isinstance(info, dict) else info[0]
        assert entry["narSize"] > 0, entry
        assert "narHash" in entry, entry

    with subtest("gc through the socket"):
        kept = machine.succeed(f"echo keep > /tmp/keep && {env} nix-store --add /tmp/keep").strip()
        machine.succeed(f"ln -s {kept} /ekabuild/var/nix/gcroots/keep")
        machine.succeed(f"{env} nix-store --gc")
        machine.fail(f"test -e {p}")
        machine.fail(as_alice(f"nix path-info {p}"))
        machine.succeed(f"test -e {kept}")
        machine.succeed(f"{env} nix path-info {kept}")

    with subtest("state survives a daemon restart"):
        machine.succeed("systemctl restart ekabuild.service")
        machine.succeed(f"{env} nix path-info {kept}")
        # No staging directory is left in the store dir.
        machine.fail("ls -A /ekabuild/store | grep -q '^tmp-'")

    big_lock = "/ekabuild/var/nix/db/big-lock"
    with subtest("owner: the fence is held and kept in the fd store"):
        owner.wait_for_unit("sockets.target")
        owner.succeed("echo owned > /tmp/owned")
        q = owner.succeed(f"{env} nix-store --add /tmp/owned").strip()
        owner.succeed("systemctl is-active ekabuild.service")
        owner.fail(f"flock -n -x {big_lock} true")
        owner.succeed("test \"$(systemctl show -P NFileDescriptorStore ekabuild.service)\" = 1")

    with subtest("owner: a restart adopts the stored fence"):
        owner.succeed("systemctl restart ekabuild.service")
        # The new daemon could not take the fence anew (systemd's copy
        # holds it), so serving at all means it adopted the stored fd.
        owner.succeed(f"{env} nix path-info {q}")
        owner.succeed("systemctl is-active ekabuild.service")
        owner.fail(f"flock -n -x {big_lock} true")
        owner.succeed("test \"$(systemctl show -P NFileDescriptorStore ekabuild.service)\" = 1")

    with subtest("owner: the fence outlives the daemon"):
        owner.succeed("systemctl stop ekabuild.service")
        # FileDescriptorStorePreserve=yes: C++ Nix stays fenced out.
        owner.fail(f"flock -n -x {big_lock} true")
  '';
}

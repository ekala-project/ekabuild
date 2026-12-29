# Shared pieces of the M5 remote-build VM tests (docs/m5-design.md §8.1,
# WP9): snakeoil keys, the home (orchestrator) node, stock and ekabuildd
# builders, and the test expressions.
#
# Home runs `services.ekabuild` on a *relocated* store: logical
# `/nix/store` (so builders, which are stock `/nix/store` stores, accept
# its paths), physical `${root}/nix/store`, on its own socket. The VM's
# own `/nix/store` (the host's store over 9p, plus an overlay) stays the
# NixOS nix-daemon's: ekabuildd is unprivileged and could not replace
# the read-only, root-owned host paths there that its fresh database
# does not know. The C++ daemon is also what the benchmark's baseline
# (`nix build --builders`) runs on.
#
# The keys below are TEST-ONLY snakeoil keys, committed on purpose
# (deterministic host keys and builder signing keys at evaluation time).
# Never use them anywhere else.
{
  lib,
  pkgs,
  module,
}:

rec {
  keys = {
    # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
    clientSsh = ''
      -----BEGIN OPENSSH PRIVATE KEY-----
      b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
      QyNTUxOQAAACCQsSZmEgUE5q3Unjulu9K768UCx35121AOGSvsbasnaAAAAJiOzu4ejs7u
      HgAAAAtzc2gtZWQyNTUxOQAAACCQsSZmEgUE5q3Unjulu9K768UCx35121AOGSvsbasnaA
      AAAECmgvrUcJvd/rEoU2dhuo3XIqmQcZq38kYqpa0PC4dq7pCxJmYSBQTmrdSeO6W70rvr
      xQLHfnXbUA4ZK+xtqydoAAAAFGVrYWJ1aWxkLXRlc3QtY2xpZW50AQ==
      -----END OPENSSH PRIVATE KEY-----
    '';
    clientSshPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJCxJmYSBQTmrdSeO6W70rvrxQLHfnXbUA4ZK+xtqydo ekabuild-test-client";
    # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
    hostSsh = ''
      -----BEGIN OPENSSH PRIVATE KEY-----
      b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
      QyNTUxOQAAACBwQ2Ekt8C5UGLycUAHwM9jbWdudElW0FG+0zp03e6DXgAAAJien+z+np/s
      /gAAAAtzc2gtZWQyNTUxOQAAACBwQ2Ekt8C5UGLycUAHwM9jbWdudElW0FG+0zp03e6DXg
      AAAEDqxCiHWJ2dTGELxsi4TQkAK5vX2x7bPgPekjGOtRmMf3BDYSS3wLlQYvJxQAfAz2Nt
      Z250SVbQUb7TOnTd7oNeAAAAEmVrYWJ1aWxkLXRlc3QtaG9zdAECAw==
      -----END OPENSSH PRIVATE KEY-----
    '';
    hostSshPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHBDYSS3wLlQYvJxQAfAz2NtZ250SVbQUb7TOnTd7oNe ekabuild-test-host";
    # `nix key generate-secret --key-name builder-1`.
    # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
    builderSec = "builder-1:J0xTOxiaWqCNRg9cjaEjFxH1PiJ6Esb0eOcNmtfvZPoV5H5gdAR6hKvkijmt/EnPTllInqbx5ibxzN/LGZHahg==";
    builderPub = "builder-1:FeR+YHQEeoSr5Io5rfxJz05ZSJ6m8eYm8czfyxmR2oY=";
    # A key nobody trusts.
    # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
    rogueSec = "rogue-1:8o29DLqEuiqVqLgZtxbpRvwNoCtcQipcQSeMB1ULTybGMQxplu6lIQKMzOuM2MmNCKAhzmmGFdTprPVNLt/y0w==";
    roguePub = "rogue-1:xjEMaZbupSECjMzrjNjJjQigIc5phhXU6az1TS7f8tM=";
  };

  # Home's relocated ekabuild store and socket.
  root = "/ekabuild-root";
  socket = "/run/ekabuild/socket";
  # The ssh key of the daemon user (ekabuildd is not root, Decision 23).
  sshKey = "/etc/ekabuild-ssh/id_ed25519";
  # Client environment for talking to home's ekabuildd.
  # `root`: the C++ client reads store files (`.drv`s, outputs) directly
  # from the physical store of a `unix://` store (`UDSRemoteStore` is a
  # `LocalFSStore`).
  ekaUri = "unix://${socket}?root=${root}";
  ekaEnv = "export NIX_REMOTE='${ekaUri}';";

  # A static busybox, the builders' only tool (as upstream's tests).
  utils = pkgs.pkgsStatic.busybox;

  # services.ekabuild on a relocated store (logical /nix/store), next to
  # the VM's own nix-daemon. `extraSettings` go to its nix.conf.
  ekabuildRelocated =
    {
      extraSettings ? { },
      logFilter ? "warn,ekabuild::place=debug",
    }:
    { lib, ... }:
    {
      imports = [ module ];
      services.ekabuild = {
        enable = true;
        coexistence = "isolated";
        socketPath = socket;
        # The daemon serves `local?root=…&store=/nix/store`; these name the
        # same directories, for the unit's tmpfiles and ReadWritePaths.
        storeDir = "${root}/nix/store";
        stateDir = "${root}/nix/var/nix";
        logDir = "${root}/nix/var/log/nix";
        extraArgs = [
          "--store"
          "local?root=${root}&store=/nix/store"
        ];
        settings = {
          trusted-users = [ "root" ];
          build-users-group = "";
          substituters = lib.mkForce [ ];
          experimental-features = [
            "nix-command"
            "ca-derivations"
          ];
        }
        // extraSettings;
      };
      systemd.services.ekabuild.environment.EKABUILD_LOG = logFilter;
      virtualisation.writableStore = true;
    };

  # The orchestrator: ekabuildd plus the daemon user's ssh key and the
  # builders' host key.
  home =
    {
      extraSettings ? { },
    }:
    { lib, ... }:
    {
      imports = [ (ekabuildRelocated { inherit extraSettings; }) ];
      environment.etc."ekabuild-ssh/id_ed25519" = {
        text = keys.clientSsh;
        mode = "0400";
        user = "ekabuild";
        group = "ekabuild";
      };
      programs.ssh.knownHosts.ekabuild-test-builders = {
        hostNames = [
          "builder"
          "builder1"
          "builder2"
        ];
        publicKey = keys.hostSshPub;
      };
      programs.ssh.extraConfig = "ConnectTimeout 30";
      virtualisation.additionalPaths = [ utils ];
      nix.settings.substituters = lib.mkForce [ ];
      nix.settings.experimental-features = [
        "nix-command"
        "ca-derivations"
      ];
      environment.systemPackages = [ pkgs.jq ];
    };

  sshd =
    { ... }:
    {
      services.openssh = {
        enable = true;
        hostKeys = [
          {
            path = "/etc/ssh/ssh_host_ed25519_key";
            type = "ed25519";
          }
        ];
      };
      environment.etc."ssh/ssh_host_ed25519_key" = {
        text = keys.hostSsh;
        mode = "0600";
      };
      users.users.root.openssh.authorizedKeys.keys = [ keys.clientSshPub ];
    };

  # A stock C++ builder (the VM's nix-daemon), signing what it builds.
  stockBuilder =
    { lib, ... }:
    {
      imports = [ sshd ];
      virtualisation.writableStore = true;
      nix.settings = {
        sandbox = true;
        substituters = lib.mkForce [ ];
        secret-key-files = [ "/etc/nix/builder.sec" ];
      };
      environment.etc."nix/builder.sec" = {
        text = keys.builderSec;
        mode = "0400";
      };
    };

  # An ekabuildd builder (relocated store, reached with
  # `ssh-ng://…?remote-program=ekabuildd&remote-store=unix://${socket}`).
  ekabuildBuilder =
    { config, lib, ... }:
    {
      imports = [
        sshd
        (ekabuildRelocated {
          extraSettings = {
            secret-key-files = [ "/etc/ekabuild-builder.sec" ];
            extra-platforms = [ "i686-linux" ];
            sandbox = true;
          };
          logFilter = "warn";
        })
      ];
      environment.etc."ekabuild-builder.sec" = {
        text = keys.builderSec;
        mode = "0400";
        user = "ekabuild";
        group = "ekabuild";
      };
      environment.systemPackages = [ config.services.ekabuild.package ];
    };

  # The ssh-ng machine URI of an ekabuildd builder.
  ekabuildUri = host: "ssh-ng://root@${host}?remote-program=ekabuildd&remote-store=unix://${socket}";

  # Python for the test scripts: copy busybox into home's ekabuildd, read
  # its status, and run commands against it.
  pythonHelpers = ''
    import json
    import time

    EKA = "${ekaEnv}"
    ROOT = "${root}"
    STATE = "${root}/nix/var/nix/ekabuild"

    def eka(cmd):
        return f"{EKA} {cmd}"

    def seed_home(m):
        m.wait_for_unit("sockets.target")
        m.wait_for_unit("nix-daemon.socket")
        m.succeed("nix copy --no-check-sigs --from daemon --to '${ekaUri}' ${utils}")

    def must(m, cmd):
        # As `succeed`, but stderr is printed on failure.
        rc, out = m.execute(f"{{ {cmd} ; }} 2>/tmp/must.err")
        if rc != 0:
            print(out)
            print(m.succeed("cat /tmp/must.err"))
            raise Exception(f"command failed ({rc}): {cmd}")
        return out

    def status(m):
        return json.loads(m.succeed(f"cat {STATE}/remote/machines.json"))

    def imports(m, at_least=0):
        # The status file is rewritten every 2 s: wait for the counters to
        # reach `at_least` signed imports (and return them anyway).
        for _ in range(15):
            i = status(m)["imports"]
            if i["bySignature"] + i["byContentAddress"] >= at_least:
                break
            time.sleep(1)
        return i

    def wait_for_ssh(client, builders):
        for b in builders:
            b.wait_for_unit("sshd")
            b.wait_for_unit("multi-user.target")
        client.wait_for_unit("multi-user.target")
        for b in builders:
            client.succeed(f"sudo -u ekabuild ssh -i ${sshKey} -o BatchMode=yes root@{b.name} 'echo hello world on $(hostname)' >&2")
  '';
}

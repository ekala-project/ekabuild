# Mode C without root (docs/m7-design.md §2.3, M7a WP4): ekabuildd as a
# `systemd --user` service for a dev laptop or a CI container, where the user
# owns the store (as in a single-user Nix install).
#
#   nix build .#ekabuild-user-units
#   mkdir -p ~/.config/systemd/user
#   ln -s $PWD/result/share/systemd/user/ekabuild.{socket,service} ~/.config/systemd/user/
#   systemctl --user daemon-reload && systemctl --user enable --now ekabuild.socket
#   export NIX_REMOTE=unix://$XDG_RUNTIME_DIR/ekabuild/socket
#
# The daemon's nix.conf is `~/.config/ekabuild/nix.conf`, copied from
# `share/ekabuild/nix.conf` on the first start and then the user's to edit.
#
# Build users. With `buildUsers = "subuid"` (the default) each sandboxed
# build gets its own uid from the user's `/etc/subuid` and `/etc/subgid`
# range (`usermod --add-subuids`/`--add-subgids`, or the distribution's
# default 65536-id range from `useradd`). Unlike the NixOS module (Decision
# 36), this unit has no `NoNewPrivileges`: the daemon runs the setuid (or
# file-capability) `newuidmap`/`newgidmap` itself, once per start
# (`build-userns-spawn = true`), and keeps the namespace in the user
# manager's fd store across restarts. A 65536-id range has room for one-id
# build slots only; `uid-range` builds need at least 131072 ids (their
# slots start at the second 65536). Every ekabuildd of the user (this unit,
# `--stdio` store servers of other stores) shares the slots through lock
# files in `~/.local/state/ekabuild/uid-slots/` (concern 239).
# `buildUsers = "single"` runs builds as the user (upstream's single-user
# mode).
#
# Cgroups: `Delegate=yes` gives each build a cgroup below the service when
# the user manager has controllers delegated (cgroup v2, the systemd default
# for `user@.service`); otherwise builds run without cgroups (a warning).
#
# Kernel and distribution prerequisites (the daemon's startup probe reports
# each, and refuses `subuid` loudly rather than falling back):
# - unprivileged user namespaces (`user.max_user_namespaces` > 0; Debian's
#   old `kernel.unprivileged_userns_clone = 1`);
# - Ubuntu 23.10+: `kernel.apparmor_restrict_unprivileged_userns = 1` moves
#   unconfined processes that create user namespaces into a profile without
#   capabilities. Install `nix/apparmor/ekabuildd` (it allows `userns,` for
#   ekabuildd and ekabuild-sandbox) and load it with `apparmor_parser -r`.
#   Binaries in /nix/store are covered by its default attachment paths;
#   `subuid` also needs `newuidmap`/`newgidmap`, which Ubuntu ships in the
#   `uidmap` package (not in the 24.04 cloud image; `apt install uidmap`);
#   `useradd` already grants each user a 65536-id range;
# - a relocated `storeDir` must exist before the first client connects (the
#   C++ client resolves NIX_STORE_DIR before the socket starts the daemon);
# - Docker: the default seccomp profile refuses `unshare(CLONE_NEWUSER)`
#   and `mount` without CAP_SYS_ADMIN, and the default AppArmor profile
#   (`docker-default`) denies mounts, so the sandbox probe fails. Run the
#   container with `--security-opt seccomp=unconfined --security-opt
#   apparmor=unconfined` (or a seccomp profile that allows `unshare`,
#   `clone3`, `mount`, `umount2`, `pivot_root`, `setns`), or use
#   `sandbox = false`. Per-build subuids also need `/etc/subuid` inside the
#   container and an outer uid map wide enough for that range (Docker maps
#   65536 ids at most with `userns-remap`; rootless Podman maps the user's
#   own subordinate range, so nest a smaller range inside it);
# - systemd's `NoNewPrivileges=`/`--security-opt no-new-privileges` on an
#   outer unit or container stops `newuidmap`: use `buildUsers = "single"`
#   there, or a sibling `ekabuild-sandbox --userns-serve` started outside it
#   (`build-userns-socket`), as the NixOS module does.
#
# Runtime roots: without root the GC cannot read other users' /proc (concern
# 36); on a single-user machine the user's own processes are all that use
# the store. Upstream's `nix store roots-daemon` (run as root) with
# `use-roots-daemon = true` closes this where needed.
{
  lib,
  runCommand,
  writeText,
  coreutils,
  ekabuild,
  storeDir ? "/nix/store",
  stateDir ? "/nix/var/nix",
  logDir ? "/nix/var/log/nix",
  # `isolated` (a store only ekabuild uses), or `owner`/`guest`/`auto`
  # next to a single-user C++ Nix on the same /nix (research/coexistence.md).
  coexistence ? "isolated",
  buildUsers ? "subuid",
  # Extra nix.conf lines for the initial ~/.config/ekabuild/nix.conf.
  extraConfig ? "",
}:

assert lib.elem buildUsers [
  "single"
  "subuid"
];

let
  nixConf = writeText "ekabuild-user-nix.conf" (
    ''
      # ekabuildd (systemd --user). Copied from ekabuild-user-units by the
      # unit on its first start; edit freely, then
      # `systemctl --user restart ekabuild`.
      sandbox = true
      use-cgroups = true
    ''
    + lib.optionalString (buildUsers == "subuid") ''
      # Per-build subuids from this user's /etc/subuid and /etc/subgid range.
      build-uid-broker = subuid
      build-userns-spawn = true
    ''
    + extraConfig
  );

  socket = ''
    [Unit]
    Description=ekabuild store daemon socket (rootless)

    [Socket]
    ListenStream=%t/ekabuild/socket
    SocketMode=0600
    DirectoryMode=0700
    FileDescriptorName=nix-daemon

    [Install]
    WantedBy=sockets.target
  '';

  service = ''
    [Unit]
    Description=ekabuild store daemon (rootless, privilege model C)
    Requires=ekabuild.socket
    After=ekabuild.socket

    [Service]
    ExecStartPre=${coreutils}/bin/mkdir -p %E/ekabuild ${storeDir} ${stateDir} ${logDir}/drvs
    ExecStartPre=${coreutils}/bin/cp --update=none --no-preserve=mode ${nixConf} %E/ekabuild/nix.conf
    ExecStart=${lib.getExe' ekabuild "ekabuildd"} --coexistence ${coexistence}
    Environment=NIX_STORE_DIR=${storeDir}
    Environment=NIX_STATE_DIR=${stateDir}
    Environment=NIX_LOG_DIR=${logDir}
    Environment=EKABUILD_STATE_DIR=${stateDir}/ekabuild
    Environment=NIX_CONF_DIR=%E/ekabuild
    Environment=NIX_DAEMON_SOCKET_PATH=%t/ekabuild/socket
    Environment=NIX_USER_CONF_FILES=
    # Two malloc arenas: glibc's per-thread arenas kept the ingest's freed
    # buffers, so RSS grew without bound (concern 470).
    Environment=MALLOC_ARENA_MAX=2
    # newuidmap/newgidmap: setuid wrappers on NixOS, /usr/bin elsewhere.
    Environment=PATH=/run/wrappers/bin:/usr/local/bin:/usr/bin:/bin
    Restart=on-failure
    KillMode=mixed
    UMask=0022
    LimitNOFILE=1048576
    Delegate=yes
    DelegateSubgroup=supervisor
    # The build user namespace (and an owner-mode fence) survive restarts.
    NotifyAccess=main
    FileDescriptorStoreMax=8
    FileDescriptorStorePreserve=yes
    # Deliberately no NoNewPrivileges= (newuidmap must gain its
    # capabilities) and none of the sandbox-breaking options listed in
    # nix/module.nix (PrivateUsers, RestrictNamespaces, ProtectKernelTunables,
    # ProtectHostname, LockPersonality, ProtectControlGroups, ...).
    PrivateTmp=no

    [Install]
    WantedBy=default.target
  '';
in
runCommand "ekabuild-user-units"
  {
    inherit socket service;
    passAsFile = [
      "socket"
      "service"
    ];
    passthru = { inherit nixConf; };
    meta.description = "ekabuildd as a systemd --user service (rootless mode C)";
  }
  ''
    mkdir -p $out/share/systemd/user $out/share/ekabuild
    cp $socketPath $out/share/systemd/user/ekabuild.socket
    cp $servicePath $out/share/systemd/user/ekabuild.service
    cp ${nixConf} $out/share/ekabuild/nix.conf
  ''

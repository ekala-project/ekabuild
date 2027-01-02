# NixOS module: `services.ekabuild`, ekabuildd as the store daemon.
#
# - Runs as a dedicated unprivileged user that owns the store and state
#   (README Decision 23, research/privilege-model.md §2.3, §5.5).
# - Socket activation: systemd listens on `socketPath` (the standard daemon
#   socket by default) and passes it with `LISTEN_FDS`
#   (`ekabuild-sys::listen_unix_listeners`).
# - Coexistence with C++ Nix (README Decisions 12 and 18,
#   research/coexistence.md §3.3 and §7):
#   - `isolated`: a private store (`storeDir`/`stateDir` used only by
#     ekabuild; no detection, no fence). Cannot share `/nix/store` with an
#     enabled C++ Nix (its GC would delete ekabuild's paths).
#   - `owner`: ekabuild owns the shared store and fences C++ Nix out by
#     holding `db/big-lock`. With `nix.enable`, nix-daemon's units are masked
#     and the socket is taken over.
#   - `guest`: read-only next to a running nix-daemon (needs its own
#     `socketPath`).
#   - `auto`: decide at startup (coexistence.md §3.3).
# - The nix.conf-compatible `settings` go to `<NIX_CONF_DIR>/nix.conf`
#   (`/etc/ekabuild/nix.conf`), optionally including `/etc/nix/nix.conf`.
# - Remote builders (docs/m5-design.md §7, Decision 33): `machines` lines go
#   to `/etc/ekabuild/machines` (the daemon's default `builders`); with
#   `nix.distributedBuilds`, `nix.buildMachines` (`/etc/nix/machines`) are
#   used too. ssh runs as the daemon user, not root: its keys, agent and
#   known hosts are the `ekabuild` user's (home: `ekabuildStateDir`, with
#   `~/.ssh`). Outputs are imported only when signed by a key in
#   `builderKeys` (else `trusted-public-keys`), or by explicit
#   `builderTrust = { host = "trusted-unsigned"; }`.
# - Peers and leases (docs/m6-design.md §2.4–§3, §8): `peer.*` renders
#   `peer-listen`, `peer-allow` (`id=roles`), `peer-relays` and
#   `remote-upload-secret-key-file`; `peer.nodeKeyFile` installs a fixed
#   node key (0600, the daemon user's) before each start; `ekabuild://`
#   machines go in `machines`; `peer.lease.lend` checks a lender's
#   prerequisites (sandbox, no fallback) and sets the pin grace.
# - Dial-in builders (docs/m8-dialin-design.md): `dialin.enable` makes an
#   orchestrator accept builders that dial in with a join token (needs
#   `peer.listen`); `dialin.tokenFile` makes this daemon such a builder: the
#   token is a root-only credential (`LoadCredential=`), the daemon starts at
#   boot to join, and `TimeoutStopSec` covers the drain on stop (SIGTERM
#   drains, so auto-scaling lifecycle hooks can just stop the unit).
# - Build users (docs/m7-design.md §2, M7a, Decision 36): `buildUsers =
#   "subuid"` gives the daemon user a subordinate range (`/etc/subuid`,
#   `/etc/subgid`) and each sandboxed build its own uid from it. The setuid
#   (file-capability) `newuidmap` cannot gain privilege under
#   `NoNewPrivileges`, so a small sibling unit `ekabuild-userns.service`
#   without it maps the range once and hands the user-namespace fd to
#   ekabuildd over a socket; the daemon keeps `NoNewPrivileges` and keeps the
#   fd in systemd's fd store across restarts. Unsandboxed builds
#   (`sandbox = false`, fallback) still run as the daemon user.
# - AppArmor (§2.3): `apparmor.enable` loads `nix/apparmor/ekabuildd`
#   (user namespaces for ekabuildd and its helper; needed where
#   `apparmor_restrict_unprivileged_userns` is set, e.g. Ubuntu 24.04).
# - Roots (concerns 36, 221; Decision 37 (a)): on by default, ekabuild's
#   own `ekabuild-roots` (socket-activated, `use-roots-daemon` and
#   `roots-daemon-permanent-roots`) serves the runtime roots of every
#   user's processes and the store path of every permanent root (indirect
#   roots in `/root` or 0700 homes included), which the unprivileged daemon
#   cannot read. It only reads: a dynamic user with `CAP_DAC_READ_SEARCH`
#   and `CAP_SYS_PTRACE` (no other privilege of root), a read-only file
#   system, no network. GC stays fail-closed when a root is unreadable.
#   `rootsDaemon.permanentRoots = false` runs upstream's `nix store
#   roots-daemon` instead (runtime roots only); `rootsDaemon.enable =
#   false` none (the daemon then scans `/proc` itself, seeing only its own
#   user's processes).
# - Owner store views (concerns 219, 256): ekabuildd writes the store
#   through `/run/ekabuild-store-rw` (`ekabuild-store-rw.service`, bound
#   over the store in its namespace only); with `ownerStoreView =
#   "idmapped"` (the default on /nix/store) everyone else sees a read-only
#   idmapped view showing the daemon's files as root's
#   (`ekabuild-store-view.service`, before sysinit.target).
#
# Usage from the flake: `imports = [ ekabuild.nixosModules.default ];`
# (which sets `package`).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.ekabuild;

  nixDaemonSocket = "/nix/var/nix/daemon-socket/socket";

  # nix.conf values as the NixOS nix module renders them.
  renderValue =
    v:
    if lib.isBool v then
      lib.boolToString v
    else if lib.isList v then
      lib.concatMapStringsSep " " renderValue v
    else
      toString v;

  nixConf = pkgs.writeTextDir "nix.conf" (
    ''
      # Generated by the NixOS module services.ekabuild.
    ''
    + lib.optionalString cfg.includeNixConf ''
      !include /etc/nix/nix.conf
    ''
    + lib.concatStrings (
      lib.mapAttrsToList (k: v: "${k} = ${renderValue v}\n") (
        lib.filterAttrs (_: v: v != null) cfg.settings // credentialSettings
      )
    )
    + cfg.extraConfig
  );

  # Root-only files (concern 247): nix-daemon runs as root and reads
  # `secret-key-files` and `netrc-file` itself; the unprivileged daemon
  # gets them from systemd's `LoadCredential=` (copied, readable only by
  # the service, in `/run/credentials/ekabuild.service`), and its nix.conf
  # names those copies. Each has a `SetCredential=` fallback (`#missing`),
  # so a missing file is not a start failure: a missing netrc means no
  # credentials (curl's `CURL_NETRC_OPTIONAL`), a missing key fails builds
  # when they sign (upstream reads keys at signing time).
  credentialsDir = "/run/credentials/ekabuild.service";
  # A setting as the daemon would see it: `services.ekabuild.settings`, else
  # (with `includeNixConf`) `nix.settings`.
  effective =
    name:
    if (cfg.settings.${name} or null) != null then
      cfg.settings.${name}
    else if cfg.includeNixConf then
      config.nix.settings.${name} or null
    else
      null;
  asPaths =
    v:
    if v == null then
      [ ]
    else
      lib.filter (x: x != "") (
        lib.concatMap (x: lib.splitString " " (toString x)) (lib.toList v)
      );
  secretKeyFiles = asPaths (effective "secret-key-files");
  # Unset: nix-daemon's default, `/etc/nix/netrc` (`$NIX_CONF_DIR/netrc`;
  # ekabuild's own NIX_CONF_DIR is /etc/ekabuild).
  netrcFile =
    let
      v = asPaths (effective "netrc-file");
    in
    if v == [ ] then "/etc/nix/netrc" else lib.head v;
  keyCredentials = lib.imap0 (i: f: {
    name = "secret-key-${toString i}";
    path = f;
  }) secretKeyFiles;
  fileCredentials =
    lib.optionals cfg.loadCredentials (keyCredentials ++ [
      {
        name = "netrc";
        path = netrcFile;
      }
    ])
    ++ lib.optional dialinBuilder {
      name = "dialin-token";
      path = toString cfg.dialin.tokenFile;
    }
    ++ lib.mapAttrsToList (name: path: {
      inherit name;
      path = toString path;
    }) cfg.extraCredentials;
  credentialSettings = lib.optionalAttrs cfg.loadCredentials (
    {
      netrc-file = "${credentialsDir}/netrc";
    }
    // lib.optionalAttrs (secretKeyFiles != [ ]) {
      secret-key-files = map (c: "${credentialsDir}/${c.name}") keyCredentials;
    }
  );

  # `s3://` substituters and `builtin:fetchurl` (concern 25 (c)): the AWS
  # shared files as `extraCredentials` named `aws-credentials` and
  # `aws-config` are what the daemon's credential chain reads
  # (`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`); `envVars` win.
  awsCredentialEnv =
    lib.optionalAttrs (cfg.extraCredentials ? aws-credentials) {
      AWS_SHARED_CREDENTIALS_FILE = "${credentialsDir}/aws-credentials";
    }
    // lib.optionalAttrs (cfg.extraCredentials ? aws-config) {
      AWS_CONFIG_FILE = "${credentialsDir}/aws-config";
    };

  ownerTakesNixDaemon = cfg.coexistence == "owner" && config.nix.enable;

  # NixOS bind-mounts /nix/store read-only (stage 2, nix.readOnlyStore). An
  # owner must write it: a root oneshot makes a second bind mount of it and
  # remounts that one writable (a per-mount flag: the global /nix/store
  # stays read-only), and the daemon unit binds it over the store.
  roNixStore = lib.elem "ro" (config.boot.nixStoreMountOpts or [ ]);
  # The root-owned view (concern 256): an idmapped read-only bind over the
  # store for everyone but the daemon, which then always needs its own
  # writable view (also without nix.readOnlyStore).
  storeView = cfg.coexistence == "owner" && cfg.ownerStoreView == "idmapped";
  storeRwView =
    cfg.coexistence == "owner" && ((cfg.storeDir == "/nix/store" && roNixStore) || storeView);
  storeRwDir = "/run/ekabuild-store-rw";
  # Idmapped mounts: Linux 5.12 (mount_setattr(2), MOUNT_ATTR_IDMAP).
  idmapKernel = lib.versionAtLeast config.boot.kernelPackages.kernel.version "5.12";

  # `ekabuild-store-view {start,stop}`: the idmapped view of the store.
  # The map swaps the daemon's uid/gid with root's (on disk -> shown:
  # daemon -> 0, 0 -> daemon) and keeps every other id (nixbld, build
  # uids) as it is, so the map is a bijection: every file has a shown
  # owner and root's writes through a writable remount of the view (a C++
  # `LocalStore` re-owning the store dir before the fence stops it) land
  # as the daemon's ids on disk.
  storeViewScript = pkgs.writeShellScript "ekabuild-store-view" ''
    set -euo pipefail
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.util-linux
        pkgs.gawk
        pkgs.getent
      ]
    }
    store=${lib.escapeShellArg cfg.storeDir}
    rw=${lib.escapeShellArg storeRwDir}

    # Whether the topmost mount on $store has per-mount option $1 (an
    # idmapped one shows `idmapped` in mountinfo, Linux >= 5.12).
    top_has() {
      awk -v m="$store" -v w="$1" '$5 == m { o = $6 } END { exit !index("," o ",", "," w ",") }' /proc/self/mountinfo
    }

    # X-mount.idmap entries (type:on-disk:shown:count) for one id type.
    map_ids() {
      local t=$1 i=$2 m
      m="$t:$i:0:1 $t:0:$i:1"
      if [ "$i" -gt 1 ]; then m="$m $t:1:1:$((i - 1))"; fi
      echo "$m $t:$((i + 1)):$((i + 1)):$((4294967294 - i))"
    }

    case "''${1:-}" in
      start)
        uid=$(id -u ${lib.escapeShellArg cfg.user})
        gid=$(getent group ${lib.escapeShellArg cfg.group} | cut -d: -f3)
        if [ -z "$gid" ] || [ "$uid" = 0 ] || [ "$gid" = 0 ]; then
          echo "ekabuild-store-view: the daemon user ${cfg.user}:${cfg.group} must exist and not be root (uid $uid, gid '$gid')" >&2
          exit 1
        fi
        if top_has idmapped; then
          echo "ekabuild-store-view: $store already has an idmapped view"
          exit 0
        fi
        if ! findmnt --mountpoint "$rw" >/dev/null; then
          echo "ekabuild-store-view: $rw is not mounted (ekabuild-store-rw.service)" >&2
          exit 1
        fi
        # The store dir as upstream shows it, root-owned 1775: on disk the
        # daemon's (NixOS stage 2 re-owns it to 0:30000 at every boot).
        chown "$uid" "$rw"
        chmod 1775 "$rw"
        # Otherwise the view, mounted over $store, also propagates over the
        # daemon's writable view (a bind of the same mount, same peer group).
        mount --make-private "$rw"
        if ! err=$(mount --bind -o "ro,X-mount.idmap=$(map_ids u "$uid") $(map_ids g "$gid")" "$store" "$store" 2>&1); then
          echo "ekabuild-store-view: cannot mount an idmapped view of $store: $err" >&2
          echo "ekabuild-store-view: idmapped mounts need Linux >= 5.12 (running $(uname -r)) and support in the file system (here $(stat -f -c %T "$store"); ext4, xfs, btrfs, f2fs, tmpfs >= 6.3 and zfs >= 2.2 have it, 9p, NFS and overlayfs before 6.x do not)." >&2
          echo "ekabuild-store-view: set services.ekabuild.ownerStoreView = \"none\" to run without it (ssh and logrotate then refuse store files, docs/concerns.md 256)." >&2
          exit 1
        fi
        shown=$(stat -c %u "$store")
        if [ "$shown" != 0 ] || ! top_has ro; then
          umount -l "$store"
          echo "ekabuild-store-view: the view shows $store as owned by uid $shown (want 0, read-only): removed" >&2
          exit 1
        fi
        echo "ekabuild-store-view: $store is shown root-owned (daemon ids $uid:$gid <-> 0:0); ekabuildd writes through $rw"
        ;;
      stop)
        # Lazily: programs started since boot hold files open through the
        # view; new lookups see the store as it is on disk.
        if top_has idmapped; then
          umount -l "$store"
        fi
        ;;
      *)
        echo "usage: ekabuild-store-view start|stop" >&2
        exit 2
        ;;
    esac
  '';

  # The deepest directory containing every writable path. Materialisation
  # stages inside the store dir itself (`tmp-ekabuild-*`, concern 57), but
  # other moves between these directories (build outputs, spooled adds)
  # would fail with EXDEV across two ReadWritePaths= bind mounts even on
  # one file system, so the unit gets one writable mount covering all.
  writableDirs = [
    cfg.storeDir
    cfg.stateDir
    cfg.logDir
    cfg.ekabuildStateDir
  ];
  commonPrefix =
    a: b:
    if a == [ ] || b == [ ] || lib.head a != lib.head b then
      [ ]
    else
      [ (lib.head a) ] ++ commonPrefix (lib.tail a) (lib.tail b);
  splitDir = d: lib.filter (c: c != "") (lib.splitString "/" d);
  writableRoot =
    "/"
    + lib.concatStringsSep "/" (
      lib.foldl' commonPrefix (splitDir cfg.storeDir) (map splitDir writableDirs)
    );

  # `nix.buildMachines` (rendered by NixOS to /etc/nix/machines).
  nixMachines =
    config.nix.enable && config.nix.distributedBuilds && config.nix.buildMachines != [ ];
  machinesFiles =
    lib.optional (cfg.machines != [ ]) "@/etc/ekabuild/machines"
    ++ lib.optional (cfg.useNixBuildMachines && nixMachines) "@/etc/nix/machines";
  # `machine=value …` for builder-trust / builder-keys.
  keyed =
    attrs: lib.concatStringsSep " " (lib.mapAttrsToList (m: v: "${m}=${v}") attrs);
  keyedLists =
    attrs:
    lib.concatStringsSep " " (
      lib.concatLists (lib.mapAttrsToList (m: ks: map (k: "${m}=${k}") ks) attrs)
    );
  hasMachines = machinesFiles != [ ];

  # Peers (docs/m6-design.md §2.5).
  peerRoles = [
    "build"
    "serve"
    "orchestrate"
  ];
  nodeKeyPath = "${cfg.ekabuildStateDir}/peer/node.key";
  isNodeId = id: builtins.match "[0-9a-f]{64}" id != null;
  # `peer-listen` takes socket addresses, never host names.
  isListenAddr = a: builtins.match "(\\[[0-9a-fA-F:.%a-z]+]|[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+):[0-9]+" a != null;
  listenPorts = map (a: lib.toInt (lib.last (lib.splitString ":" a))) (
    lib.filter isListenAddr cfg.peer.listen
  );
  relayValue =
    if lib.isList cfg.peer.relays then lib.concatStringsSep " " cfg.peer.relays else cfg.peer.relays;
  badRelays = lib.filter (u: !(lib.hasPrefix "https://" u || lib.hasPrefix "http://" u)) (
    lib.toList (if lib.isList cfg.peer.relays then cfg.peer.relays else [ ])
  );
  peering = cfg.peer.listen != [ ];
  dialinBuilder = cfg.dialin.tokenFile != null;
  # The drain at stop, plus a minute to shut down (`0`: no limit).
  dialinStopTimeout =
    if cfg.dialin.drainTimeout == "0" then "infinity" else "${cfg.dialin.drainTimeout} 60s";
  # `grpc-listen` (Decision 42 (b)): a Unix socket, or TCP on a loopback
  # address only (127.0.0.0/8 or [::1]), as ekabuildd's own check
  # (`crates/ekabuildd/src/grpc/mod.rs` `parse_listen`).
  isGrpcListen =
    a:
    lib.hasPrefix "unix:" a
    || lib.hasPrefix "/" a
    || builtins.match "(127\\.[0-9]+\\.[0-9]+\\.[0-9]+|\\[::1]):[0-9]+" a != null;
  grpcListenSetting = cfg.settings.grpc-listen or null;

  subuid = cfg.buildUsers == "subuid";
  idRange = "${toString cfg.subUidRange.start}:${toString cfg.subUidRange.count}";
  usernsSocket = "/run/ekabuild-userns/socket";
  usesFdStore = cfg.coexistence == "owner" || subuid;
  rootsSocketDir = "${cfg.stateDir}/gc-roots-socket";
  # A relocated store (`--store local?root=…&store=/nix/store` in
  # extraArgs) names paths under its logical store dir.
  storeUriArg =
    let
      i = lib.lists.findFirstIndex (a: a == "--store") null cfg.extraArgs;
    in
    if i != null && i + 1 < lib.length cfg.extraArgs then lib.elemAt cfg.extraArgs (i + 1) else null;
  storeParam =
    if storeUriArg == null then null else builtins.match ".*[?&]store=([^&]*).*" storeUriArg;
  logicalStoreDir = if storeParam == null then cfg.storeDir else lib.head storeParam;
  # Hardening shared by both roots daemons: they only read, and talk only
  # over the socket systemd hands them.
  rootsHardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = "read-only";
    # Not private: roots under /tmp must be visible (concern 234).
    PrivateTmp = false;
    PrivateDevices = true;
    PrivateNetwork = true;
    IPAddressDeny = "any";
    RestrictAddressFamilies = [ "AF_UNIX" ];
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    ProtectClock = true;
    ProtectHostname = true;
    LockPersonality = true;
    SystemCallArchitectures = "native";
    UMask = "0077";
  };

  stateSubdirs = [
    "gcroots"
    "gcroots/auto"
    "profiles"
    "temproots"
    "userpool"
  ];
in
{
  options.services.ekabuild = {
    enable = lib.mkEnableOption "ekabuildd, a Rust nix-daemon with a block content-addressed store";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The ekabuild package (providing `bin/ekabuildd`).";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "ekabuild";
      description = ''
        Unprivileged user the daemon runs as. It owns the store and state
        (Decision 23); created when left at the default.
      '';
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "ekabuild";
      description = "Primary group of {option}`services.ekabuild.user`.";
    };

    extraGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "kvm" ];
      description = ''
        Supplementary groups of the daemon. With `buildUsers = "single"`,
        builds run as the daemon's uid and keep these groups
        (docs/m3-design.md §4.5), so only add groups builds may have, e.g.
        `kvm` for the `kvm` system feature. With `"subuid"`, builds have no
        supplementary groups (`kvm` then needs a world-accessible
        `/dev/kvm`, the systemd default).
      '';
    };

    buildUsers = lib.mkOption {
      type = lib.types.enum [
        "single"
        "subuid"
      ];
      # `subuid` since M7a's exit was met (2026-12-27, concern 200).
      default = "subuid";
      description = ''
        `build-uid-broker`: `subuid` (the default) gives each sandboxed
        build its own uid from {option}`services.ekabuild.subUidRange`
        (M7a), so a build that escapes its namespaces is not the store
        owner and cannot touch other builds; `newuidmap` runs once in the
        sibling unit `ekabuild-userns.service`. It also allows the
        `uid-range` system feature (add it to `settings.system-features`).
        `single` runs every build as the daemon user (upstream single-user
        mode), keeping {option}`services.ekabuild.extraGroups` (e.g. `kvm`
        with a `/dev/kvm` that is not world-accessible).
      '';
    };

    subUidRange = {
      start = lib.mkOption {
        type = lib.types.ints.positive;
        # Below upstream's auto-allocate-uids range (872415232 + 2^23) and
        # far above NixOS's per-user 65536-id allocations from 100000.
        default = 805306368;
        description = "First uid and gid of the daemon user's subordinate range (`/etc/subuid`, `/etc/subgid`).";
      };
      count = lib.mkOption {
        type = lib.types.ints.positive;
        default = 8388608;
        description = ''
          Size of the subordinate range (2^23 by default,
          research/privilege-model.md §3): one id per build slot plus 65536
          per `uid-range` slot.
        '';
      };
    };

    apparmor.enable = lib.mkOption {
      type = lib.types.bool;
      default = config.security.apparmor.enable;
      defaultText = lib.literalExpression "config.security.apparmor.enable";
      description = ''
        Load the `ekabuildd` AppArmor profile (`nix/apparmor/ekabuildd`):
        user namespaces for ekabuildd and `ekabuild-sandbox`, for kernels
        with `apparmor_restrict_unprivileged_userns`.
      '';
    };

    rootsDaemon.enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Run a roots daemon on `''${stateDir}/gc-roots-socket/socket`
        (socket-activated, read-only, no network) and set
        `use-roots-daemon`, so the GC sees runtime roots (open files,
        environments, mappings) of every user's processes, which the
        unprivileged daemon cannot read in `/proc` (concern 36,
        docs/m7-design.md D2). On by default (Decision 37 (a)).
      '';
    };

    rootsDaemon.permanentRoots = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Serve the roots socket with ekabuild's own `ekabuild-roots` (the
        default) instead of upstream's `nix store roots-daemon`: the same
        protocol, plus the store path every permanent root names
        (`gcroots/`, `profiles/`, and indirect roots such as `/root/result`
        or links in 0700 homes), with an end marker; sets
        `roots-daemon-permanent-roots`. Without it the unprivileged daemon
        refuses to delete garbage while any potential root is unreadable to
        it (concern 221). `ekabuild-roots` runs as a dynamic user with only
        `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (Decision 37 (a)).
      '';
    };

    rootsDaemon.storeDir = lib.mkOption {
      type = lib.types.str;
      default = logicalStoreDir;
      defaultText = lib.literalExpression ''
        the `store=` of a `--store local?root=…&store=…` in `extraArgs`, else `storeDir`
      '';
      description = ''
        The store dir as the daemon names paths (its logical store dir):
        what `ekabuild-roots` reports roots under. Differs from `storeDir`
        only for a relocated store (`extraArgs = [ "--store"
        "local?root=/x&store=/nix/store" ]`); then `ekabuild-roots` also
        gets `--real-store-dir` `storeDir`, so processes running from the
        physical dir are runtime roots (concern 36).
      '';
    };

    rootsDaemon.package = lib.mkOption {
      type = lib.types.package;
      default = config.nix.package;
      defaultText = lib.literalExpression "config.nix.package";
      description = "The Nix providing `nix store roots-daemon` (upstream 2.37 has it).";
    };

    coexistence = lib.mkOption {
      type = lib.types.enum [
        "isolated"
        "owner"
        "guest"
        "auto"
      ];
      default = "isolated";
      description = ''
        How the store relates to C++ Nix (`ekabuildd --coexistence`):
        `isolated` (a private store), `owner` (ekabuild owns the shared
        store and fences C++ Nix out), `guest` (read-only next to a running
        nix-daemon) or `auto`. See research/coexistence.md §3.3.
      '';
    };

    ownerStoreView = lib.mkOption {
      type = lib.types.enum [
        "idmapped"
        "none"
      ];
      default =
        if
          cfg.coexistence == "owner"
          && cfg.storeDir == "/nix/store"
          && idmapKernel
          && !(config.boot.isContainer or false)
        then
          "idmapped"
        else
          "none";
      defaultText = lib.literalMD ''
        `"idmapped"` in owner mode on `/nix/store` with a kernel ≥ 5.12
        (not in containers), else `"none"`
      '';
      description = ''
        How the daemon-owned store looks to everything but the daemon, in
        `owner` mode (concern 256). With `idmapped`, a root oneshot
        (`ekabuild-store-view.service`, early in boot, before
        `sysinit.target`) mounts a read-only idmapped bind over the store
        that shows the daemon user's files as `root:root` (on-disk daemon
        ids and root's swapped, every other id unchanged), as upstream's
        layout: programs that refuse store files not owned by root (the
        OpenSSH client's `Include`d configs, logrotate) work again.
        ekabuildd writes through its own unmapped view
        (`/run/ekabuild-store-rw`, bound over the store in its namespace
        only), and new paths show as root-owned to others at once.
        Needs Linux ≥ 5.12 and a file system with idmapped mounts (ext4,
        xfs, btrfs, f2fs, tmpfs ≥ 6.3, zfs ≥ 2.2); otherwise the unit
        fails with that message and ekabuildd, which requires it, does
        not start. Stopping the unit (switching to a configuration
        without it, as the rollback does) stops ekabuildd and removes the
        view. `none`: the store shows its real owner, the daemon user.
      '';
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = nixDaemonSocket;
      description = ''
        Socket systemd listens on for ekabuildd. The default is the standard
        nix-daemon socket, which with {option}`nix.enable` requires
        `coexistence = "owner"`.
      '';
    };

    storeDir = lib.mkOption {
      type = lib.types.str;
      default = "/nix/store";
      description = "Store directory (`NIX_STORE_DIR`). Owned by the daemon user.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/nix/var/nix";
      description = ''
        Nix state directory (`NIX_STATE_DIR`): GC roots, profiles, temp
        roots and, in `owner`/`guest`/`auto` mode, the C++ `db/` read
        read-only.
      '';
    };

    ekabuildStateDir = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.stateDir}/ekabuild";
      defaultText = lib.literalExpression ''"''${config.services.ekabuild.stateDir}/ekabuild"'';
      description = "ekabuild's own database and CAS (`EKABUILD_STATE_DIR`).";
    };

    logDir = lib.mkOption {
      type = lib.types.str;
      default = "/nix/var/log/nix";
      description = "Build log directory (`NIX_LOG_DIR`).";
    };

    settings = lib.mkOption {
      type = lib.types.submodule {
        freeformType =
          with lib.types;
          attrsOf (
            nullOr (oneOf [
              bool
              int
              float
              str
              path
              (listOf (oneOf [
                bool
                int
                float
                str
                path
              ]))
            ])
          );
        # The service cgroup is delegated (`Delegate=yes`), so each build
        # gets a cgroup of its own: `cgroup.kill` teardown, CPU times in
        # the build result, `memory.peak` in `QueryActiveBuilds`, and
        # `build-memory-max` (docs/m3-design.md §4.4).
        options.use-cgroups = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Run each build in a cgroup of its own, below the service's delegated cgroup.";
        };
      };
      default = { };
      example = {
        trusted-users = [
          "root"
          "@wheel"
        ];
        max-jobs = 8;
        sandbox = true;
      };
      description = ''
        nix.conf settings for the daemon, rendered as
        {option}`nix.settings` is. They go after the optional
        `!include /etc/nix/nix.conf`, so they win.
      '';
    };

    loadCredentials = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Read `secret-key-files` and `netrc-file` (from {option}`settings`,
        else from {option}`nix.settings` with {option}`includeNixConf`;
        `netrc-file` defaults to nix-daemon's `/etc/nix/netrc`) with
        systemd's `LoadCredential=`, so files only root can read work as
        they do for the root-run nix-daemon, and point the daemon's
        nix.conf at the copies in `/run/credentials/ekabuild.service`. A
        missing file is replaced by one holding `#missing` (no netrc entries; not a valid key, so signing fails as upstream's would). Changes to the files take
        effect when the daemon restarts. Off: the daemon user must be able
        to read the files itself, or outputs fail to be signed.
      '';
    };

    extraCredentials = lib.mkOption {
      type = lib.types.attrsOf (lib.types.either lib.types.str lib.types.path);
      default = { };
      example = {
        aws-credentials = "/root/.aws/credentials";
      };
      description = ''
        Further files for `LoadCredential=` (`name = path`), e.g. what a
        `post-build-hook` needs. The daemon, its hooks and builders that
        `impure-env` passes it to see `$CREDENTIALS_DIRECTORY` (here
        `/run/credentials/ekabuild.service`), where each is readable by the
        daemon user only; a hook uploading to S3 can set
        `AWS_SHARED_CREDENTIALS_FILE=$CREDENTIALS_DIRECTORY/aws-credentials`.
        The hook runs as the daemon user, never as root.

        AWS credentials for `s3://` substituters and `builtin:fetchurl`:
        an entry named `aws-credentials` (an AWS shared credentials file,
        e.g. `/root/.aws/credentials`) sets the daemon's
        `AWS_SHARED_CREDENTIALS_FILE` to its copy, and one named
        `aws-config` (`/root/.aws/config`) sets `AWS_CONFIG_FILE`; the
        substituter's `profile` parameter (else `AWS_PROFILE`, else
        `default`) picks the section, as with nix-daemon. Static keys in
        {option}`envVars` (`AWS_ACCESS_KEY_ID`, …) take precedence, and
        override these variables. Without either, the daemon user's
        `~/.aws` (under {option}`ekabuildStateDir`) is read.
      '';
    };

    envVars = lib.mkOption {
      type = lib.types.attrs;
      default = config.nix.envVars or { };
      defaultText = lib.literalExpression "config.nix.envVars";
      description = ''
        Environment of the daemon, as {option}`nix.envVars` is for
        nix-daemon. As there, `networking.proxy.envVars` and
        `CURL_CA_BUNDLE = security.pki.caBundle` are added; the proxy
        variables reach substitution and (through `impureEnvVars`)
        `builtin:fetchurl`, read as libcurl does.
      '';
    };

    includeNixConf = lib.mkOption {
      type = lib.types.bool;
      default = config.nix.enable;
      defaultText = lib.literalExpression "config.nix.enable";
      description = "Start the daemon's nix.conf with `!include /etc/nix/nix.conf`.";
    };

    extraConfig = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Lines appended to the daemon's nix.conf.";
    };

    machines = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "ssh-ng://builder@big x86_64-linux,i686-linux /var/lib/ekabuild/.ssh/id_ed25519 8 2 kvm,big-parallel"
      ];
      description = ''
        Build machines in `nix.conf` `builders` syntax (one per entry),
        written to `/etc/ekabuild/machines`. ssh runs as
        {option}`services.ekabuild.user`, so `ssh-key` must be readable by
        that user (not root's key; Decision 23).
      '';
    };

    useNixBuildMachines = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        With {option}`nix.distributedBuilds`, also use
        {option}`nix.buildMachines` (`/etc/nix/machines`), so existing
        configurations work unchanged; their ssh keys must then be readable
        by the daemon user.
      '';
    };

    builderTrust = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.enum [
          "trusted"
          "trusted-unsigned"
          "verified"
          "untrusted"
        ]
      );
      default = { };
      example = {
        "big" = "trusted-unsigned";
      };
      description = ''
        `builder-trust`: the trust class of machines, by store URI or host
        (docs/m5-design.md §5.1). Unnamed machines are `trusted`: their
        input-addressed outputs need a signature. `trusted-unsigned`
        imports unsigned outputs (upstream's build-hook behaviour), with a
        warning per import.
      '';
    };

    builderKeys = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf lib.types.str);
      default = { };
      example = {
        "big" = [ "big-1:AAAA…=" ];
      };
      description = ''
        `builder-keys`: per-machine public keys (`name:base64`) whose
        signatures a machine's outputs need; machines without any need a key
        in `trusted-public-keys` (Decision 33). Give builders
        `secret-key-files` so they sign what they build.
      '';
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra `ekabuildd` arguments.";
    };

    peer = {
      listen = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [
          "[::]:7461"
          "0.0.0.0:7461"
        ];
        description = ''
          `peer-listen`: UDP socket addresses (`IP:PORT`, not host names)
          the iroh peer endpoint binds (docs/m6-design.md §2.5). Empty:
          no inbound peering (`ekabuild://` machines are still dialled
          from an ephemeral port).
        '';
      };

      allow = lib.mkOption {
        type = lib.types.attrsOf (lib.types.listOf (lib.types.enum peerRoles));
        default = { };
        example = {
          "4cce85e8cb2f45a835a98468f2c8f77144defe12e8c5887fd1a9f157b1c77c1b" = [
            "build"
            "serve"
            "orchestrate"
          ];
        };
        description = ''
          `peer-allow`: node ids (64 hex digits, `ekabuildd --peer-id` on
          that machine) and their roles here: `build` (run builds),
          `serve` (read paths and objects, inventory), `orchestrate`
          (grants it signs are honoured). Peers are never trusted users
          (§8.2): their imports need a content address or a signature by
          `trusted-public-keys`, so put the orchestrator's upload key
          ({option}`services.ekabuild.peer.uploadKeyFile` there) in this
          machine's `trusted-public-keys`.
        '';
      };

      relays = lib.mkOption {
        type = lib.types.either (lib.types.enum [
          "none"
          "default"
        ]) (lib.types.listOf lib.types.str);
        default = "none";
        example = [ "https://relay.example.org" ];
        description = ''
          `peer-relays`: `none` (no home relay; no third party is
          contacted, except the relay a machine line names with `relay=`,
          for that peer), `default` (n0's public relays) or relay URLs
          (this daemon's home relays: peers reach it through them).
        '';
      };

      nodeKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/keys/ekabuild-node.key";
        description = ''
          A file holding this daemon's ed25519 node key (64 hex digits),
          copied to `''${ekabuildStateDir}/peer/node.key` (mode 0600,
          owned by the daemon user, which ekabuildd requires) before each
          start, so the node id is known in advance. Must not be in the
          Nix store (world-readable). Null: ekabuildd creates a key on
          first use; `ekabuildd --peer-id` prints its id.
        '';
      };

      uploadKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          `remote-upload-secret-key-file`: the orchestrator's signing key
          (`nix key generate-secret`) for the path infos it countersigns
          when peers fetch intermediates from each other (§4.2). The
          peers trust its public half. Must be readable by the daemon
          user and not in the Nix store.
        '';
      };

      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open the UDP ports of {option}`services.ekabuild.peer.listen`.";
      };

      lease = {
        lend = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            This daemon lends build slots (`ekabuild lease issue`,
            docs/m6-design.md §3). Requires
            {option}`services.ekabuild.peer.listen` and the sandbox
            (`sandbox = true`, `sandbox-fallback = false`): borrowers are
            never trusted users, and their builds must not run outside
            it (§3.4, §8.4).
          '';
        };

        grace = lib.mkOption {
          type = lib.types.str;
          default = "15m";
          description = ''
            `remote-pin-lease`: how long an ended lease's (or a lost
            orchestrator's) pins and admission are kept so that copy-back
            can finish.
          '';
        };
      };
    };

    dialin = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          `dialin`: accept builders that dial in with a join token
          (docs/m8-dialin-design.md), e.g. from an auto-scaling group. Needs
          {option}`services.ekabuild.peer.listen`. Issue tokens with
          `ekabuild dialin token issue [--key NAME:KEY]`; joined builders
          appear in `ekabuild machines` as `dialin:<node-id>`.
        '';
      };

      heartbeat = lib.mkOption {
        type = lib.types.str;
        default = "10s";
        description = "`dialin-heartbeat`: how often each dial-in builder is pinged.";
      };

      heartbeatMisses = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3;
        description = "`dialin-heartbeat-misses`: failed pings in a row before a builder is removed.";
      };

      tokenFile = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.str lib.types.path);
        default = null;
        example = "/run/keys/ekabuild-dialin-token";
        description = ''
          A file holding an `ekadialin1` join token (`dialin-token-file`):
          this daemon joins that orchestrator as a dial-in builder at boot,
          rejoins after disconnects, and drains on stop. Read with
          `LoadCredential=` (it may be root-only); keep it out of the Nix
          store. The orchestrator's uploads need a signature by a key in
          this daemon's `trusted-public-keys` (its
          `remote-upload-secret-key-file`), and its outputs are signed with
          `secret-key-files`.
        '';
      };

      maxJobs = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "`dialin-max-jobs`: the slots announced (default: `max-jobs`).";
      };

      speedFactor = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.int lib.types.float);
        default = null;
        description = "`dialin-speed-factor`: the speed announced (default 1).";
      };

      drainTimeout = lib.mkOption {
        type = lib.types.str;
        default = "1h";
        description = ''
          `dialin-drain-timeout`: how long a stopping builder waits for the
          orchestrator's running builds (`"0"`: no limit). The unit's
          `TimeoutStopSec` is this plus a minute.
        '';
      };
    };

    grpcListen = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "127.0.0.1:50051";
      description = ''
        `grpc-listen`: where ekabuildd serves nix-grpc-store's `NixRemote`
        gRPC service (docs/m7-design.md §7 item 4). Loopback only
        (Decision 42 (b)): `HOST:PORT` must be a loopback address
        (`127.0.0.0/8` or `[::1]`), plaintext and every client untrusted;
        or `unix:PATH` (an absolute path), whose clients are trusted
        exactly as on the daemon socket (`allowed-users`,
        `trusted-users`). Any other address is refused here and by
        ekabuildd. Null: not served.
      '';
    };

    delegateSubgroup = lib.mkOption {
      type = lib.types.str;
      default = "supervisor";
      description = ''
        With `Delegate=yes`, the daemon process runs in this child cgroup of
        the service, leaving the service cgroup free for per-build cgroups
        (docs/m3-design.md §4.4).
      '';
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = !(config.nix.enable && cfg.socketPath == nixDaemonSocket && cfg.coexistence != "owner");
            message = ''
              services.ekabuild: socketPath ${cfg.socketPath} is nix-daemon's socket, and nix.enable is true.
              Pick one of the documented coexistence modes (research/coexistence.md §3.3):
                - coexistence = "owner": ekabuild takes the socket over and fences C++ Nix out
                  (nix-daemon.socket/.service are masked);
                - coexistence = "guest" (or "isolated" with its own storeDir) on another socketPath,
                  next to nix-daemon;
                - nix.enable = false: ekabuild is the only daemon (then add a Nix CLI yourself).
            '';
          }
          {
            assertion = !(cfg.coexistence == "isolated" && config.nix.enable && cfg.storeDir == "/nix/store");
            message = ''
              services.ekabuild: coexistence = "isolated" on /nix/store while nix.enable is true.
              C++ Nix's GC deletes every store path missing from its own db.sqlite (README Decision 18),
              so a shared store needs coexistence = "owner" (fenced) or "guest"; or give ekabuild its own storeDir.
            '';
          }
          {
            assertion = cfg.coexistence != "guest" || cfg.socketPath != nixDaemonSocket || !config.nix.enable;
            message = "services.ekabuild: a guest cannot listen on nix-daemon's socket; set socketPath.";
          }
          {
            assertion = grpcListenSetting == null || isGrpcListen (toString grpcListenSetting);
            message = ''
              services.ekabuild.grpcListen: ${toString grpcListenSetting}: gRPC is served on a loopback
              address only (Decision 42 (b); no TLS or authentication): want 127.x.y.z:PORT, [::1]:PORT
              or unix:PATH.
            '';
          }
          {
            assertion = lib.all isListenAddr cfg.peer.listen;
            message = ''
              services.ekabuild.peer.listen: ${lib.concatStringsSep ", " (lib.filter (a: !isListenAddr a) cfg.peer.listen)}:
              want IP:PORT socket addresses (e.g. "[::]:7461", "0.0.0.0:7461"), not host names.
            '';
          }
          {
            assertion = lib.all isNodeId (lib.attrNames cfg.peer.allow);
            message = ''
              services.ekabuild.peer.allow: ${lib.concatStringsSep ", " (lib.filter (i: !isNodeId i) (lib.attrNames cfg.peer.allow))}:
              keys must be node ids (64 lowercase hex digits; `ekabuildd --peer-id` on that machine).
            '';
          }
          {
            assertion = lib.all (roles: roles != [ ]) (lib.attrValues cfg.peer.allow);
            message = "services.ekabuild.peer.allow: every node id needs at least one role (build, serve, orchestrate).";
          }
          {
            assertion = !cfg.dialin.enable || peering;
            message = "services.ekabuild.dialin.enable needs peer.listen (builders dial the peer endpoint).";
          }
          {
            assertion = (cfg.peer.allow == { } && !cfg.peer.lease.lend) || peering;
            message = "services.ekabuild: peer.allow and peer.lease.lend need peer.listen (inbound peers cannot connect otherwise).";
          }
          {
            assertion = !subuid || cfg.subUidRange.start + cfg.subUidRange.count < 4294967295;
            message = "services.ekabuild.subUidRange: the range wraps around the 32-bit id space.";
          }
          {
            assertion = cfg.ownerStoreView == "none" || cfg.coexistence == "owner";
            message = "services.ekabuild.ownerStoreView = \"idmapped\" needs coexistence = \"owner\" (only an owner re-owns the store).";
          }
          {
            assertion = badRelays == [ ];
            message = "services.ekabuild.peer.relays: ${lib.concatStringsSep ", " badRelays}: want \"none\", \"default\" or http(s) URLs.";
          }
          {
            assertion = lib.all (f: f == null || !lib.hasPrefix builtins.storeDir f) [
              cfg.peer.nodeKeyFile
              cfg.peer.uploadKeyFile
            ];
            message = "services.ekabuild.peer: nodeKeyFile and uploadKeyFile must not be in the Nix store (it is world-readable).";
          }
          {
            assertion =
              !cfg.peer.lease.lend
              || ((cfg.settings.sandbox or true) == true && (cfg.settings.sandbox-fallback or false) == false);
            message = "services.ekabuild.peer.lease.lend: lenders need settings.sandbox = true and sandbox-fallback = false (docs/m6-design.md §3.4).";
          }
        ];

        warnings =
          lib.optional (cfg.useNixBuildMachines && nixMachines) ''
            services.ekabuild: nix.buildMachines are used as ekabuild's remote builders. ekabuildd is
            not root: ssh runs as the '${cfg.user}' user, so each sshKey must be readable by it (root's
            keys are not), and host keys go in publicHostKey or programs.ssh.knownHosts. Outputs are
            imported only when signed by a key in trusted-public-keys or builderKeys (give builders
            secret-key-files), unless a machine is marked builderTrust = "trusted-unsigned" (Decision 33).
          ''
          ++ lib.optional ((effective "post-build-hook") != null && (effective "post-build-hook") != "") ''
            services.ekabuild: the post-build-hook runs as the '${cfg.user}' user, not root (README
            Decision 23): it cannot read root's files (~/.aws, root-only keys). Give it what it needs
            with services.ekabuild.extraCredentials (LoadCredential=, read from $CREDENTIALS_DIRECTORY)
            and services.ekabuild.envVars; `nix copy` in the hook gets the daemon's settings in
            NIX_CONFIG, with secret-key-files and netrc-file pointing at the loaded credentials.
          ''
          ++ lib.optional (writableRoot == "/") ''
            services.ekabuild: storeDir, stateDir, logDir and ekabuildStateDir share no parent
            directory, so the unit gets one ReadWritePaths= bind mount each; ekabuild's rename(2)
            from its state dir into the store then fails with EXDEV. Put them under one directory.
          ''
          ++ lib.optional ownerTakesNixDaemon ''
            services.ekabuild: coexistence = "owner" with nix.enable: nix-daemon.socket and
            nix-daemon.service are masked and ekabuildd serves ${cfg.socketPath}. Clients must use
            `store = daemon` (set as nix.settings.store by default) so root never opens the local
            store directly; the big-lock fence is the backstop (Decision 18).
          ''
          ++
            lib.optional (ownerTakesNixDaemon && (config.nix.gc.automatic || config.nix.optimise.automatic))
              ''
                services.ekabuild: nix.gc.automatic / nix.optimise.automatic are enabled; with
                store = daemon they go through ekabuildd, but coexistence.md §7.1 recommends turning them
                off until ekabuild has its own GC schedule.
              '';

        users.users = lib.mkIf (cfg.user == "ekabuild") {
          ekabuild = {
            isSystemUser = true;
            inherit (cfg) group;
            description = "ekabuild store daemon";
            home = cfg.ekabuildStateDir;
          };
        };
        users.groups = lib.mkIf (cfg.group == "ekabuild") { ekabuild = { }; };

        environment.etc."ekabuild/nix.conf".source = "${nixConf}/nix.conf";
        environment.etc."ekabuild/machines" = lib.mkIf (cfg.machines != [ ]) {
          text = lib.concatMapStrings (l: l + "\n") cfg.machines;
        };

        services.ekabuild.settings = {
          builders = lib.mkIf hasMachines (lib.mkDefault (lib.concatStringsSep " ; " machinesFiles));
          builder-trust = lib.mkIf (cfg.builderTrust != { }) (lib.mkDefault (keyed cfg.builderTrust));
          builder-keys = lib.mkIf (cfg.builderKeys != { }) (lib.mkDefault (keyedLists cfg.builderKeys));
          peer-listen = lib.mkIf peering (lib.mkDefault cfg.peer.listen);
          grpc-listen = lib.mkIf (cfg.grpcListen != null) (lib.mkDefault cfg.grpcListen);
          peer-allow = lib.mkIf (cfg.peer.allow != { }) (
            lib.mkDefault (keyed (lib.mapAttrs (_: lib.concatStringsSep ",") cfg.peer.allow))
          );
          peer-relays = lib.mkIf (relayValue != "none") (lib.mkDefault relayValue);
          remote-upload-secret-key-file = lib.mkIf (cfg.peer.uploadKeyFile != null) (
            lib.mkDefault cfg.peer.uploadKeyFile
          );
          remote-pin-lease = lib.mkIf cfg.peer.lease.lend (lib.mkDefault cfg.peer.lease.grace);
          sandbox-fallback = lib.mkIf cfg.peer.lease.lend (lib.mkDefault false);
          dialin = lib.mkIf cfg.dialin.enable (lib.mkDefault true);
          dialin-heartbeat = lib.mkIf cfg.dialin.enable (lib.mkDefault cfg.dialin.heartbeat);
          dialin-heartbeat-misses = lib.mkIf cfg.dialin.enable (
            lib.mkDefault cfg.dialin.heartbeatMisses
          );
          dialin-token-file = lib.mkIf dialinBuilder (lib.mkDefault "${credentialsDir}/dialin-token");
          dialin-max-jobs = lib.mkIf (dialinBuilder && cfg.dialin.maxJobs != null) (
            lib.mkDefault cfg.dialin.maxJobs
          );
          dialin-speed-factor = lib.mkIf (dialinBuilder && cfg.dialin.speedFactor != null) (
            lib.mkDefault (toString cfg.dialin.speedFactor)
          );
          dialin-drain-timeout = lib.mkIf dialinBuilder (lib.mkDefault cfg.dialin.drainTimeout);
          build-uid-broker = lib.mkIf subuid (lib.mkDefault "subuid");
          build-subuid-range = lib.mkIf subuid (lib.mkDefault idRange);
          build-subgid-range = lib.mkIf subuid (lib.mkDefault idRange);
          build-userns-socket = lib.mkIf subuid (lib.mkDefault usernsSocket);
          use-roots-daemon = lib.mkIf cfg.rootsDaemon.enable (lib.mkDefault true);
          roots-daemon-permanent-roots = lib.mkIf (cfg.rootsDaemon.enable && cfg.rootsDaemon.permanentRoots) (
            lib.mkDefault true
          );
        };

        networking.firewall.allowedUDPPorts = lib.mkIf cfg.peer.openFirewall listenPorts;

        # The daemon user owns everything it writes (privilege-model.md
        # §5.5 steps 3-4). `d` adjusts mode and ownership of existing
        # directories; contents keep their owners.
        # With the idmapped view the store dir shows as root's and is
        # read-only to tmpfiles: `ekabuild-store-view` owns it instead.
        systemd.tmpfiles.rules =
          lib.optional (!storeView) "d ${cfg.storeDir} 1775 ${cfg.user} ${cfg.group} -"
          ++ [
            "d ${cfg.stateDir} 0755 ${cfg.user} ${cfg.group} -"
            "d ${cfg.ekabuildStateDir} 0700 ${cfg.user} ${cfg.group} -"
            "d ${cfg.ekabuildStateDir}/tmp 0700 ${cfg.user} ${cfg.group} 10d"
            # The daemon user's home: ssh keys, known_hosts and config for
            # remote builders (ssh runs as this user).
            "d ${cfg.ekabuildStateDir}/.ssh 0700 ${cfg.user} ${cfg.group} -"
            "d ${cfg.logDir} 0755 ${cfg.user} ${cfg.group} -"
            "d ${cfg.logDir}/drvs 0755 ${cfg.user} ${cfg.group} -"
            # The node key's directory (ekabuildd refuses a key others may read).
            "d ${cfg.ekabuildStateDir}/peer 0700 ${cfg.user} ${cfg.group} -"
          ]
          ++ map (d: "d ${cfg.stateDir}/${d} 0755 ${cfg.user} ${cfg.group} -") stateSubdirs
          ++ lib.optionals (cfg.coexistence == "owner") [
            # The fence opens db/big-lock O_RDWR (`ekabuild-coexist::Fence`),
            # and never creates it.
            # Owned by the daemon user like stateDir itself: systemd-tmpfiles
            # refuses a root-owned dir under a user-owned one ("unsafe path
            # transition") and would not create big-lock.
            "d ${cfg.stateDir}/db 0755 ${cfg.user} ${cfg.group} -"
            "f ${cfg.stateDir}/db/big-lock 0600 ${cfg.user} ${cfg.group} -"
            "z ${cfg.stateDir}/db/big-lock 0600 ${cfg.user} ${cfg.group} -"
          ];

        systemd.sockets.ekabuild = {
          description = "ekabuild daemon socket";
          wantedBy = [ "sockets.target" ];
          before = [ "multi-user.target" ];
          unitConfig.RequiresMountsFor = [ cfg.storeDir ];
          socketConfig = {
            ListenStream = cfg.socketPath;
            # Like nix-daemon.socket: everyone may connect; ekabuildd
            # authorises with allowed-users/trusted-users from SO_PEERCRED.
            SocketMode = "0666";
            DirectoryMode = "0755";
            FileDescriptorName = "nix-daemon";
          };
        };

        systemd.services.ekabuild = {
          description = "ekabuild store daemon";
          requires = [ "ekabuild.socket" ];
          # The sibling's socket is tried for 30 s; after a restart the
          # namespace comes from the fd store instead.
          wants = lib.optional subuid "ekabuild-userns.service";
          after = [
            "ekabuild.socket"
            "systemd-tmpfiles-setup.service"
          ]
          ++ lib.optional subuid "ekabuild-userns.service";
          unitConfig.RequiresMountsFor = [
            cfg.storeDir
            cfg.stateDir
          ];
          restartTriggers = [ nixConf ];
          # A changed unit is restarted, not stopped then started: the fd
          # store (`FileDescriptorStorePreserve=restart`) keeps the fence
          # across a restart only.
          stopIfChanged = lib.mkIf usesFdStore false;
          # A peer endpoint must listen before any client connects, so a
          # peering daemon starts at boot instead of on socket activation.
          # A dial-in builder too: it joins its orchestrator at start.
          wantedBy = lib.mkIf (peering || dialinBuilder) [ "multi-user.target" ];
          # ssh for `ssh://` and `ssh-ng://` machines and substituters;
          # getent for user and group names through NSS (concern 20).
          path = [
            config.programs.ssh.package
            pkgs.getent
          ];
          # As nixpkgs' nix-daemon.nix: `nix.envVars`, the CA bundle and the
          # proxy (concern 246); ekabuild's own variables win.
          environment =
            {
              # Concern 470: glibc gives each thread that allocates under
              # contention its own arena (up to 8 per core) and returns
              # little of a non-main arena's freed memory, so the ingest
              # pipeline's transient buffers (chunks, zstd contexts, pack
              # records) on the daemon's many short-lived threads left RSS
              # growing ~25 MB/min in the soak while the live heap stayed
              # flat. Two arenas keep RSS flat at no measured throughput
              # cost. `envVars` can override it.
              MALLOC_ARENA_MAX = "2";
            }
            // awsCredentialEnv
            // cfg.envVars
            // {
              CURL_CA_BUNDLE = config.security.pki.caBundle;
            }
            // config.networking.proxy.envVars
            // {
            NIX_STORE_DIR = cfg.storeDir;
            NIX_STATE_DIR = cfg.stateDir;
            NIX_LOG_DIR = cfg.logDir;
            NIX_CONF_DIR = "/etc/ekabuild";
            NIX_DAEMON_SOCKET_PATH = cfg.socketPath;
            EKABUILD_STATE_DIR = cfg.ekabuildStateDir;
            # /tmp is the host's, read-only (concern 234).
            TMPDIR = "${cfg.ekabuildStateDir}/tmp";
            # No user configuration: a daemon's dotfiles should not change its
            # policy (docs/concerns.md #2).
            NIX_USER_CONF_FILES = "";
          };
          serviceConfig = {
            # Root-only secrets (concern 247): see `credentialSettings`.
            LoadCredential = map (c: "${c.name}:${c.path}") fileCredentials;
            # systemd refuses an empty value; a netrc comment (no
            # credentials), and for a key no valid key.
            SetCredential = map (c: "${c.name}:#missing") fileCredentials;
            # As root ("+"): the key file may be root-only; the copy is the
            # daemon user's, 0600, as `load_node_key` requires.
            ExecStartPre = lib.mkIf (cfg.peer.nodeKeyFile != null) [
              "+${pkgs.coreutils}/bin/install -D -m 0600 -o ${cfg.user} -g ${cfg.group} ${lib.escapeShellArg cfg.peer.nodeKeyFile} ${lib.escapeShellArg nodeKeyPath}"
            ];
            ExecStart = lib.escapeShellArgs (
              [
                (lib.getExe' cfg.package "ekabuildd")
                "--coexistence"
                cfg.coexistence
                # nix.conf and NIX_CONFIG only: no dotfiles of the daemon
                # user change daemon policy (docs/concerns.md #2).
                "--config-profile"
                "system"
                # The daemon serves the local store. Owner mode sets
                # `store = daemon` in nix.conf for clients (so root never
                # opens the local store behind the fence); the daemon reads
                # that file too and, since concern 253, honours `store`, so
                # pin what it serves. Upstream's nix-daemon cannot serve
                # `store = daemon` either; NixOS never sets it for it.
                "--store"
                "local"
              ]
              ++ cfg.extraArgs
            );
            User = cfg.user;
            Group = cfg.group;
            SupplementaryGroups = cfg.extraGroups;
            # Not DynamicUser: the store owner must be a stable uid
            # (privilege-model.md §2.4).
            DynamicUser = false;
            Restart = "on-failure";
            # SIGTERM to the daemon; leftover build helpers get SIGKILL.
            KillMode = "mixed";
            # A dial-in builder drains on SIGTERM (its orchestrator's
            # running builds finish) before it exits.
            TimeoutStopSec = lib.mkIf dialinBuilder dialinStopTimeout;
            UMask = "0022";
            LimitNOFILE = 1048576;

            # cgroups: the service cgroup is delegated for per-build cgroups;
            # the daemon itself lives in `DelegateSubgroup` (design §4.4).
            Delegate = "yes";
            DelegateSubgroup = cfg.delegateSubgroup;

            # The fence fd survives restarts in the fd store (Decision 18,
            # coexistence.md §7.1 step 4): ekabuildd sends it after taking
            # the fence (`FDSTORE=1`, `FDNAME=ekabuild-fence`) and adopts it
            # from LISTEN_FDNAMES on the next start.
            # The build user namespace (`buildUsers = "subuid"`) is kept
            # the same way (`FDNAME=ekabuild-userns`).
            FileDescriptorStoreMax = lib.mkIf usesFdStore 8;
            # `restart`: kept across restarts (`systemctl restart`, and
            # `Restart=on-failure` after a crash), released when the unit is
            # stopped, so stopping ekabuild (e.g. switching back to the C++
            # daemon) also drops the fence (concern 222). A switch that
            # changes the unit restarts it (`stopIfChanged = false` below)
            # instead of stop-then-start, keeping the fence held throughout.
            FileDescriptorStorePreserve = lib.mkIf usesFdStore "restart";
            NotifyAccess = lib.mkIf usesFdStore "main";

            # --- Hardening, compatible with the unprivileged sandbox ---
            # Filesystem view: everything read-only except what the daemon
            # owns, as one mount (see `writableRoot`). ReadWritePaths cannot
            # undo nix.readOnlyStore's ro bind mount; `storeRwView` does
            # (privilege-model.md §2.3, concern 219).
            ProtectSystem = "strict";
            ReadWritePaths =
              (if writableRoot == "/" then writableDirs else [ writableRoot ])
              # NixOS's /nix/store is a separate read-only mount; the unit
              # binds a writable view over it (`storeRwView`), named here so
              # ProtectSystem leaves it writable.
              ++ lib.optional storeRwView cfg.storeDir;
            # ReadWritePaths= cannot make a read-only mount writable: bind
            # ekabuild-store-rw's writable view over the store in the
            # unit's namespace only (concern 219, `vm-owner`).
            BindPaths = lib.mkIf storeRwView [ "${storeRwDir}:${cfg.storeDir}" ];
            # read-only, not yes: indirect GC roots and sandbox-paths may
            # live under /home (privilege-model.md §2.4).
            ProtectHome = "read-only";
            # No PrivateTmp (concern 234): indirect roots such as
            # `nix-build -o /tmp/x/result` must resolve in the daemon's view,
            # or the GC treats their `gcroots/auto` link as stale, removes it
            # and collects the path. Upstream's nix-daemon.service has none.
            # ProtectSystem keeps /tmp read-only; the daemon's own temp
            # files go to TMPDIR in its state dir.
            PrivateTmp = false;
            # The builder runs unprivileged; setuid/fcaps gains are never
            # needed. Ambient capabilities inside the build's user namespace
            # survive NNP. `newuidmap` (subuid build users) runs in the
            # sibling unit ekabuild-userns.service instead (Decision 36).
            NoNewPrivileges = true;
            RestrictRealtime = true;
            ProtectKernelModules = true;
            # Its seccomp filter fails openat2() with ENOSYS (it cannot
            # inspect the mode in `struct open_how`); ekabuild then walks
            # paths with openat(O_NOFOLLOW) per component instead
            # (concern 58). It also applies to builders: creating
            # setuid/setgid files fails with EPERM (upstream's build filter
            # already refuses chmod to those bits), and builders' own
            # openat2() calls see ENOSYS, as under older kernels or Docker.
            # Off by default: builders must see upstream's syscall behaviour
            # (concern 70). ekabuild itself works with it on (concern 58), so
            # admins may opt in via systemd.services.ekabuild.serviceConfig.
            RestrictSUIDSGID = lib.mkDefault false;

            # Deliberately NOT set, because the sandbox needs them:
            # - PrivateUsers: SO_PEERCRED uids from outside the unit's user
            #   namespace would read as the overflow uid, breaking
            #   trusted-users/allowed-users; and it caps the uid map the
            #   sandbox can create (design §4.1).
            PrivateUsers = false;
            # - RestrictNamespaces: stage 1 unshares user, mount, PID, IPC,
            #   UTS, cgroup and network namespaces (design §4.2).
            RestrictNamespaces = false;
            # - ProtectKernelTunables / ProtectKernelLogs / ProtectProc /
            #   ProcSubset: they over-mount parts of /proc, and the kernel
            #   refuses a fresh proc mount in a user namespace when the
            #   existing one is partly hidden (mount_too_revealing), as in
            #   Docker (design §4.4 kernel probe).
            ProtectKernelTunables = false;
            ProtectKernelLogs = false;
            # - ProtectHostname: its seccomp filter blocks sethostname(),
            #   which stage 2 calls in the build's own UTS namespace.
            ProtectHostname = false;
            # - LockPersonality: builds set ADDR_NO_RANDOMIZE and PER_LINUX32
            #   (design §4.2 stage 2 step 4).
            LockPersonality = false;
            # - ProtectControlGroups: makes /sys/fs/cgroup read-only, which
            #   defeats Delegate=yes.
            ProtectControlGroups = false;
            # - PrivateDevices: hides /dev/kvm (the `kvm` feature) and the
            #   host devices bound into the chroot.
            PrivateDevices = false;
            # - ProtectClock: implies a DeviceAllow= list, which turns on the
            #   device cgroup allow-list and denies /dev/kvm (and /dev/ptmx
            #   for build PTYs) to the daemon and its builds.
            ProtectClock = false;
            # - PrivateNetwork: fixed-output derivations reach the host's
            #   network through pasta from the daemon's network namespace
            #   (fod-network, Decision 27), or share it (fod-network = host).
            PrivateNetwork = false;
            # - MemoryDenyWriteExecute, SystemCallFilter,
            #   SystemCallArchitectures, RestrictAddressFamilies,
            #   CapabilityBoundingSet: inherited by every build, they would
            #   break JITs, i686 builds (x86 syscalls), netlink `lo` setup
            #   and the capabilities stage 1 raises in its user namespace,
            #   which execve masks with the bounding set.
          };
        };
      }

      (lib.mkIf subuid {
        users.users.${cfg.user} = {
          subUidRanges = [
            {
              startUid = cfg.subUidRange.start;
              inherit (cfg.subUidRange) count;
            }
          ];
          subGidRanges = [
            {
              startGid = cfg.subUidRange.start;
              inherit (cfg.subUidRange) count;
            }
          ];
        };

        # Decision 36 (docs/m7-design.md D1 (b)): `newuidmap`/`newgidmap`
        # (file capabilities on NixOS, setuid elsewhere) gain nothing under
        # NoNewPrivileges, so this unit, without it, creates the build user
        # namespace (`0 → daemon uid`, the range onto itself) once and serves
        # its fd to the daemon user only (SO_PEERCRED) by SCM_RIGHTS.
        # ekabuildd checks the maps, then keeps the fd in its fd store.
        systemd.services.ekabuild-userns = {
          description = "ekabuild build user namespace (newuidmap)";
          before = [ "ekabuild.service" ];
          unitConfig.RequiresMountsFor = [ cfg.storeDir ];
          serviceConfig = {
            Type = "notify";
            ExecStart = lib.escapeShellArgs [
              (lib.getExe' cfg.package "ekabuild-sandbox")
              "--userns-serve"
              usernsSocket
              idRange
              idRange
            ];
            User = cfg.user;
            Group = cfg.group;
            RuntimeDirectory = "ekabuild-userns";
            RuntimeDirectoryMode = "0700";
            Restart = "on-failure";
            # The whole point: newuidmap must gain CAP_SETUID/CAP_SETGID.
            NoNewPrivileges = false;
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateNetwork = true;
            RestrictAddressFamilies = [ "AF_UNIX" ];
            RestrictNamespaces = "user";
            ProtectKernelModules = true;
            ProtectKernelLogs = true;
            ProtectControlGroups = true;
            RestrictRealtime = true;
            LockPersonality = true;
            MemoryDenyWriteExecute = true;
            SystemCallArchitectures = "native";
          };
        };
      })

      (lib.mkIf cfg.apparmor.enable {
        security.apparmor.policies.ekabuildd.profile =
          builtins.replaceStrings
            [ "@{ekabuild_bin} = /usr/bin /usr/local/bin /usr/libexec/ekabuild /opt/ekabuild/bin /nix/store/*/bin" ]
            [ "@{ekabuild_bin} = ${cfg.package}/bin" ]
            (builtins.readFile ./apparmor/ekabuildd);
      })

      (lib.mkIf cfg.rootsDaemon.enable {
        # Upstream's roots daemon (`nix store roots-daemon`), as root, only
        # for the daemon user. Socket-activated like nix-daemon.socket. With
        # `permanentRoots`, ekabuild's `ekabuild-roots` (same protocol, plus
        # permanent roots; concern 221).
        systemd.sockets.ekabuild-roots = {
          description = "Nix GC roots daemon socket for ekabuild";
          wantedBy = [ "sockets.target" ];
          before = [ "ekabuild.service" ];
          socketConfig = {
            ListenStream = "${rootsSocketDir}/socket";
            SocketUser = cfg.user;
            SocketGroup = cfg.group;
            SocketMode = "0600";
            DirectoryMode = "0755";
            FileDescriptorName = "nix-roots-daemon.socket";
          };
        };
        systemd.services.ekabuild-roots = {
          description = "Nix GC roots daemon for ekabuild";
          requires = [ "ekabuild-roots.socket" ];
          after = [ "ekabuild-roots.socket" ];
          environment = {
            NIX_STORE_DIR = cfg.storeDir;
            NIX_STATE_DIR = cfg.stateDir;
            NIX_REMOTE = "";
          };
          serviceConfig =
            rootsHardening
            // {
              # Reads every process's /proc/<pid>/{exe,cwd,fd,maps,environ}
              # (CAP_SYS_PTRACE: ptrace read access to other users'
              # processes); `ekabuild-roots` also reads root links in
              # directories such as /root or 0700 homes (lstat and readlink
              # only; CAP_DAC_READ_SEARCH: read and search permission
              # checks bypassed, nothing else).
              CapabilityBoundingSet = [
                "CAP_SYS_PTRACE"
                "CAP_DAC_READ_SEARCH"
              ];
            }
            // (
              if cfg.rootsDaemon.permanentRoots then
                {
                  ExecStart = lib.escapeShellArgs [
                    (lib.getExe' cfg.package "ekabuild-roots")
                    "--store-dir"
                    cfg.rootsDaemon.storeDir
                    "--state-dir"
                    cfg.stateDir
                  ]
                  # A relocated store: processes run from the physical
                  # dir too (concern 36).
                  + lib.optionalString (cfg.rootsDaemon.storeDir != cfg.storeDir) (
                    " "
                    + lib.escapeShellArgs [
                      "--real-store-dir"
                      cfg.storeDir
                    ]
                  );
                  # Not root (Decision 37 (a)): a dynamic user holding just
                  # the two capabilities; nothing on the file system is
                  # writable to it (the socket comes from systemd).
                  DynamicUser = true;
                  AmbientCapabilities = [
                    "CAP_SYS_PTRACE"
                    "CAP_DAC_READ_SEARCH"
                  ];
                  MemoryDenyWriteExecute = true;
                  SystemCallFilter = [
                    "@system-service"
                    "~@privileged @resources"
                  ];
                }
              else
                {
                  # Upstream's, as root within the bounding set (it opens
                  # the local store).
                  ExecStart = lib.escapeShellArgs [
                    (lib.getExe' cfg.rootsDaemon.package "nix")
                    "--extra-experimental-features"
                    "nix-command local-overlay-store"
                    "store"
                    "roots-daemon"
                    "--store"
                    "local"
                  ];
                }
            );
        };
      })

      (lib.mkIf storeRwView {
        systemd.services.ekabuild-store-rw = {
          description = "Writable view of the read-only /nix/store for ekabuild";
          # Early (the idmapped view needs it before sysinit.target), and
          # never bounced by a switch: a stop would stop ekabuild.service,
          # which requires it, and release the fence (concern 222).
          unitConfig.DefaultDependencies = false;
          after = [ "local-fs.target" ];
          before = [
            "sysinit.target"
            "shutdown.target"
            "ekabuild.service"
          ];
          conflicts = [ "shutdown.target" ];
          restartIfChanged = false;
          unitConfig.RequiresMountsFor = [ cfg.storeDir ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = [
              "${pkgs.coreutils}/bin/mkdir -p ${storeRwDir}"
              "${pkgs.util-linux}/bin/mount --bind ${cfg.storeDir} ${storeRwDir}"
              "${pkgs.util-linux}/bin/mount -o remount,bind,rw ${storeRwDir}"
            ];
            # At shutdown systemd's own mount unit for it may unmount it
            # first; lazily, as it is the daemon's view of the store.
            ExecStop = "${pkgs.runtimeShell} -c '${pkgs.util-linux}/bin/mountpoint -q ${storeRwDir} && ${pkgs.util-linux}/bin/umount -l ${storeRwDir} || true'";
          };
        };
        systemd.services.ekabuild = {
          requires = [ "ekabuild-store-rw.service" ];
          after = [ "ekabuild-store-rw.service" ];
        };
      })

      # The root-owned view (concern 256, `ownerStoreView`). Mounted before
      # sysinit.target, so every service, login and timer sees it from
      # boot on; mount propagation shows it to namespaces made earlier
      # too. ekabuild.service requires it and is ordered after it, so the
      # daemon's namespace is always set up after the view exists (its own
      # writable bind then lies on top; a view mounted under a running
      # daemon would propagate over that and fail its writes with EROFS),
      # and a restart of the view restarts the daemon too.
      (lib.mkIf storeView {
        systemd.services.ekabuild-store-view = {
          description = "Root-owned (idmapped) view of the ekabuild-owned ${cfg.storeDir}";
          wantedBy = [ "sysinit.target" ];
          requires = [ "ekabuild-store-rw.service" ];
          after = [
            "ekabuild-store-rw.service"
            "local-fs.target"
            # The daemon user and group, when not created by activation.
            "systemd-sysusers.service"
            "userborn.service"
          ];
          before = [
            "sysinit.target"
            "shutdown.target"
            "ekabuild.service"
          ];
          conflicts = [ "shutdown.target" ];
          unitConfig = {
            DefaultDependencies = false;
            RequiresMountsFor = [ cfg.storeDir ];
          };
          # A switch never re-mounts it (that would stop the daemon); a
          # configuration without it stops it (the rollback).
          restartIfChanged = false;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${storeViewScript} start";
            ExecStop = "${storeViewScript} stop";
          };
        };
        systemd.services.ekabuild = {
          requires = [ "ekabuild-store-view.service" ];
          after = [ "ekabuild-store-view.service" ];
        };
      })

      (lib.mkIf ownerTakesNixDaemon {
        # A root C++ `LocalStore` (e.g. `nix-store --store local`, which the
        # fence then blocks) re-owns the store dir to root:<build-users-group>
        # 1775 in its constructor, before it waits for big-lock; as a member
        # of that group the daemon user can still create entries
        # (concern 220, `vm-owner`).
        # (NixOS's nix module creates `nixbld` and defaults the setting to
        # it without always defining it in nix.settings.)
        users.users.${cfg.user}.extraGroups =
          let
            g = config.nix.settings.build-users-group or "nixbld";
          in
          lib.optional (g != "") g;
        # The nix package's tmpfiles.d (still installed with nix.enable)
        # set /nix/var/nix/builds to root 0755 on every switch: build
        # elsewhere (concern 220).
        services.ekabuild.settings.build-dir = lib.mkDefault "${cfg.stateDir}/ekabuild-builds";
        systemd.tmpfiles.rules = [ "d ${cfg.stateDir}/ekabuild-builds 0755 ${cfg.user} ${cfg.group} 7d" ];
        # Socket handover (coexistence.md §7.3): unit -> /dev/null.
        systemd.services.nix-daemon.enable = false;
        systemd.sockets.nix-daemon.enable = false;
        systemd.sockets.ekabuild.conflicts = [ "nix-daemon.socket" ];
        systemd.services.ekabuild.conflicts = [ "nix-daemon.service" ];
        # Root `nix` must not open the local store (Decision 2).
        nix.settings.store = lib.mkDefault "daemon";
      })
    ]
  );
}

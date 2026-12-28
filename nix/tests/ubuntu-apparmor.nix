# M7a rootless CI on a real distribution (docs/m7-design.md D3 (b),
# Decision 36, concern 195): the Ubuntu 24.04 cloud image, booted with its own
# kernel under qemu (KVM, offline after the one-time image fetch), where
# `kernel.apparmor_restrict_unprivileged_userns = 1` is the default.
#
# The guest gets ekabuild, the pinned C++ client and their closures as a
# squashfs mounted on /nix/store, and a NoCloud seed whose `runcmd` runs
# `guest.sh` as root (output on the serial console, then poweroff). There a
# normal user (`useradd`, so Ubuntu's own /etc/subuid range) runs ekabuildd
# (relocated store under /var/ekb, sockets per mode) and builds:
#
# 1. without the profile: the restriction is in force (`unshare -Ur` fails)
#    and ekabuild's sandbox cannot work (daemon or build fails, for
#    `single` and `subuid`);
# 2. with nix/apparmor/ekabuildd loaded by Ubuntu's `apparmor_parser -r`
#    (unchanged; its default attachment covers /nix/store/*/bin): a
#    sandboxed build succeeds with `build-uid-broker = single` and with
#    `subuid` (`build-userns-spawn`; Ubuntu's setuid newuidmap, or the
#    nixpkgs one made setuid when `uidmap` is not installed), the subuid
#    build in the user's range with store inputs as 65534; the daemon runs
#    under the `ekabuildd` profile and the builder under
#    `ekabuild-sandbox`. Whether a builder can mount in a nested user
#    namespace of its own is recorded, not required (concern 237).
#
#   nix build .#checks.x86_64-linux.ubuntu-apparmor -L   # KVM, ~3 min
#
# `$out/serial.log` is the guest's console; `$out/results` its `EKB:` lines.
{
  lib,
  runCommand,
  callPackage,
  fetchurl,
  writeText,
  path,
  qemu_kvm,
  xorriso,
  coreutils,
  util-linux,
  shadow,
  bash,
  ekabuild,
  nix-cli,
}:

let
  # The one approved network fetch (Decision 36, D3 (b)). Ubuntu prunes old
  # release directories; the fixed-output path stays in the local store.
  image = fetchurl {
    url = "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img";
    hash = "sha256-zoqs/FHcomKO34eQEzbyHQRDu5lh2FI+cn8z12wsd+I=";
  };

  testNix = writeText "ubuntu-apparmor-test.nix" ''
    { salt }:
    derivation {
      name = "probe-''${salt}";
      system = builtins.currentSystem;
      builder = "${bash}/bin/bash";
      PATH = "${coreutils}/bin:${util-linux}/bin";
      inherit salt;
      depFile = derivation {
        name = "dep";
        system = builtins.currentSystem;
        builder = "${bash}/bin/bash";
        args = [ "-c" "echo dependency > $out" ];
      };
      args = [ "-euc" '''
        mkdir $out
        echo "uid=$(id -u) gid=$(id -g) store=$(stat -c %u:%g $depFile)" > $out/id
        read -r inner outer count < /proc/self/uid_map
        echo "$inner $outer $count" > $out/uid_map
        cat /proc/self/attr/current > $out/label 2>&1 || true
        if unshare -Urm sh -c 'mount -t tmpfs none /tmp' 2> $out/nested-err; then
          echo nested=yes > $out/nested
        else
          echo nested=no > $out/nested
        fi
      ''' ];
    }
  '';

  guest = writeText "ubuntu-apparmor-guest.sh" ''
    # Runs as root in the Ubuntu guest; every result line starts with "EKB:".
    set -u
    say() { echo "EKB: $*"; }
    E=${ekabuild}/bin
    N=${nix-cli}/bin
    say kernel "$(uname -r)"
    say os "$(. /etc/os-release; echo "$PRETTY_NAME")"
    say restrict "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>&1)"
    say apparmor "$(cat /sys/module/apparmor/parameters/enabled)"
    useradd -m eka
    say subuid "$(grep '^eka:' /etc/subuid)"
    say subgid "$(grep '^eka:' /etc/subgid)"
    if [ -u /usr/bin/newuidmap ] || getcap /usr/bin/newuidmap 2>/dev/null | grep -q cap_setuid; then
      say newuidmap ubuntu
    else
      install -m 4755 -o root ${shadow}/bin/newuidmap ${shadow}/bin/newgidmap /usr/local/bin/
      say newuidmap nixpkgs-setuid
    fi
    install -d -o eka -g eka /var/ekb /var/ekb/client
    as_eka() { runuser -u eka -- env -i HOME=/home/eka PATH=/usr/local/bin:/usr/bin:/bin "$@"; }
    if as_eka unshare -Ur true 2> /tmp/unshare.err; then
      say control-unshare ok
    else
      say control-unshare "refused: $(head -c 200 /tmp/unshare.err)"
    fi

    pass=1
    # run PHASE MODE EXPECT(ok|fail)
    run() {
      local phase=$1 mode=$2 expect=$3 d=/var/ekb/$1-$2 got=fail pid out
      install -d -o eka -g eka "$d" "$d/etc"
      {
        echo "build-users-group ="
        echo "sandbox = true"
        echo "sandbox-fallback = false"
        echo "extra-sandbox-paths = /nix/store"
        echo "substituters ="
        echo "experimental-features = nix-command"
        echo "build-uid-broker = $mode"
        [ "$mode" = subuid ] && echo "build-userns-spawn = true"
      } > "$d/etc/nix.conf"
      as_eka NIX_CONF_DIR="$d/etc" NIX_STORE_DIR=/var/ekb/store NIX_STATE_DIR="$d/state" \
        NIX_LOG_DIR="$d/log" EKABUILD_STATE_DIR="$d/state/ekabuild" EKABUILD_LOG=info \
        NIX_DAEMON_SOCKET_PATH="$d/socket" \
        "$E/ekabuildd" --coexistence isolated > "$d/daemon.log" 2>&1 &
      pid=$!
      for _ in $(seq 100); do
        [ -S "$d/socket" ] && break
        kill -0 $pid 2>/dev/null || break
        sleep 0.2
      done
      if [ -S "$d/socket" ]; then
        say "$phase $mode labels" "$(ps -u eka -o label=,comm= | tr '\n' ';')"
        if [ "$phase" = profile ] && ! ps -u eka -o label=,comm= | grep -q '^ekabuildd (unconfined) *ekabuildd'; then
          say "$phase $mode daemon not under the ekabuildd profile"
          pass=
        fi
        if out=$(as_eka NIX_REMOTE="unix://$d/socket" NIX_STORE_DIR=/var/ekb/store \
            NIX_STATE_DIR=/var/ekb/client NIX_CONF_DIR="$d/etc" \
            "$N/nix-build" --no-out-link --argstr salt "$phase-$mode" ${testNix} 2> "$d/build.err"); then
          got=ok
          say "$phase $mode id" "$(cat "$out/id")"
          say "$phase $mode uid_map" "$(cat "$out/uid_map")"
          say "$phase $mode builder-label" "$(cat "$out/label")"
          if [ "$phase" = profile ] && ! grep -q '^ekabuild-sandbox (unconfined)' "$out/label"; then
            say "$phase $mode builder not under the ekabuild-sandbox profile"
            pass=
          fi
          say "$phase $mode nested-userns" "$(cat "$out/nested") $(head -c 200 "$out/nested-err")"
          say "$phase $mode output-owner" "$(stat -c %U "$out")"
        else
          say "$phase $mode build-error" "$(grep -v '^ *$' "$d/build.err" | grep -iE 'error|denied|not permitted|namespace' | head -n 4 | tr '\n' ' ')"
        fi
      else
        say "$phase $mode daemon-error" "$(tail -n 3 "$d/daemon.log" | tr '\n' ' ')"
      fi
      say "$phase $mode daemon-apparmor-hint" "$(grep -i apparmor "$d/daemon.log" | head -n 2 | tr '\n' ' ')"
      say "$phase $mode subuid-line" "$(grep -o 'per-build subuids.*' "$d/daemon.log" | head -n 1)"
      # ($pid is runuser's; stop the daemon itself.)
      pkill -u eka -x ekabuildd; wait $pid 2>/dev/null
      say "$phase $mode result $got (expected $expect)"
      [ "$got" = "$expect" ] || pass=
      # Later checks on the subuid build's identity.
      if [ "$got" = ok ] && [ "$mode" = subuid ]; then
        local outer base count
        outer=$(cut -d' ' -f2 "$out/uid_map")
        base=$(grep '^eka:' /etc/subuid | cut -d: -f2)
        count=$(grep '^eka:' /etc/subuid | cut -d: -f3)
        if [ "$outer" -ge "$base" ] && [ "$outer" -lt $((base + count)) ] \
            && grep -q 'store=65534:65534' "$out/id"; then
          say "$phase subuid identity ok"
        else
          say "$phase subuid identity WRONG"
          pass=
        fi
      fi
    }

    run noprofile single fail
    run noprofile subuid fail

    cp ${../apparmor/ekabuildd} /etc/apparmor.d/ekabuildd
    if apparmor_parser -r /etc/apparmor.d/ekabuildd 2> /tmp/aa.err; then
      say profile loaded "$(grep -E '^ekabuild' /sys/kernel/security/apparmor/profiles | tr '\n' ' ')"
    else
      say profile parse-error "$(cat /tmp/aa.err)"
      pass=
    fi
    run profile single ok
    run profile subuid ok

    if [ -n "$pass" ]; then say RESULT pass; else say RESULT fail; fi
  '';

  squashfs = callPackage (path + "/nixos/lib/make-squashfs.nix") {
    storeContents = [
      ekabuild
      nix-cli
      guest
      testNix
      shadow
      util-linux
      coreutils
      bash
    ];
    comp = "zstd";
  };

  userData = writeText "user-data" ''
    #cloud-config
    package_update: false
    package_upgrade: false
    runcmd:
      - [ bash, -c, "mkdir -p /nix/store && mount -t squashfs -o ro /dev/vdb /nix/store && bash ${guest} > /dev/ttyS0 2>&1; poweroff" ]
  '';
  metaData = writeText "meta-data" ''
    instance-id: ekabuild-ubuntu-apparmor
    local-hostname: ekabuild-ubuntu
  '';
in
runCommand "ekabuild-ubuntu-apparmor"
  {
    nativeBuildInputs = [
      qemu_kvm
      xorriso
    ];
    requiredSystemFeatures = [ "kvm" ];
    passthru = { inherit image squashfs; };
  }
  ''
    mkdir -p $out seed
    cp ${userData} seed/user-data
    cp ${metaData} seed/meta-data
    xorriso -as genisoimage -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data 2> /dev/null
    qemu-img create -f qcow2 -F qcow2 -b ${image} disk.qcow2 8G
    timeout 1500 qemu-system-x86_64 -machine accel=kvm -cpu host -smp 2 -m 2048 \
      -display none -no-reboot -serial file:$out/serial.log -monitor none \
      -nic user,model=virtio-net-pci \
      -drive file=disk.qcow2,if=virtio,format=qcow2 \
      -drive file=${squashfs},if=virtio,format=raw,readonly=on \
      -drive file=seed.iso,if=virtio,format=raw,readonly=on || echo "qemu exited with $?"
    grep -a 'EKB:' $out/serial.log | tr -d '\r' > $out/results || true
    cat $out/results
    grep -q 'EKB: RESULT pass' $out/results
  ''

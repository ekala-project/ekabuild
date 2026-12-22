# The daemon shim handed to upstream's functional tests as `test-daemon`.
#
# Upstream runs `$NIX_DAEMON_PACKAGE/bin/nix daemon …` (and `nix daemon
# --version` for version gates) from `tests/functional/common/functions.sh`.
# The shim forwards those invocations to a backend daemon:
#
# - control run: the C++ daemon of the same pinned Nix (backend = nix-cli),
#   which must be green before ekabuild's results mean anything;
# - ekabuild run (M2+): `ekabuildd`, still reporting the pinned version so
#   upstream's version gates don't skip tests.
{
  lib,
  runCommand,
  backend,
  name ? "ekabuild-test-daemon-shim",
}:

runCommand name
  {
    inherit (backend) version;
    passthru = { inherit backend; };
    meta.description = "Daemon shim for upstream Nix functional tests";
  }
  ''
    mkdir -p $out/bin
    for b in nix nix-daemon; do
      cat > $out/bin/$b <<SH
    #!/bin/sh
    exec ${lib.getExe' backend "$b"} "\$@"
    SH
      chmod +x $out/bin/$b
    done
  ''

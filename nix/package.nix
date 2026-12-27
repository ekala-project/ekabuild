# The ekabuild workspace as a Nix package: `ekabuildd`, `ekabuild-store-check`
# and the other workspace binaries (`ekabuild-conformance`, …).
#
# Tests are not run here: the golden tests read upstream data from
# `$EKABUILD_NIX_SRC`, and the workspace's own gate is `cargo test` in a dev
# shell (see CLAUDE.md).
{
  lib,
  rustPlatform,
  pkg-config,
  # Upstream's `SANDBOX_SHELL`: the default `sandbox-paths` entry
  # `/bin/sh=<this>` (overridable at run time with EKABUILD_SANDBOX_SHELL).
  busybox-sandbox-shell,
  # `pasta` for fixed-output builds (`fod-network`, Decision 27; pasta is
  # its default): the default `pasta-path` (overridable at run time with
  # EKABUILD_PASTA).
  passt,
}:

let
  root = ../.;
in
rustPlatform.buildRustPackage {
  pname = "ekabuild";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ pkg-config ];

  env.EKABUILD_SANDBOX_SHELL = "${busybox-sandbox-shell}/bin/busybox";
  env.EKABUILD_PASTA = "${passt}/bin/pasta";

  doCheck = false;

  meta = {
    description = "A Rust nix-daemon with a block content-addressed store";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "ekabuildd";
    platforms = lib.platforms.linux;
  };
}

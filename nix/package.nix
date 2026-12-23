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

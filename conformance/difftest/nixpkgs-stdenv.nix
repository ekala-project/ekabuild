# The stdenv bootstrap chain of the flake's pinned nixpkgs as a
# differential test (docs/m3-design.md §8 item 5b, concern 99): `stdenv`
# and `hello`, run through `ekabuild-difftest --nixpkgs-sample FILE
# --chain` (flake app `difftest-stdenv`). In chain mode the whole
# derivation closure is built by the C++ daemon of the pin and by
# ekabuildd on fresh relocated stores; only the outputs of fixed-output
# derivations (the bootstrap-tools tarballs and the sources) are
# substituted, so every stage from the bootstrap tools on is built twice
# and compared per derivation (status, narHash, narSize, references).
#
# `knownNonReproducible` names derivations (by name, e.g. "foo-1.0", or by
# drv base name) whose outputs differ between two builds by the C++ daemon
# itself (`--check-mismatches`).
{
  nixpkgs,
  system ? builtins.currentSystem,
}:

let
  pkgs = import nixpkgs {
    inherit system;
    config = { };
    overlays = [ ];
  };

  packages = {
    inherit (pkgs) stdenv hello;
  };
in
{
  inherit packages;

  manifest = {
    names = builtins.attrNames packages;
    # python-3.14.4: `bin/python3.14` embeds the build's wall-clock time
    # (`Py_GetBuildInfo`, e.g. "20:25:07"): the C++ daemon's own `--check`
    # differs, and cache.nixos.org has a third narHash (2026-12-28).
    knownNonReproducible = [ "python-3.14.4" ];
  };
}

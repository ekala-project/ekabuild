{
  description = "ekabuild: a Rust nix-daemon with a block content-addressed store";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/c8f90650c15282fa8656a041bfbbd2403997a9a7";
    # Upstream Nix, pinned to the release ekabuild conforms to. Supplies the
    # golden protocol vectors and the functional test suite (LGPL-2.1, used
    # only as test inputs). Keep in sync with EKABUILD_NIX_SRC.
    nix-upstream.url = "github:NixOS/nix/2984107c252701cd23103cdc6b8ac2b229ebe7a9";
  };

  outputs =
    {
      self,
      nixpkgs,
      nix-upstream,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            pkg-config
          ];
          # Upstream Nix source used for golden protocol vectors and the
          # functional test suite (LGPL-2.1 data, read at test time only).
          # Defaults to a sibling checkout; override to point elsewhere.
          shellHook = ''
            export EKABUILD_NIX_SRC="''${EKABUILD_NIX_SRC:-$PWD/../nix}"
          '';
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);

      checks = forAllSystems (
        pkgs:
        let
          upstream = nix-upstream.packages.${pkgs.stdenv.hostPlatform.system};
          shim = backend: pkgs.callPackage ./conformance/upstream/shim.nix { inherit backend; };
        in
        {
          # Upstream's functional tests with the C++ daemon of the same pin
          # behind the shim. Must stay green; it validates the harness.
          conformance-control = upstream.nix-functional-tests.override {
            pname = "ekabuild-conformance-control";
            test-daemon = shim upstream.nix-cli;
          };
        }
      );
    };
}

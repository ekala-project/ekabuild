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

      packages = forAllSystems (pkgs: rec {
        ekabuild = pkgs.callPackage ./nix/package.nix { };
        default = ekabuild;
      });

      checks = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          conformance =
            backend:
            pkgs.callPackage ./nix/conformance.nix {
              inherit backend;
              upstream = nix-upstream.packages.${system};
              ekabuild = self.packages.${system}.ekabuild;
            };
        in
        {
          # Upstream's functional tests against the C++ daemon of the same
          # pin behind the shim, with overrides.sh applied. Must stay green
          # (match expectations.toml exactly); it validates the harness.
          # The raw meson log is `conformance-control.testlog`.
          conformance-control = (conformance "control").check;

          # The same suite against ekabuildd, gated on expectations.toml.
          # The raw meson log is `conformance-ekabuild.testlog`.
          conformance-ekabuild = (conformance "ekabuild").check;
        }
      );
    };
}

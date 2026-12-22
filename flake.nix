{
  description = "ekabuild: a Rust nix-daemon with a block content-addressed store";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/c8f90650c15282fa8656a041bfbbd2403997a9a7";
  };

  outputs =
    { self, nixpkgs }:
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
    };
}

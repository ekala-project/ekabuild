{ nixpkgs }:
let
  pkgs = import nixpkgs { system = "x86_64-linux"; config = {}; overlays = []; };
  attrs = {
    stdenv = pkgs.stdenv; firefox = pkgs.firefox; thunderbird = pkgs.thunderbird;
    libreoffice = pkgs.libreoffice; gimp = pkgs.gimp; vscodium = pkgs.vscodium;
    git = pkgs.git; python3 = pkgs.python3; nodejs = pkgs.nodejs; rustc = pkgs.rustc;
    cargo = pkgs.cargo; gcc = pkgs.gcc; systemd = pkgs.systemd; linux = pkgs.linux;
    openssh = pkgs.openssh; curl = pkgs.curl; neovim = pkgs.neovim;
    konsole = pkgs.kdePackages.konsole; gnome-terminal = pkgs.gnome-terminal;
    nixos-rebuild = pkgs.nixos-rebuild;
  };
  try = v: let r = builtins.tryEval (builtins.unsafeDiscardStringContext v.outPath); in if r.success then r.value else null;
in builtins.mapAttrs (n: v: try v) attrs

# A minimal NixOS system, instantiated by bench.sh from a nixpkgs checkout:
# the "cold NixOS eval" shape (thousands of .drv writes, hundreds of path
# imports) of docs/m7-design.md §7 item 1, offline.
{ nixpkgs }:
(import (nixpkgs + "/nixos/lib/eval-config.nix") {
  system = "x86_64-linux";
  modules = [
    {
      boot.loader.grub.enable = false;
      fileSystems."/" = {
        device = "/dev/vda";
        fsType = "ext4";
      };
      system.stateVersion = "26.05";
    }
  ];
}).config.system.build.toplevel

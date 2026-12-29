# The ekabuild packages, as an overlay (`overlays.default`; applied to
# ekapkgs by the flake). Also works on nixpkgs.
final: prev: {
  ekabuild = final.callPackage ./package.nix { };
}

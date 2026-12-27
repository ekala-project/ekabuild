# W5 "bump" jobs (docs/m6-design.md §9.4): `n` short builds (`sleep
# run`), job i needing the closure of `paths[i]` (store paths of the new
# channel generation, realised at home). `salt` makes every run's
# derivations new.
{
  busybox,
  paths,
  run ? 5,
  salt ? "0",
}:
let
  utils = builtins.storePath busybox;
in
builtins.listToAttrs (
  builtins.genList (i: {
    name = "job${toString i}";
    value = derivation {
      name = "w5-${salt}-${toString i}";
      system = "x86_64-linux";
      PATH = "${utils}/bin";
      builder = "${utils}/bin/sh";
      input = builtins.storePath (builtins.elemAt paths i);
      args = [
        "-c"
        "test -e $input && sleep ${toString run} && echo $input > $out"
      ];
    };
  }) (builtins.length paths)
)

# The M5 benchmark workloads (docs/m5-design.md §1.3 D1 and §8.3),
# synthetic from a static busybox: run time is `sleep` (the shared host's
# CPU does not skew it), bytes come from /dev/urandom (incompressible, so
# neither side gains from compression). Evaluated in the home VM against
# the store under test.
#
# `salt` (digits) is unique per round and system, and is the derivations'
# "version", so every run is cold while `pname`s stay stable (ekabuildd's
# build-time history keys on them).
{
  busybox,
  salt,
  # Home-only inputs, added to the store under test before the run.
  toolchain ? null,
  src1 ? null,
  src2 ? null,
  big ? [ ],
  # Shape.
  mib ? 200,
  chains ? 2,
  stages ? 3,
  stageSleep ? 5,
  fan ? 200,
  fanSleep ? 1,
}:

let
  utils = builtins.storePath busybox;
  mk =
    name: script: env:
    derivation (
      {
        name = "${name}-${salt}";
        system = "x86_64-linux";
        PATH = "${utils}/bin";
        builder = "${utils}/bin/sh";
        args = [
          "-ec"
          script
        ];
      }
      // env
    );

  # One pipeline: `stages` builds, each reading its predecessor (and the
  # toolchain) and writing `mib` MiB of fresh data; the last one writes a
  # small summary only. Only the last stage is requested.
  chain =
    gen: src: c:
    let
      stage =
        i:
        mk "w${gen}-c${toString c}-s${toString i}"
          ''
            sha256sum $toolchain/data > /dev/null
            sha256sum $src > /dev/null
            if [ -n "$prev" ]; then sha256sum $prev/data > /dev/null; fi
            sleep ${toString stageSleep}
            mkdir $out
            if [ "$last" = 1 ]; then
              # The hash only: a final output does not reference the
              # build-time intermediates.
              { echo chain ${toString c} stage ${toString i}; sha256sum $prev/data | cut -c1-64; } > $out/summary
            else
              head -c ${toString (mib * 1048576)} /dev/urandom > $out/data
            fi
          ''
          (
            {
              toolchain = builtins.storePath toolchain;
              src = builtins.storePath src;
              last = if i == stages then "1" else "0";
            }
            // (if i > 1 then { prev = stage (i - 1); } else { })
          );
    in
    stage stages;

  range = n: builtins.genList (x: x) n;
in
{
  # W1 "pipeline": chains with `mib` MiB intermediates.
  w1 = map (chain "1" src1) (range chains);
  # W2 "second generation": W1 again after a source change (the
  # toolchain is unchanged).
  w2 = map (chain "2" src2) (range chains);
  # W3 "fan-out": `fan` tiny independent builds, all requested.
  w3 = map (
    n: mk "w3-f${toString n}" "sleep ${toString fanSleep}; echo ${toString n} > $out" { }
  ) (range fan);
  # W4 "cold big inputs": one build over a large home-only input closure.
  w4 = mk "w4-big" ''
    for i in $big; do sha256sum $i > /dev/null; done
    sleep ${toString stageSleep}
    echo done > $out
  '' { big = map builtins.storePath big; };
}

# Synthetic workload of the local benchmark (conformance/bench/bench.sh):
#
# - `closure`: a chain of `n` paths, each referring to the previous one,
#   with one larger file (48 KiB to 4.5 MiB, deterministic text) and a few
#   hundred small files each: about the shape of a small runtime closure
#   (the dogfood test's curl: 23 paths, 74 MB; this: 24 paths, ~60 MB).
#   The benchmark builds it
#   once into a seed store, pushes it to a `file://` binary cache, and then
#   times its substitution;
# - `smalls`: `k` tiny builds that each depend on the closure (sandbox
#   setup, registration and log handling dominate).
#
# Builders use a busybox package imported from `busybox` (its `bin/busybox`
# must be static: it runs in the sandbox of a store that has nothing else).
{
  busybox,
  n ? 24,
  k ? 8,
  system ? builtins.currentSystem,
}:

let
  bb = builtins.path {
    path = busybox;
    name = "bench-busybox";
  };

  mk =
    name: script: extra:
    derivation (
      {
        inherit name system;
        builder = "${bb}/bin/busybox";
        args = [
          "sh"
          "-euc"
          script
        ];
        PATH = "${bb}/bin";
      }
      // extra
    );

  # Path i: (i * 37 mod 96 + 1) * 48 KiB of text in one file, 150 + 10 * i
  # small files, and a reference to path i - 1.
  path =
    i:
    mk "bench-${toString i}"
      ''
        b=busybox
        $b mkdir -p "$out/share/files" "$out/lib"
        $b yes "bench path ${toString i} line" | $b head -c $(( (${toString i} * 37 % 96 + 1) * 49152 )) > "$out/lib/data"
        j=0
        while [ $j -lt ${toString (150 + 10 * i)} ]; do
          $b yes "file $j of path ${toString i}" | $b head -c $(( 512 + j * 13 % 3500 )) > "$out/share/files/f$j"
          j=$((j + 1))
        done
        echo "$prev" > "$out/prev"
      ''
      {
        prev = if i == 0 then "" else path (i - 1);
      };

  closure = path (n - 1);

  small =
    j:
    mk "bench-small-${toString j}" ''
      echo "small ${toString j} on $closure" > "$out"
    '' { inherit closure; };
in
{
  inherit closure;
  smalls = map small (builtins.genList (j: j) k);
}

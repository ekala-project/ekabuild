# The soak's build workload (docs/m7-design.md §3.3), evaluated in the VM
# against ekabuildd's store. Every name carries `cycle`, so each cycle
# builds afresh; `soak-stable` is the same every cycle (a cache hit).
#
# - `chain`: 10 derivations in a line; `join`: a fan of 20 joined;
# - `big`: 64 MiB of random bytes (one large file, CAS chunking);
# - `files`: 3000 small files;
# - `refs`: an output referring to a substituted generation's path;
# - `fod`: a fixed-output fetch over HTTP through `pasta` (Decision 27);
# - `compile`: a C program compiled with a substituted `gcc-wrapper`;
# - `failing`: fails on purpose.
{
  busybox,
  cycle ? "0",
  # `refs`: any store path of the current generation.
  genPath ? "",
  # `fod`: URL and base-16 SHA-256 of a file on the cache node.
  fodUrl ? "",
  fodHash ? "",
  fodName ? "soak-fod",
  # `compile`: a gcc-wrapper, bash and coreutils of the current generation.
  cc ? "",
  bash ? "",
  coreutils ? "",
}:

let
  bb = builtins.storePath busybox;
  mk =
    name: script: extra:
    derivation (
      {
        inherit name;
        system = "x86_64-linux";
        builder = "${bb}/bin/sh";
        args = [
          "-c"
          script
        ];
        PATH = "${bb}/bin";
      }
      // extra
    );
  c = cycle;
  chainOf =
    n:
    if n == 0 then
      mk "soak-chain-0-${c}" "mkdir $out; echo 0 > $out/n" { }
    else
      let
        prev = chainOf (n - 1);
      in
      mk "soak-chain-${toString n}-${c}" "mkdir $out; cat $prev/n > $out/prev; echo ${toString n} > $out/n" {
        inherit prev;
      };
  fan = builtins.genList (i: mk "soak-fan-${toString i}-${c}" "echo ${toString i} ${c} > $out" { }) 20;
in
{
  chain = chainOf 9;
  join = mk "soak-join-${c}" "mkdir $out; for f in $fans; do cat $f >> $out/all; done" { fans = fan; };
  big = mk "soak-big-${c}" "head -c 67108864 /dev/urandom > $out" { };
  files = mk "soak-files-${c}" "mkdir -p $out/d; i=0; while [ $i -lt 3000 ]; do echo $i ${c} > $out/d/f$i; i=$((i+1)); done" { };
  stable = mk "soak-stable" "echo stable > $out" { };
  failing = mk "soak-failing-${c}" "echo soak-failing on purpose; exit 1" { };
}
// (
  if genPath != "" then
    {
      refs = mk "soak-refs-${c}" "mkdir $out; ln -s $gen $out/gen; echo $gen > $out/gen-path" {
        gen = builtins.storePath genPath;
      };
    }
  else
    { }
)
// (
  if fodUrl != "" then
    {
      fod = mk fodName "wget -q -O $out ${fodUrl}" {
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = fodHash;
      };
    }
  else
    { }
)
// (
  if cc != "" then
    {
      compile = derivation {
        name = "soak-compile-${c}";
        system = "x86_64-linux";
        builder = "${builtins.storePath bash}/bin/bash";
        PATH = "${builtins.storePath cc}/bin:${builtins.storePath coreutils}/bin";
        args = [
          "-euc"
          ''
            printf '#include <stdio.h>\nint main(void){puts("soak ${c}");return 0;}\n' > m.c
            cc -O2 m.c -o soak
            mkdir -p $out/bin; cp soak $out/bin/; ./soak > $out/ran
          ''
        ];
      };
    }
  else
    { }
)

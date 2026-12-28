# `bench-fairshare` workloads (docs/m7-design.md §5.2): one orchestrator's
# jobs, all requested at once.
#
# - `n` independent fan-out jobs; job i sleeps `lo + (7 i mod (hi - lo + 1))`
#   seconds (1..5 s by default: mean 3 s, the same sequence every round);
# - `chains` pipelines of `stages` stages of `stageRun` seconds, each stage
#   reading its predecessor (W1's shape without the data); only the last
#   stage of each chain is requested.
#
# Every build writes one line `<orch> <job> <boot id> <start> <end>`
# (start and end are the builder's `/proc/uptime`: the sandbox has no
# sub-second `date`; the driver maps them to the builder's clock); a
# stage's output also carries its predecessors' lines. `salt` makes every
# run's derivations new.
{
  busybox,
  orch,
  salt,
  n ? 0,
  lo ? 1,
  hi ? 5,
  chains ? 0,
  stages ? 3,
  stageRun ? 5,
}:
let
  utils = builtins.storePath busybox;
  mod = a: b: a - (a / b) * b;
  record = job: run: ''
    read u _ < /proc/uptime
    sleep ${toString run}
    read v _ < /proc/uptime
    read boot < /proc/sys/kernel/random/boot_id
    echo "${orch} ${job} $boot $u $v" >> $out
  '';
  mk =
    name: script: env:
    derivation (
      {
        name = "fs-${orch}-${salt}-${name}";
        system = "x86_64-linux";
        PATH = "${utils}/bin";
        builder = "${utils}/bin/sh";
        args = [
          "-c"
          script
        ];
      }
      // env
    );
  fan = builtins.genList (
    i:
    let
      job = "f${toString i}";
    in
    {
      name = job;
      value = mk job (record job (lo + mod (7 * i) (hi - lo + 1))) { };
    }
  ) n;
  stage =
    c: s:
    let
      job = "c${toString c}s${toString s}";
    in
    if s == 0 then
      mk job (record job stageRun) { }
    else
      mk job ("cat $prev > $out\n" + record job stageRun) { prev = stage c (s - 1); };
  pipes = builtins.genList (c: {
    name = "c${toString c}";
    value = stage c (stages - 1);
  }) chains;
in
builtins.listToAttrs (fan ++ pipes)

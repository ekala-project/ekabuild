# The activity-stream scenario (`conformance/activity/run.sh`, concerns 66
# and 235): what `nix build --log-format internal-json -v` shows of a
# request with substitutions, builds, a post-build hook and a failure.
#
# Plain `derivation`s, as `conformance/difftest/default.nix`: builders run a
# host `bash` with a host coreutils on `PATH`, outside the test store.
#
# Attributes:
#
# - `cache`: the paths `run.sh` pushes to the HTTP binary cache first
#   (`substA`, and `substB`, which refers to it);
# - `top`: two builds on top of a substituted closure (`build1`, then
#   `build2`, which needs `build1` and `substB`);
# - `fail`: a build that fails after printing a line.
{
  shell,
  coreutils,
  system ? builtins.currentSystem,
}:

let
  mk =
    name: script:
    derivation {
      inherit name system;
      builder = shell;
      args = [
        "-euc"
        script
      ];
      PATH = "${coreutils}/bin";
    };

  # Incompressible, so the download takes several reads (progress).
  substA = mk "act-subst-a" ''
    head -c 400000 /dev/urandom > "$out"
  '';
  substB = mk "act-subst-b" ''
    mkdir "$out"
    echo ${substA} > "$out/ref"
  '';

  build1 = mk "act-build-1" ''
    echo "first line"
    echo '@nix {"action":"setPhase","phase":"buildPhase"}'
    echo "second line" >&2
    echo 1 > "$out"
  '';
  build2 = mk "act-build-2" ''
    echo "using ${build1} and ${substB}"
    echo '@nix {"action":"setPhase","phase":"installPhase"}'
    sleep 1
    echo "done"
    echo 2 > "$out"
  '';

  fail = mk "act-fail" ''
    echo "about to fail"
    exit 1
  '';
in
{
  cache = [
    substA
    substB
  ];
  top = build2;
  inherit fail;
}

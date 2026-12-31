# `nix run .#fuzz -- …`: coverage-guided fuzzing of the decoders with
# cargo-fuzz (Decision 42 (a), docs/fuzzing.md). Runs in the checkout it is
# started from (the `fuzz/` workspace builds against `crates/`), with this
# nixpkgs' stable toolchain: cargo-fuzz needs nightly flags, so
# `RUSTC_BOOTSTRAP=1` enables them, and the sanitizer defaults to `none`
# (nixpkgs' rustc ships no ASan runtime; the targets are safe Rust, so
# libFuzzer's coverage and the checks' assertions are what find bugs). With
# a nightly that has the sanitizer runtimes, `EKABUILD_FUZZ_SANITIZER=address`
# (or plain `cd fuzz && cargo +nightly fuzz run …`).
#
# The first run fetches `libfuzzer-sys` and `arbitrary` (fuzz/Cargo.lock)
# unless they are in the cargo cache.
{
  lib,
  writeShellApplication,
  cargo,
  rustc,
  cargo-fuzz,
  stdenv,
}:
writeShellApplication {
  name = "ekabuild-fuzz";
  runtimeInputs = [
    cargo
    rustc
    cargo-fuzz
    stdenv.cc
  ];
  text = ''
    usage() {
      cat <<'EOF'
    usage: nix run .#fuzz -- TARGET [CORPUS_DIR...] [-- LIBFUZZER_ARGS...]
           nix run .#fuzz -- list | build [TARGET] | gen-corpus [DIR [TARGET...]]
           nix run .#fuzz -- replay TARGET FILE...
           nix run .#fuzz -- all SECONDS        (each target for SECONDS)

    Runs from the ekabuild checkout containing $PWD. A target's corpus is
    fuzz/corpus/TARGET, generated from this repository's encoders on first
    use; crashes land in fuzz/artifacts/TARGET/. Example:
      nix run .#fuzz -- sync_stream -- -max_total_time=300 -jobs=4
    EOF
    }
    root=$PWD
    while [[ ! -f $root/fuzz/Cargo.toml || ! -d $root/crates ]]; do
      if [[ $root == / ]]; then
        echo "ekabuild-fuzz: run me inside an ekabuild checkout" >&2
        exit 1
      fi
      root=$(dirname "$root")
    done
    cd "$root/fuzz"
    export RUSTC_BOOTSTRAP=1
    sanitizer=''${EKABUILD_FUZZ_SANITIZER:-none}
    corpus() {
      [[ -d corpus/$1 ]] || cargo run --release --bin gen-corpus -- corpus "$1"
    }
    [[ $# -gt 0 ]] || { usage; exit 2; }
    case $1 in
      -h|--help) usage ;;
      list) cargo fuzz list | grep -vx gen-corpus ;;
      build) shift; exec cargo fuzz build --sanitizer "$sanitizer" "$@" ;;
      gen-corpus) shift; exec cargo run --release --bin gen-corpus -- "$@" ;;
      replay) shift; exec cargo run --release --bin gen-corpus -- --replay "$@" ;;
      all)
        secs=''${2:-60}
        cargo fuzz build --sanitizer "$sanitizer"
        failed=()
        for t in $(cargo fuzz list | grep -vx gen-corpus); do
          corpus "$t"
          echo "== $t ($secs s)"
          cargo fuzz run --sanitizer "$sanitizer" "$t" "corpus/$t" -- \
            -max_total_time="$secs" -print_final_stats=1 || failed+=("$t")
        done
        if [[ ''${#failed[@]} -gt 0 ]]; then
          echo "ekabuild-fuzz: crashes in: ''${failed[*]} (see fuzz/artifacts/)" >&2
          exit 1
        fi
        ;;
      *)
        t=$1; shift
        corpus "$t"
        exec cargo fuzz run --sanitizer "$sanitizer" "$t" "corpus/$t" "$@"
        ;;
    esac
  '';
  meta = {
    description = "Coverage-guided fuzzing of ekabuild's decoders (cargo-fuzz)";
    license = with lib.licenses; [
      mit
      asl20
    ];
  };
}

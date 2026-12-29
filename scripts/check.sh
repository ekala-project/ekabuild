#!/usr/bin/env bash
# The workspace gate: fmt, clippy (-D warnings) and tests, offline.
#
# Uses the ekapkgs-cli dev shell when it opens offline; otherwise falls back to
# a stable 1.98 toolchain and a gcc wrapper already in /nix/store (the dev
# shell's nightly can be garbage-collected, and rebuilding it needs network).
set -euo pipefail
cd "$(dirname "$0")/.."

gate='cargo fmt --all --check &&
  cargo clippy --offline --workspace --all-targets -- -D warnings &&
  cargo test --offline --workspace --no-fail-fast'

export EKABUILD_NIX_SRC="${EKABUILD_NIX_SRC:-$PWD/../nix}"

if nix develop "${EKAPKGS_CLI:-$PWD/../ekapkgs-cli}" --offline --builders '' -c true 2>/dev/null; then
  exec nix develop "${EKAPKGS_CLI:-$PWD/../ekapkgs-cli}" --offline --builders '' -c bash -c "$gate"
fi

pick() { ls -d $1 2>/dev/null | head -1; }
for p in '/nix/store/*-rustc-wrapper-1.98.0/bin' '/nix/store/*-cargo-1.98.0/bin' \
         '/nix/store/*-clippy-1.98.0/bin' '/nix/store/*-rustfmt-1.98.0/bin' \
         '/nix/store/*-gcc-wrapper-15*/bin'; do
  d=$(pick "$p")
  [[ -n $d ]] || { echo "check.sh: no $p in /nix/store" >&2; exit 1; }
  PATH="$d:$PATH"
done
export PATH
: "${EKABUILD_SANDBOX_SHELL:=$(pick '/nix/store/*-busybox-*/bin/busybox')}"
export EKABUILD_SANDBOX_SHELL
echo "check.sh: dev shell unavailable; using $(command -v cargo)" >&2
bash -c "$gate"

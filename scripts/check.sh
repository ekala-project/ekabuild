#!/usr/bin/env bash
# The workspace gate: fmt, clippy (-D warnings) and tests, offline.
#
# Uses the ekapkgs-cli dev shell when it opens offline; otherwise falls back to
# a stable 1.98 toolchain and a gcc wrapper already in /nix/store (the dev
# shell's nightly can be garbage-collected, and rebuilding it needs network).
#
# Environment:
#   EKAPKGS_CLI         the ekapkgs-cli checkout (default ../ekapkgs-cli)
#   EKABUILD_NIX_SRC    upstream Nix source at the pin (default ../nix, else the
#                       flake lock's `nix-upstream` source if it is in /nix/store)
#   CHECK_DEVSHELL_TIMEOUT  seconds to wait for the dev shell probe (default 120)
set -euo pipefail
cd "$(dirname "$0")/.."

gate='cargo fmt --all --check &&
  cargo clippy --offline --workspace --all-targets -- -D warnings &&
  cargo test --offline --workspace --no-fail-fast'

# Upstream golden data is read at test time from $EKABUILD_NIX_SRC. Without a
# ../nix checkout, use the flake lock's pinned source if it is already in the
# store (its path follows from the locked narHash; nothing is fetched).
pinned_nix_src() {
  local hash=''
  if command -v jq >/dev/null; then
    hash=$(jq -r '.nodes[.nodes.root.inputs["nix-upstream"]].locked.narHash // empty' \
      flake.lock 2>/dev/null) || hash=''
  elif command -v python3 >/dev/null; then
    hash=$(python3 -c 'import json; l = json.load(open("flake.lock")); n = l["nodes"]
print(n[n["root"]["inputs"]["nix-upstream"]]["locked"]["narHash"])' 2>/dev/null) || hash=''
  fi
  [[ -n $hash ]] || return 1
  local p
  p=$(nix-store --print-fixed-path --recursive sha256 "$hash" source 2>/dev/null) || return 1
  [[ -d $p/src/libstore ]] && echo "$p"
}
if [[ -z ${EKABUILD_NIX_SRC:-} ]]; then
  if [[ -d $PWD/../nix ]]; then
    EKABUILD_NIX_SRC=$PWD/../nix
  elif p=$(pinned_nix_src); then
    EKABUILD_NIX_SRC=$p
    echo "check.sh: ../nix is absent; using the pinned Nix source $p" >&2
  else
    EKABUILD_NIX_SRC=$PWD/../nix
    echo "check.sh: WARNING: no upstream Nix source: ../nix is absent and the flake's" \
      "pinned nix-upstream source is not in /nix/store. Tests that read upstream golden" \
      "data will fail or skip; set EKABUILD_NIX_SRC to a checkout at the pin." >&2
  fi
fi
export EKABUILD_NIX_SRC

# The dev shell probe can hang (e.g. on a flake input it cannot resolve offline).
devshell=${EKAPKGS_CLI:-$PWD/../ekapkgs-cli}
probe=(nix develop "$devshell" --offline --builders '' -c true)
if command -v timeout >/dev/null; then
  probe=(timeout "${CHECK_DEVSHELL_TIMEOUT:-120}" "${probe[@]}")
fi
# The dev shell sets TMPDIR to a private /tmp/nix-shell.* (mode 700), which the
# sandbox tests' per-build subuids cannot enter; keep the caller's TMPDIR.
if "${probe[@]}" 2>/dev/null </dev/null; then
  exec nix develop "$devshell" --offline --builders '' \
    -c env TMPDIR="${TMPDIR:-/tmp}" bash -c "$gate"
fi

pick() { ls -d $1 2>/dev/null | head -1; }
for p in '/nix/store/*-rustc-wrapper-1.98.0/bin' '/nix/store/*-cargo-1.98.0/bin' \
         '/nix/store/*-clippy-1.98.0/bin' '/nix/store/*-rustfmt-1.98.0/bin'; do
  d=$(pick "$p")
  [[ -n $d ]] || { echo "check.sh: no $p in /nix/store" >&2; exit 1; }
  PATH="$d:$PATH"
done
export PATH
host=$(rustc -vV | sed -n 's/^host: //p')

# A gcc wrapper that targets the host and links: /nix/store also holds i686 and
# bootstrap-stage wrappers, and the first by name may not link x86_64 objects.
# Plain wrappers are tried before bootstrap ones.
cc_links() {
  local cc=$1/gcc tmp rc
  [[ -x $cc ]] || return 1
  [[ $("$cc" -dumpmachine 2>/dev/null) == "$host" ]] || return 1
  tmp=$(mktemp -d) || return 1
  echo 'int main(void) { return 0; }' >"$tmp/t.c"
  "$cc" "$tmp/t.c" -o "$tmp/t" >/dev/null 2>&1 && "$tmp/t"
  rc=$?
  rm -rf "$tmp"
  return $rc
}
cc_dir=''
for d in $(ls -d /nix/store/*-gcc-wrapper-15*/bin 2>/dev/null | grep -v bootstrap) \
         $(ls -d /nix/store/*-gcc-wrapper-15*/bin 2>/dev/null | grep bootstrap); do
  if cc_links "$d"; then cc_dir=$d; break; fi
done
[[ -n $cc_dir ]] || { echo "check.sh: no gcc-wrapper-15 in /nix/store links for $host" >&2; exit 1; }
PATH="$cc_dir:$PATH"
export CC="$cc_dir/gcc"
host_env=$(echo "$host" | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${host_env}_LINKER=$cc_dir/gcc"

: "${EKABUILD_SANDBOX_SHELL:=$(pick '/nix/store/*-busybox-*/bin/busybox')}"
export EKABUILD_SANDBOX_SHELL
echo "check.sh: dev shell unavailable; using $(command -v cargo) and $CC" >&2
bash -c "$gate"

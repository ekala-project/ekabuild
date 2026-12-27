#!/usr/bin/env bash
# The upgrade test (docs/m7-design.md §3.2 item 5; nix/tests/upgrade.nix):
# builds ekabuild at earlier commits of this repository, then runs the VM
# test that upgrades one store through them to this tree (HEAD).
#
#   conformance/upgrade/run.sh [NAME=REV ...]
#
# Default chain: m2b=03e87d1 (ekabuild-store schema v1), m3b=917e913 (v2,
# sandboxed builds), m6=bc81948 (v5, lease domain v1). An era builds and
# substitutes when its commit has ekabuild-build. Needs KVM; offline once
# the old releases' crates are in the Nix store (they share the lock file's
# crates with later commits). Each old release is built by Nix from
# `builtins.fetchGit` of the commit (no worktree, no shared target dir).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
git=${GIT:-$(command -v git || ls -d /nix/store/*-git-2*/bin/git | head -1)}
repo=$("$git" -C "$here" rev-parse --show-toplevel)
system=${SYSTEM:-x86_64-linux}
[ $# -gt 0 ] || set -- m2b=03e87d1 m3b=917e913 m6=bc81948
old=""
for spec in "$@"; do
  name=${spec%%=*} rev=$("$git" -C "$repo" rev-parse "${spec#*=}^{commit}")
  if "$git" -C "$repo" cat-file -e "$rev:crates/ekabuild-build/Cargo.toml" 2>/dev/null; then builds=true; else builds=false; fi
  old+=" (old \"$name\" \"$rev\" $builds)"
done
exec nix build --impure -L --builders '' --no-link --expr "
  let
    flake = builtins.getFlake \"git+file://$repo\";
    old = name: rev: builds: {
      inherit name rev builds;
      package = flake.lib.oldEkabuild {
        system = \"$system\";
        src = builtins.fetchGit { url = \"$repo\"; inherit rev; };
      };
    };
  in
  flake.lib.upgradeTest { system = \"$system\"; old = [$old ]; }
"

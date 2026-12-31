#!/usr/bin/env bash
# Regenerates the sample recordings in recordings/: each scenario script
# here (stock `nix` commands) runs against a fresh pinned C++ daemon on a
# temporary store, through the recorder (`ekabuild-difftest record`,
# Decision 42 (a)). Nothing touches the host's daemon or store.
#
#   conformance/difftest/replay/record.sh [SCENARIO...]   # default: all
#
# Environment:
#   DIFFTEST  the ekabuild-difftest binary (default: from PATH)
#   NIX_BIN   directory with the pinned nix-daemon and nix (default: from PATH)
#
# The run directory is fixed (/tmp/ekb-replay): store paths depend on the
# store dir, and a replay recreates the same one. Re-record after changing a
# scenario or bumping the Nix pin, then replay the new files on both daemons
# (`nix run .#difftest-replay -- --backend cpp` must stay clean).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
difftest=${DIFFTEST:-ekabuild-difftest}
args=()
if [[ -n ${NIX_BIN:-} ]]; then args+=(--nix-bin "$NIX_BIN"); fi
mkdir -p "$here/recordings"
scenarios=("$@")
if [[ ${#scenarios[@]} -eq 0 ]]; then scenarios=(add build copy gc); fi
for s in "${scenarios[@]}"; do
  "$difftest" record --backend cpp --root /tmp/ekb-replay \
    --script "$here/$s.sh" --out "$here/recordings/$s.ekwrec" "${args[@]}"
done

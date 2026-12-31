# Recorded by record.sh: roots and garbage collection.
set -euo pipefail

for n in live dead1 dead2; do printf '%s\n' "$n" >"$n.txt"; done
live=$(nix store add --mode flat live.txt)
nix store add --mode flat dead1.txt >/dev/null
dead2=$(nix store add --mode flat dead2.txt)

nix-store --add-root "$PWD/live-root" --realise "$live" >/dev/null
nix-store --gc --print-roots >/dev/null
nix-store --gc --print-live >/dev/null
nix-store --gc --print-dead >/dev/null
nix-store --delete "$dead2" >/dev/null
nix store gc --max 1 >/dev/null
nix-collect-garbage >/dev/null
nix store gc >/dev/null
if nix-store --delete "$live" 2>/dev/null; then
  echo "deleted a rooted path" >&2
  exit 1
fi
nix path-info "$live" >/dev/null
nix store optimise
true

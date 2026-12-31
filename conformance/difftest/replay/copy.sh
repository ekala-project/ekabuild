# Recorded by record.sh: `nix copy` to and from a file:// binary cache,
# deletion, export/import, dumps and signatures.
set -euo pipefail

printf 'copy me\n' >a.txt
mkdir -p tree
printf 'one\n' >tree/one
printf 'two\n' >tree/two

a=$(nix store add --mode flat a.txt)
t=$(nix store add tree)

nix copy --to "file://$PWD/cache" "$a" "$t"
nix store dump-path "$a" >/dev/null
nix-store --export "$t" >t.closure
nix store delete "$a" "$t"
nix copy --from "file://$PWD/cache" --no-check-sigs "$a"
nix-store --import <t.closure >/dev/null
nix store verify --no-trust "$a" "$t"

nix key generate-secret --key-name replay-1 >key.sec
nix store sign --key-file key.sec "$a"
nix path-info --json --json-format 1 --sigs "$a" >/dev/null
true

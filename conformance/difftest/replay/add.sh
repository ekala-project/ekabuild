# Recorded by record.sh: `nix store add` and queries.
# Runs with NIX_REMOTE pointing at the recorder, in $EKB_ROOT/tmp.
set -euo pipefail

printf 'hello, replay\n' >hello.txt
mkdir -p tree/sub
printf '#!/bin/sh\necho hi\n' >tree/run.sh
chmod +x tree/run.sh
printf 'nested\n' >tree/sub/file
ln -s run.sh tree/link

file=$(nix store add --mode flat hello.txt)
dir=$(nix store add tree)
text=$(nix-store --add hello.txt)

nix path-info --json --json-format 1 "$file" "$dir" >/dev/null
nix path-info --json --json-format 1 --closure-size --recursive "$dir" >/dev/null
nix-store -q --references "$dir" >/dev/null
nix-store -q --referrers "$file" >/dev/null
nix-store --verify-path "$text"
nix path-info "$EKB_STORE_DIR/00000000000000000000000000000000-never-valid" 2>/dev/null && exit 1
nix store ls --long "$dir" >/dev/null
nix store cat "$file" >/dev/null
nix-store --add-fixed --recursive sha256 tree >/dev/null
nix-store --add-fixed sha1 hello.txt >/dev/null
nix store info >/dev/null
nix-store --verify --check-contents
nix store verify --all
true

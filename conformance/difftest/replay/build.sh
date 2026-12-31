# Recorded by record.sh: builds (new and old CLI), queries of derivations
# and a failing build. The builders are `builtin:buildenv`, so the
# recording needs nothing from the host's store.
set -euo pipefail

cat >env.nix <<'EOF'
let
  mk = name: attrs: derivation ({
    inherit name;
    system = builtins.currentSystem;
    builder = "builtin:buildenv";
    derivations = "";
    manifest = "/dev/null";
  } // attrs);
in rec {
  a = mk "replay-a" { };
  # References a through its manifest.nix symlink.
  b = mk "replay-b" { manifest = "${a}"; };
  # `derivations` is missing: the builtin fails.
  broken = derivation {
    name = "replay-broken";
    system = builtins.currentSystem;
    builder = "builtin:buildenv";
    manifest = "/dev/null";
  };
}
EOF

nix build --no-link -f env.nix b
nix build --no-link --print-out-paths -f env.nix a b >/dev/null
drv=$(nix-instantiate env.nix -A b)
nix-store --realise "$drv" >/dev/null
nix-build --no-out-link env.nix -A a >/dev/null
nix-store -q --outputs "$drv" >/dev/null
nix-store -q --references "$drv" >/dev/null
nix derivation show "$drv" >/dev/null
nix path-info --json --json-format 1 --recursive "$(nix-store -q --outputs "$drv")" >/dev/null
nix-store -q --deriver "$(nix-store -q --outputs "$drv")" >/dev/null
nix-store -q --valid-derivers "$(nix-store -q --outputs "$drv")" >/dev/null
nix build --dry-run -f env.nix b 2>/dev/null
nix build --no-link --rebuild -f env.nix a
nix-store -q --roots "$(nix-store -q --outputs "$drv")" >/dev/null
nix-build env.nix -A b -o result >/dev/null
nix-store --gc --print-roots >/dev/null
if nix build --no-link -f env.nix broken 2>/dev/null; then
  echo "the broken derivation built" >&2
  exit 1
fi
true

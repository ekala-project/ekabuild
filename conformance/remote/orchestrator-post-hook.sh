#!/usr/bin/env bash

# The post-build-hook half of build-remote-input-addressed.sh, with the
# daemon as the orchestrator: the hook runs on the builder and on the host
# for each of the four derivations. ekabuildd does not run the host's
# hook for remote builds yet: with lazy copy-back (Decision 8) most
# outputs never come home (xfail in expectations.toml).

source common.sh

file=build-hook.nix

registerBuildHook () {
    cat <<EOF2 > "$TEST_ROOT/post-build-hook.sh"
#!/bin/sh

echo "Post hook ran successfully"
# Add an empty line to a counter file, just to check that this hook ran properly
echo "" >> $TEST_ROOT/post-hook-counter
EOF2
    chmod +x "$TEST_ROOT/post-build-hook.sh"
    rm -f "$TEST_ROOT/post-hook-counter"

    echo "post-build-hook = $TEST_ROOT/post-build-hook.sh" >> "$test_nix_conf"
}

registerBuildHook
source ekabuild-remote-build.sh

# `build-hook.nix` has four derivations to build, and the hook runs twice for
# each derivation (once on the builder and once on the host), so the counter
# should contain eight lines now
[[ $(wc -l < "$TEST_ROOT/post-hook-counter") -eq 8 ]]

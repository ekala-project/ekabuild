#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote-input-addressed.sh
# (NixOS/nix 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# The post-build-hook half of build-remote-input-addressed.sh, with the
# daemon as the orchestrator: the hook runs on the builder and on the host
# for each of the four derivations. ekabuildd runs the host's hook for a
# remote build at home after copying its outputs back, as upstream's
# build-remote does: a post-build-hook turns lazy copy-back (Decision 8)
# off for the builds it runs for (docs/m5-design.md §4.2).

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

#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# build-remote.sh with the daemon as the orchestrator and the daemon under
# test as every remote (`ssh-ng://` with `remote-program` = its
# `nix-daemon`): ekabuildd to ekabuildd for the ekabuild backend (outputs
# signed by the builders' `secret-key-files`), C++ to C++ for control.

source common.sh

file=build-hook.nix
REMOTES=test-daemon

source ekabuild-remote-build.sh

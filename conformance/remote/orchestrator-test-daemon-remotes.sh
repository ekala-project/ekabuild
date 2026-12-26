#!/usr/bin/env bash

# build-remote.sh with the daemon as the orchestrator and the daemon under
# test as every remote (`ssh-ng://` with `remote-program` = its
# `nix-daemon`): ekabuildd to ekabuildd for the ekabuild backend (outputs
# signed by the builders' `secret-key-files`), C++ to C++ for control.

source common.sh

file=build-hook.nix
REMOTES=test-daemon

source ekabuild-remote-build.sh

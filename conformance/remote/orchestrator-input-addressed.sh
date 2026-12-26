#!/usr/bin/env bash

# Port of build-remote-input-addressed.sh (without its post-build-hook
# half: orchestrator-post-hook.sh) with the daemon as the orchestrator.

source common.sh

file=build-hook.nix

source ekabuild-remote-build.sh

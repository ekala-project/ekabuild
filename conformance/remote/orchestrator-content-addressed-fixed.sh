#!/usr/bin/env bash

# Port of build-remote-content-addressed-fixed.sh with the daemon as the
# orchestrator. Fixed-output outputs are imported by their content
# address, but the builders sign anyway (the final derivation is
# input-addressed).

source common.sh

file=build-hook-ca-fixed.nix

source ekabuild-remote-build.sh

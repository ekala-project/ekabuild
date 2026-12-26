#!/usr/bin/env bash

# Port of build-remote-content-addressed-floating.sh with the daemon as the
# orchestrator: floating content-addressed outputs and their realisations
# come from trusted machines.

source common.sh

file=build-hook-ca-floating.nix

enableFeatures "ca-derivations"

NIX_TESTS_CA_BY_DEFAULT=true

source ekabuild-remote-build.sh

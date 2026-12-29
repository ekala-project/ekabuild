#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's
# tests/functional/build-remote-content-addressed-floating.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Port of build-remote-content-addressed-floating.sh with the daemon as the
# orchestrator: floating content-addressed outputs and their realisations
# come from trusted machines.

source common.sh

file=build-hook-ca-floating.nix

enableFeatures "ca-derivations"

NIX_TESTS_CA_BY_DEFAULT=true

source ekabuild-remote-build.sh

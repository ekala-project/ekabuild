#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's
# tests/functional/build-remote-content-addressed-fixed.sh (NixOS/nix 2.37.0,
# 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Port of build-remote-content-addressed-fixed.sh with the daemon as the
# orchestrator. Fixed-output outputs are imported by their content
# address, but the builders sign anyway (the final derivation is
# input-addressed).

source common.sh

file=build-hook-ca-fixed.nix

source ekabuild-remote-build.sh

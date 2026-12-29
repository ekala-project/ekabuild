#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote-input-addressed.sh
# (NixOS/nix 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Port of build-remote-input-addressed.sh (without its post-build-hook
# half: orchestrator-post-hook.sh) with the daemon as the orchestrator.

source common.sh

file=build-hook.nix

source ekabuild-remote-build.sh

# shellcheck shell=bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.
#
# Port of upstream's tests/functional/build-remote.sh with the daemon as
# the orchestrator (see ekabuild-remote-common.sh). Callers set `file` and,
# optionally:
#
# - `REMOTES=stock` (default): upstream's machines, with the stock C++
#   programs of the pin as remotes: `ssh://` (`nix-store --serve`), a
#   local-path machine (opened in-process by the C++ hook; a child
#   `ekabuildd --stdio --store …` under ekabuildd) and `ssh-ng://`
#   (`nix-daemon --stdio`);
# - `REMOTES=test-daemon`: three `ssh-ng://` machines running the daemon
#   under test as their `remote-program` (ekabuildd builders for the
#   ekabuild backend).
#
# Divergences from upstream, all because the daemon is the orchestrator:
# the client reaches the store through the daemon (`NIX_REMOTE`), so the
# per-machine checks query each machine's store (`machineStore`); remote
# outputs must be signed (Decision 33), so the builders sign and the
# daemon trusts their key; the keep-failed block names only the `ssh://`
# machine, the one upstream's hook picks first (ekabuild's placement does
# not follow the machines file's order), since only the serve protocol
# carries `keep-failed` to the remote; the per-machine checks run last,
# after the orchestrator stopped.

: "${file?must be defined by caller (remote building test case using this)}"

source ekabuild-remote-common.sh

EXTRA_SYSTEM_FEATURES=()
if [[ -n "${NIX_TESTS_CA_BY_DEFAULT-}" ]]; then
    EXTRA_SYSTEM_FEATURES=("ca-derivations")
fi

feat() { join_by "%20" "$1" "${EXTRA_SYSTEM_FEATURES[@]}"; }
cols() { join_by "," "$1" "${EXTRA_SYSTEM_FEATURES[@]}"; }

case ${REMOTES:-stock} in
  stock)
    builders=(
      # system-features will automatically be added to the outer URL, but not inner
      # remote-store URL.
      "ssh://localhost?remote-program=$cxxStore&remote-store=$TEST_ROOT/machine1?system-features=$(feat foo) - - 1 1 $(cols foo)"
      "$TEST_ROOT/machine2 - - 1 1 $(cols bar)"
      "ssh-ng://localhost?remote-program=$cxxDaemon&remote-store=$TEST_ROOT/machine3?system-features=$(feat baz) - - 1 1 $(cols baz)"
    )
    kinds=(cxx local cxx)
    ;;
  test-daemon)
    builders=()
    i=1
    for f in foo bar baz; do
      builders+=("ssh-ng://localhost?remote-program=$testDaemon&remote-store=$TEST_ROOT/machine$i?system-features=$(feat $f) - - 1 1 $(cols $f)")
      i=$((i + 1))
    done
    kinds=(ekabuild ekabuild ekabuild)
    ;;
esac

makeBuilderKey
startOrchestrator "$(signedConfig)${EXTRA_DAEMON_CONFIG:+
$EXTRA_DAEMON_CONFIG}"

nix build -L -v -f "$file" -o "$TEST_ROOT/result" --max-jobs 0 \
  --arg busybox "$busybox" \
  --builders "$(join_by '; ' "${builders[@]}")"

outPath=$(readlink -f "$TEST_ROOT/result")

grep 'FOO BAR BAZ' "$TEST_ROOT/machine0/$outPath"

testPrintOutPath=$(nix build -L -v -f "$file" --no-link --print-out-paths --max-jobs 0 \
  --arg busybox "$busybox" \
  --builders "$(join_by '; ' "${builders[@]}")"
)

[[ $testPrintOutPath =~ store.*build-remote ]]

# The logs of remote builds are home, wherever they ran.
for i in input1 input3; do
nix log --file "$file" --arg busybox "$busybox" "passthru.$i" | grep hi-$i
done

# Behavior of keep-failed
if [[ ${REMOTES:-stock} == stock ]]; then
out="$(nix-build 2>&1 failing.nix \
  --no-out-link \
  --builders "${builders[0]}"  \
  --keep-failed \
  -j0 \
  --arg busybox "$busybox")" || true

[[ "$out" =~ .*"note: keeping build directory".* ]]
[[ "$out" =~ .*"The failed build directory was kept on the remote builder due to".* ]]

build_dir="$(grep -m1 "note: keeping build" <<< "$out" | sed -E "s/^(.*)note: keeping build directory \"(.*)\"(.*)$/\2/")"
[[ "foo" = $(<"$build_dir"/bar) ]]
fi

# Stop the orchestrator first: its pooled connections hold the machines'
# stores, and an ekabuildd store is served by one `--stdio` server per
# option set (concern 151), so a client session with other options would
# wait for them to close.
killDaemon

# Ensure that input1 was built on store1 due to the required feature.
output=$(nix path-info --store "$(machineStore "$TEST_ROOT/machine1" "${kinds[0]}")" --all)
echo "$output" | grepQuiet builder-build-remote-input-1.sh
echo "$output" | grepQuietInverse builder-build-remote-input-2.sh
echo "$output" | grepQuietInverse builder-build-remote-input-3.sh
unset output

# Ensure that input2 was built on store2 due to the required feature.
output=$(nix path-info --store "$(machineStore "$TEST_ROOT/machine2" "${kinds[1]}")" --all)
echo "$output" | grepQuietInverse builder-build-remote-input-1.sh
echo "$output" | grepQuiet builder-build-remote-input-2.sh
echo "$output" | grepQuietInverse builder-build-remote-input-3.sh
unset output

# Ensure that input3 was built on store3 due to the required feature.
output=$(nix path-info --store "$(machineStore "$TEST_ROOT/machine3" "${kinds[2]}")" --all)
echo "$output" | grepQuietInverse builder-build-remote-input-1.sh
echo "$output" | grepQuietInverse builder-build-remote-input-2.sh
echo "$output" | grepQuiet builder-build-remote-input-3.sh
unset output


# Differential build runbook (beta exit criterion 2)

This runbook checks that ekabuildd builds the same bytes as the upstream C++ daemon on real
nixpkgs packages. It is the last parity check of the beta that needs more compute than the dev
host has ([beta-parity.md](beta-parity.md) §1, concern 99). The runs are self-contained:
- each daemon under test runs as your user on its own temporary store under `--work`;
- the pinned C++ `nix-daemon` comes from the flake;
- the host's Nix is used only to build and fetch the tools (`nix run`).

Expect the host store to grow by a few GB, for the tools and the pinned nixpkgs source.

## 1. The machine

| Need | Why |
|---|---|
| Linux x86_64 | The pin and the sandbox are Linux-only |
| ≥ 32 cores, ≥ 64 GB RAM | The nixpkgs sample is ~200 packages; the stdenv chain rebuilds gcc and glibc several times |
| ≥ 150 GB free on the work disk (`--work`) | Two temporary stores of ~15–40 GB, plus build trees. Each store is freed after its phase unless `--keep` or `--check-mismatches` |
| Nix with flakes, any recent version | Only to run `nix run`; the daemons under test come from the flake |
| Network: cache.nixos.org and the upstream source hosts | Inputs are substituted; the FOD sample fetches from the real upstream URLs |
| Unprivileged user namespaces | The sandbox. Check with `unshare -Ur true`. On Ubuntu 24.04 set `sysctl kernel.apparmor_restrict_unprivileged_userns=0` for the run, or load `nix/apparmor/ekabuildd` |
| `/dev/net/tun` | `pasta` for fixed-output builds (`fod-network = pasta`, the default) |

Run everything as a normal user, not root. KVM is not needed.

## 2. Setup

```sh
git clone <ekabuild remote> ekabuild && cd ekabuild
git checkout fcfa9be            # or later; the runs need a5ca8c9 (concern 263) or later
mkdir -p /big/dt /big/dt-out    # on the large disk
```

The first `nix run` builds the ekabuild package and fetches the pinned C++ Nix and nixpkgs. That
takes a few minutes, and all later runs reuse it.

## 3. The runs, in order

Each run prints one line per package (`same`, `different`, `failed`, `skipped`) and a summary
line, and exits non-zero on an unexpected outcome. `--json` writes the full report.

### 3.1 Harness self-check (minutes)

```sh
nix run .#difftest -- --candidate cpp            # C++ vs C++: must be all "same"
nix run .#difftest                               # C++ vs ekabuildd: 13 same
nix run .#difftest -- --sandbox                  # sandboxed probes: 20 same
```

If the first command is not all `same`, the machine is not suitable (for example, the sandbox is
unavailable). Fix that before continuing.

### 3.2 The nixpkgs leaf sample (~200 packages; about 1–2 h per daemon at 32 cores)

```sh
nix run .#difftest-nixpkgs -- \
  --max-jobs 16 --cores 4 \
  --check-mismatches --cache-hashes \
  --work /big/dt/nixpkgs --json /big/dt-out/nixpkgs.json \
  2>&1 | tee /big/dt-out/nixpkgs.log
```

- Inputs are substituted with `max-jobs = 0`. The sample is then built with substitution off,
  `sandbox = true` and no fallback, on both daemons in turn.
- `--check-mismatches` rebuilds every differing output with the C++ daemon (`--check`). If that
  rebuild differs too, the package is not reproducible upstream, and the difference is not
  ekabuild's.
- `--cache-hashes` also shows cache.nixos.org's narHash, as a third opinion.
- To run a subset, pass `--attr NAME` (repeatable). Useful for retrying one package.

### 3.3 The fixed-output sample (58 FODs; minutes)

```sh
nix run .#difftest-nixpkgs -- \
  --nixpkgs-sample conformance/difftest/nixpkgs-fod-sample.nix \
  --work /big/dt/fod --json /big/dt-out/fod.json \
  2>&1 | tee /big/dt-out/fod.log
```

This fetches real sources from upstream hosts (https, http, ftp, git, mirrors) through `pasta`.
The previous result was 54 same, 0 different, and 4 that failed identically on both daemons. Two
of those failures are deliberate; the other two are upstream breakage (`bmake` 404, `dos2unix`
tarball changed). Upstream link rot can change those counts. Only a `different` matters.

### 3.4 The stdenv bootstrap chain (616 derivations; ~2 h per daemon at 12 cores)

```sh
nix run .#difftest-stdenv -- \
  --max-jobs 8 --cores 8 \
  --check-mismatches \
  --work /big/dt/stdenv --json /big/dt-out/stdenv.json \
  2>&1 | tee /big/dt-out/stdenv.log
```

This builds every derivation from the hex0 seed to `stdenv` and `hello`, substituting only
fixed outputs. The previous result was 459 of 460 identical; the one difference was
`python-3.14.4`, which embeds the build time and is non-reproducible upstream too. If a run is
interrupted, add `--keep` before a retry and `--reuse` to continue it on the same `--work` (chain
mode only).

## 4. Reading the results

The beta passes this criterion when every run shows:
- no `different` outcome, except packages listed in the sample's `knownNonReproducible` or ones
  whose `--check-mismatches` rebuild also differs on the C++ daemon;
- no `failed` on ekabuildd that succeeded on the C++ daemon. Failing identically on both is fine.

`skipped` means a package became an input of another sampled package and was substituted. That
is harmless.

For each `different` package that the C++ `--check` rebuild does not explain:
1. Re-run it alone and keep the stores:
   `nix run .#difftest-nixpkgs -- --attr NAME --keep --work /big/dt/one`
2. Compare the two outputs from the kept stores. The paths are in the JSON report. Note which
   files differ and how.
3. Send back the JSON report, the log, the package name and the diff. A difference in build
   paths, `/proc`, the uid or environment variables points at the sandbox or the builder
   contract (`docs/m3-design.md`).

For each package that fails only on ekabuildd, send back its log line, which includes the tail of
the build log. ekabuildd's daemon log is in `<work>/ekabuild/daemon.log` when run with `--keep`.

## 5. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `warning: the namespace sandbox is NOT available` at daemon start | User namespaces are blocked (§1). Every sandboxed build will fail |
| `pasta (from passt) was not found` | Should not happen with `nix run`: the flake supplies it. Check that `/dev/net/tun` exists |
| A phase stops making progress with almost no CPU | Before a5ca8c9, substitution deadlocked at ≥ 512 parallel substitutions (concern 263). Check the commit. Report any recurrence with `RUST_LOG=ekabuild_subst=debug,ekabuildd=debug` set |
| `phase timeout` | Raise it with `--phase-timeout HOURS` (default 3, or 24 with `--chain`) |
| Disk fills | Point `--work` at the large disk, and drop `--keep`. Stores are freed after each phase unless kept or checked |
| `different` only in a package with timestamps | Add it to `knownNonReproducible` in the sample file once the C++ `--check` rebuild confirms it |

## 6. History

- 83-package sample (2026-12-24): 74 of 75 built packages identical. The one difference,
  `moon-buggy`, is non-deterministic upstream.
- Sample extended to ~200 packages (209 attributes, 2026-12-29). Its first run found concern 263,
  the substitution deadlock (fixed in a5ca8c9), before any comparison finished. The full
  comparison is this runbook.
- stdenv chain (2026-12-28): 459 of 460 identical (`python-3.14.4`, non-reproducible upstream).
- FOD sample under `pasta` (2026-12-26): 54 same, 0 different, 4 failing identically.

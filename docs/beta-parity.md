# Beta parity (Decision 39)

**Purpose.** Decision 39 (user, 2026-12-28) limits work to correctness and
parity until ekabuildd reaches initial parity with `nix-daemon`, which is the
beta. Benchmarks and improvements wait until then. This document:

- defines when the beta is reached;
- triages every concern in [concerns.md](concerns.md) marked Open or Partly
  fixed as of 2026-12-28 (116 rows);
- lists the parity gaps that were not yet concerns. These are now concerns
  246–254.

Classes:

- **B (beta blocker):** a divergence from upstream that a NixOS/Linux user
  can observe after replacing `nix-daemon` with `services.ekabuild` (owner
  mode). This covers the wire, client-visible output, activities and errors,
  the store dir and DB, and settings semantics. It also covers a
  correctness, safety, isolation or durability gap, or a missing feature
  real users rely on.
- **N (beta nice):** a divergence that is rare, cosmetic or only appears in
  exotic setups. It ships in the beta as a documented known difference.
- **D (deferred):** performance, benchmarks, improvements, ekabuild-only
  extensions behind off-by-default flags (CAS transfer, peers, leases,
  reservations, hedging, M7d/e/f), and tooling or test debt that users
  never see.
- **X (stale):** already fixed or obsolete. The row can be closed.

Counts: **B 7 existing rows + 4 new = 11 rows** (13 B items, since 25 splits
into three), **N 18 + 5 new**, **D 84**, **X 7**. Fixed since and moved out of
the N list (2026-12-28): 238, 250, 251 and 254, then 18, 55 and 67; 65,
76, 252 and 253 are partly fixed (what remains is in their rows). Found after the triage
(owner-mode tooling, `vm-owner-tooling`): 256 (B, fixed 2026-12-28) and
255 (N, decided 2026-12-28); from the nixpkgs difftest (concern 99): 263 (B,
fixed 2026-12-28: a request with ≥ 512 substitutions deadlocked the daemon).

## 1. Definition of beta parity (exit criteria)

1. **Upstream functional suite.** `conformance-ekabuild` passes every test
   except the documented `local-store-only` xfails: `multiple-outputs`,
   `nix-copy-ssh` and `remote-store`. Those tests drive the C++ local store
   behind the daemon (`nix-copy-ssh` through its C++ `nix-store --serve`
   remote; `nix-copy-ssh-ng` passes since its remote is ekabuildd, concern
   261). Skips must match the control
   run's 26. The control run (`conformance-control`) stays green. The
   `ekabuild-remote` suite must pass `orchestrator-post-hook`, which is
   currently xfail (concern 163).
2. **Difftest parity.** The probe corpus must be identical with and without
   `--sandbox`. The nixpkgs leaf sample must be expanded to the design's
   ~200 packages (concern 99), and every difference must be explained as
   upstream non-determinism. The stdenv bootstrap chain must be identical
   apart from known non-reproducible derivations. The FOD sample must be
   identical under the beta's default FOD network (concern 249).
3. **All B items closed**, each with a test. Each N item is written up as a
   known difference in the beta release notes.
4. **Release readiness.** The 7-day soak passes (release-readiness §3, running
   until ~2027-01-03). Then comes the dev-machine trial (Decision 36,
   release-readiness §4): takeover, 30 days, rollback and forward. Any
   divergence found during the trial becomes a concern and is triaged
   against this list.

## 2. B: beta blockers, by priority (user impact × likelihood)

| Prio | # | Gap | Fix sketch | Effort | Dependencies |
|---|---|---|---|---|---|
| 1 | 247 (new) | Root-only files under the unprivileged daemon. An unreadable `secret-key-files` entry is only a startup warning, so outputs are silently left **unsigned**; upstream fails. The `post-build-hook` runs as the daemon user (e.g. root's `~/.aws` and keys are unreadable). The same applies to `netrc-file` and builder ssh keys. | **Fixed 2026-12-28:** key read at signing time (build fails as upstream), module `LoadCredential=` for keys and netrc, `extraCredentials` and docs for hooks (concern 247). Make an unreadable key a build error (upstream parity). Add module assertions and warnings when `nix.settings` names root-only files (`secret-key-files`, `netrc-file`, `post-build-hook`). Document that hooks run as `ekabuild`. | S | none |
| 2 | 25 (a) | Substituters have no `netrc-file` auth, so private caches (Cachix, attic, nginx basic auth) get 401. | **Fixed 2026-12-28** (`ekabuild-subst::netrc`, `transfer.rs`). Reuse `ekabuild-builtins::netrc` in `ekabuild-subst::transfer` (per-host credentials, HTTPS and HTTP as curl does) and read `netrc-file` into `SubstConfig`. | S | none |
| 3 | 246 (new) | `nix/module.nix` does not pass `nix.envVars`, `networking.proxy.envVars` or `CURL_CA_BUNDLE` (`security.pki.caBundle`) to `ekabuild.service`, as nixpkgs' `nix-daemon.nix` does. Proxied networks cannot substitute or fetch. | **Fixed 2026-12-28:** module environment as `nix-daemon.nix`, libcurl proxy rules (concern 246). Set the same `environment` in the unit. Honour `CURL_CA_BUNDLE`/`NIX_SSL_CERT_FILE` in the substituter (see 25 (b)). Add a module eval check. | S | none |
| 4 | 66 | **Done (2026-12-28) for the activities (N: 66 for `expected`); `NIX_CONFIG` is a separate change.** Activities: `actBuild` stops only when the whole request ends, and `actBuilds` progress counts done/failed only at the end. `nix build`'s "[x/y built]" stays at 0 until the end, and nix-output-monitor shows finished builds as running. The hook also gets an empty `NIX_CONFIG` (upstream: every setting). | Add a per-build `Finished` event to `ekabuild-sched` (`BuildEvent`), and stop the activity and update progress in `build_ops.rs`. Fill `NIX_CONFIG` from the effective settings (`toKeyValue`). (The hook's `NIX_CONFIG`: **fixed 2026-12-28**, `DaemonSettings::to_key_value`.) | M | none |
| 5 | 163 (+172) | `post-build-hook` is not run for remote builds; `orchestrator-post-hook` is xfail. | **Fixed 2026-12-28** (commit 524ffb1: hook runs at home after the outputs are copied back; `orchestrator-post-hook` passes). Run the hook after the output is imported home, with upstream's env. | M | none |
| 6 | 20 | User and group names come from `/etc/passwd`/`/etc/group`, not NSS. LDAP/SSSD, systemd-homed and DynamicUser/userdb users (e.g. `services.github-runners`) never match `trusted-users`/`allowed-users` by name or `@group`. | **Fixed 2026-12-28** with option (a): `getent`, cached 30 s, file fallback (concern 20). Resolve through NSS. Option (a): `getent passwd <uid>` / `getent group` subprocesses, cached with a TTL; no `unsafe`, no new crate. Option (b): `getpwuid_r`/`getgrnam_r` in `ekabuild-sys`, which needs a Decision 24 amendment. | S–M | (b) needs user approval (unsafe) |
| 7 | 249 (new) | The default `fod-network = pasta` (Decision 27) uses `--map-host-loopback none`. Fixed-output builds therefore cannot reach the host's loopback: a local proxy via `impureEnvVars` `http_proxy=http://127.0.0.1:…`, or a mirror on localhost. Upstream FODs share the host network namespace. | **Fixed 2026-12-28** (Decision 40 (a), concern 249): the loopback ports of the proxies in the daemon's environment and in the build's `impureEnvVars` (`http_proxy`, `https_proxy`, `all_proxy`, `ftp_proxy`, both cases) are forwarded from the namespace's loopback to the host's (`pasta -T`); egress rules unchanged. Remaining (N): other host loopback services, e.g. a mirror on localhost that is not named as a proxy, stay unreachable. Was: decision needed; default to `host` for the beta with `pasta` opt-in, or map host loopback for the daemon's own FODs (peers and leases keep the block). | S | Decision 40 (a) |
| 8 | 25 (b) | Substituters ignore `ssl-cert-file` (only `SSL_CERT_FILE` via rustls native roots) and do not support `tls-cert`/`tls-key` (mTLS caches). | **Fixed 2026-12-28:** `ssl-cert-file` with upstream precedence; mTLS is `tls-certificate`/`tls-private-key` at the pin (concern 25). Load the CA file into the reqwest `ClientBuilder` (`add_root_certificate`, roots replaced as curl's CAINFO). Add an `Identity` from the PEM cert and key. | S | none (reqwest rustls features already on; verify `Identity` builds offline) |
| 9 | 248 (new) | Substituters of type `ssh://`, `ssh-ng://`, `daemon`/`unix://` and local stores at another root are skipped with a warning. Upstream supports all of them (e.g. `substituters = ssh-ng://cachehost`). | **Fixed 2026-12-28** (all listed types; `nix-copy-ssh-ng` passes with ekabuildd as its remote, concern 261; relocated real store dir fixed, concern 260). Wrap `ekabuild-peer`'s existing serve and worker clients (`WorkerClient`, `QueryPathInfo` + `NarFromPath` / `cmdDumpStorePath`) as a `Cache` implementation in `ekabuild-subst`. | M | none |
| 10 | 25 (c) | No `s3://` substituters (common in organisations). | **Fixed 2026-12-28** (Decision 40 (b), concern 25 (c)): read-only `s3://` substituters and `builtin:fetchurl` `s3://` URLs, hand-rolled SigV4 over `sha2` (`ekabuild-subst::s3`), upstream's URL parameters (`region`, `endpoint`, `profile`, `scheme`, `addressing-style`) and credential chain (environment, shared config/credentials files, STS web identity, ECS, IMDS); module `extraCredentials.aws-credentials`/`aws-config`. SSO profiles, profile role assumption (`role_arn` with `source_profile`/`credential_source`/`web_identity_token_file`, chained) and `credential_process` fixed 2026-12-28 (concern 25). Was: a `Cache` over S3 with SigV4 and the AWS credential chain. | L | Decision 40 (b) |
| 11 | 202 | `gc-reserved-space` is ignored: there is no `db/reserved` reserve. A full disk can leave ekabuild's DB unable to commit the GC's deletions, and then the GC itself fails. | **Fixed 2026-12-28:** `<ekabuild state>/reserved` (concern 202). Keep a reserve file (default 8 MiB) in ekabuild's state dir and delete it at the start of a deleting GC, as upstream's `LocalStore` constructor and `collectGarbage` do. Add a test with `_NIX_TEST_FREE_SPACE_FILE`, or a small loop-mounted file system. | S | none |
| 12 | 235 | **Done (2026-12-28) except CAS byte progress (N: 235).** Substitution progress: no `resProgress` on the worker-level `actCopyPaths` and no `resSetExpected` totals, so the progress bar has no "x/y copied, N MiB DL". No `actFileTransfer`, no byte progress for CAS downloads, and warnings from other threads are not captured. | Port `Worker::updateProgress`: count substitutions per request, and send `setExpected(actCopyPath)` from the `QueryMissing` sizes and `setExpected(actFileTransfer)`. Nest `actFileTransfer` under `actCopyPath`. | S–M | none |
| 13 | 99 (deferred: user runs the ~200-package sample on a larger instance, 2026-12-29) | The nixpkgs leaf sample has 83 packages, not the design's ~200 (exit criterion 2). | Extend `conformance/difftest/nixpkgs-sample.nix` and run `nix run .#difftest-nixpkgs`. | M | network; another agent is working on the nixpkgs difftest |

Found after the triage: **256** (B for owner mode on NixOS): the OpenSSH
client (root and users, so `nix copy` and remote builds *from* the machine)
and logrotate refuse store files not owned by root, and the daemon user owns
them (Decision 23). **Fixed 2026-12-28** (user decision): the module's
`ownerStoreView = "idmapped"` (the default in owner mode on `/nix/store`,
kernel ≥ 5.12) mounts a read-only idmapped view of the store early in boot
that shows the daemon's files as `root:root` to everything but ekabuildd,
which writes through its own unmapped view. Tested in `vm-owner-tooling`
(ssh, logrotate, builds, substitution, GC, optimise, verify, a reboot) and
`vm-owner` (takeover, rollback, forward again).

The exit criteria also need the suite items in §1: `orchestrator-post-hook`
(item 5). The four `local-store-only` xfails stay as known differences
(N: 69).

## 3. N: known differences for the beta

These ship in the beta. Each needs a line in the release notes, and none
blocks.

| # | Known difference |
|---|---|
| 8 | Error framing: an untrusted `AddBuildLog` or a bad `AddToStore` method consumes its payload, so the stream is recoverable where upstream's is desynchronised. Untrusted `repair` combined with a bad method is recoverable (upstream: fatal). |
| 10 | `QueryActiveBuilds` (op 48, a Determinate extension, advertised only to clients that offer it, concern 450) from an untrusted client is a recoverable error. |
| 16 | `--stdio --process-ops` is accepted but forwards. `--force-untrusted` to a daemon store needs client protocol ≥ 1.38 (older clients are refused, never trusted). |
| 29 | A reference cycle served by a *signed* cache could deadlock two substitutions (malicious metadata only). |
| 53 | (c) Admission is priority, then FIFO (then, between requests, weighted fair share by `-jN`). (a), (b), (d) (Decision 40 (c)) and (e) are fixed. |
| 65 | A build several clients want runs once, with the oldest request's settings (upstream: the first client's worker builds under its own, the others wait for its lock and find the outputs valid, so on success the outcome is the same, their hooks and keys unused as upstream). If it fails, every interested request gets the failure, where upstream's other clients each build again under their own settings (their `keep-failed` applying to their own attempt). The later requests see the build's log and `Built` instead of `waiting for lock on …` and `AlreadyValid`. `QueryActiveBuilds` reports a subset of fields. (An explicit client `cores` no longer oversubscribes `build-cpus`; fixed 2026-12-28.) |
| 69 | Tools that open the C++ local store directly (`nix-store --dump-db/--load-db/--register-validity`, `--repair-path`, `env -u NIX_REMOTE nix store delete`) do not see ekabuild's DB. In owner mode the fence blocks them. These are the four `local-store-only` xfails. |
| 66 | Activities: `expected` in `actBuilds` ("x/y built") counts builds once seen waiting or running; upstream counts `DerivationGoal`s from their creation (also of outputs then substituted), so it shows e.g. `0/3` where ekabuildd shows `0/1`, and may end at `2/3` where ekabuildd ends at `2/2`. `actCopyPaths` counts downloads from their start. Everything else in the activity tree matches upstream (`conformance/activity`, flake check `activity-ekabuild`). |
| 235 | A failed HTTP transfer (a narinfo 404) shows no `actFileTransfer` (upstream: one or none, depending on timing). CAS (chunked) downloads, off by default, show no byte progress. |
| 76 | An auto-GC's progress lines go to the daemon's log; upstream's auto-GC thread logs them to the client whose worker started it. (A `CollectGarbage`'s lines reach its client as upstream's; fixed 2026-12-28.) |
| 86 | Fixed by Decision 40 (c): a client's `-jN` is a per-request share of the daemon-wide pool (at most N local builds, contended slots in proportion to N); `build.sh`'s `-j1` block passes without the harness restart. As upstream, the fixed `SetOptions` fields (`max-jobs`, `cores`, …) apply for untrusted clients too (corrected 2026-12-28; `nix:src/libstore/daemon.cc:235-245`), only the overrides map is restricted. Remaining difference: a build several requests share counts against only one of them (the one with the lowest `used / N`). |
| 141 | Placement choices for remote builders. A `--check` of an output held only on a remote builder (h) is untested. (j) is fixed (`ekabuild-sched/src/msg.rs`). |
| 151 | Partly fixed 2026-12-28: `--stdio` sessions on one relocated store that differ only in session-scoped settings (substituters, keys, `require-sigs`, sandbox and hook settings, …) now share one server and run concurrently, each with its own settings. Sessions that differ in a daemon-wide setting (`system-features`, `max-jobs`, `cores`, `system`, `extra-platforms`, `experimental-features`, …) still get separate servers, which take turns on the store (a waiting session waits up to 300 s). |
| 165 | Two lock tables: a client add or remote import of a floating-CA path can race a local registration of the same path (`ca-derivations` only, an experimental feature). |
| 193 | `uid-range` builds: the builder holds no capabilities over the build's own mount and net namespaces, and there is no `/sys` or cgroup-fs delegation. |
| 196 | Sandbox setup lines are logged to the client at upstream's levels since 2026-12-28 (`-vv`/`-vvv`/`-vvvv`); the bind-mount lines show ekabuild's chroot paths. The daemon's own FODs reach the LAN, as upstream's do. The loopback part was B (249), fixed for proxies (Decision 40 (a)); other host loopback services (a localhost mirror) stay unreachable under `pasta`. |
| 252 (new) | Partly fixed 2026-12-28 (`download-attempts` bug, `download-speed`, `user-agent-suffix`, empty `build-hook`; client transfer overrides such as `connect-timeout` reach substitution; `http2`; `allow-symlinked-store`; `warn-large-path-threshold` is client-side upstream too). Still parsed but not acted on: `http3` (no HTTP/3 in the HTTP client; curl falls back to HTTP/2 or 1.1 without it, so only the protocol differs), `build-poll-interval` (lock waits are woken at once, not polled: timing only), `auto-allocate-uids`/`start-id`/`id-count` (replaced by `build-uid-broker`), `plugin-files`, `download-buffer-size`, `nar-buffer-size`, a `build-hook` other than empty or the default (offloading is built in). `builtin:fetchurl` ignores `http2` and retries with fixed delays (100 ms doubling to 60 s, no jitter), not `filetransfer-retry-delay*`. `builders-use-substitutes` is daemon-wide (a trusted client's override is ignored): remote connections are shared. `allow-symlinked-store` is checked when the daemon starts (upstream: when a connection opens the store). |
| 253 (new) | Partly fixed 2026-12-28 (`nix-daemon`'s `LegacyArgs` and setting flags; `local?read-only=true` and `--readonly-mode` serve read-only; the store is upstream's `store` setting: `--store`, `--option store`, `nix.conf`/`NIX_CONFIG`, `NIX_REMOTE`; the local store's URI parameters `ignore-gc-delete-failure`, `trusted`, `priority`, `want-mass-query`, `path-info-cache-size`). The daemon serves only local stores (and, with `--stdio`, forwards to `daemon`/`unix://`): a socket daemon given `daemon`, `unix://` or another type refuses to start, where upstream would open that store per connection. A read-only store's refusals of writes have ekabuild's text ("the store is read-only"), where upstream's come from SQLite or the file system; only a substitution's is upstream's. |
| 25 (c) | `s3://`: SSO, profile role assumption and `credential_process` are implemented as aws-c-auth 1.0.0 (2026-12-28). STS, SSO and expiring `credential_process` credentials are cached until 5 minutes before they expire (upstream asks its providers on every request); an endpoint override with a scheme is used as a URL (upstream takes it for a host name). A narinfo `URL` with a query keeps the cache's S3 parameters (upstream then drops them and falls back to `us-east-1` on AWS). |
| 255 | harmonia ≥ 3 (`services.harmonia` in current nixpkgs) cannot serve an owner-mode store: it reads C++ Nix's `db.sqlite` itself, which ekabuild never writes (Decision 12), so ekabuild-era paths are missing and collected paths keep stale narinfos. Workaround: nix-serve (`services.nix-serve`) or harmonia 1.x, which ask the daemon (both tested in `vm-owner-tooling`). Decided as a known difference (user, 2026-12-28). |
| 272 | Found by `ekabuild-difftest ops` (2026-12-30). Fixed 2026-12-31 (concern 280): `QueryReferrers` of a path that is not valid returns an empty set, as upstream. |
| 273 (new) | `CollectGarbage` reports fewer paths: upstream leaves a failed add's (or a wrong-hash FOD's) path and `.lock` file in the store dir and later lists and deletes them; ekabuild cleans up at once. Accepted. |
| 274 (new) | Open: operation errors (`STDERR_ERROR`) lack upstream's ANSI magenta around paths and hashes (text otherwise identical). |
| 275 (new) | Open: `AddToStoreNar`/`AddMultipleToStore` with both a wrong NAR hash and an invalid reference report the reference, upstream the hash mismatch. |
| 391 (new) | Found by protocol replay (concern 390, 2026-12-31). Open: `OptimiseStore`'s `actOptimiseStore` activity starts at level Info, upstream's at Error (one-line fix in `ekabuildd/src/optimise.rs`); registered in `conformance/difftest/divergences.toml` until fixed. |

## 4. D: deferred until after the beta

4, 5, 6, 7 (harness and process), 13 (GC liveness speed), 22 (guest
mode, not the replacement mode; 38's temp roots fixed 2026-12-30, concern 271), 37, 42, 54, 63, 68, 81, 82, 90 (recursive
daemon stop, tests only), 93, 94, 96, 100, 102, 103, 112, 114, 115, 117,
118 (test hooks in release binaries; ekabuildd also has
`EKABUILD_TEST_CUT_FETCH_STREAM` and `EKABUILD_TEST_LIE_TO_GRANTEES`, only
settable through the daemon's own environment), 119, 122, 124, 125, 126, 128,
131, 133, 137, 139, 145 ((j) rest), 147 ((b): a C++ chroot-store SQLite race),
154, 155, 156, 157, 159, 160, 162 (`verified` builder trust is opt-in),
164, 166, 167, 168, 169, 172 (decision log, `block()` delay; its post-hook
part is B under 163), 173, 174, 177, 178, 179, 180 (estimates default, the
user's call after the soak), 184, 186, 187, 188, 189, 191, 197, 198, 199, 201
(peers' FOD egress), 204, 205, 209, 212 (`ekabuild-trees` is experimental),
213, 214, 215, 216, 226, 227, 228, 230, 231, 232, 233, 242, 243.

None of these are reached with the module's defaults, except the performance
items (37, 54, 63, 68, 93, 96), which cost time but are correct.

## 5. X: stale, can be closed

| # | Why |
|---|---|
| 36 | The `ekabuild-roots` roots daemon is on by default (Decision 37 (a)) and covers runtime roots of other users. The relocated-store part was fixed on 2026-12-27. The privhelper is deferred by decision, not as a gap. |
| 39 | Its remainder moved to concern 235. |
| 44 | Concern 19 is fixed (`Masker::check_invariants_at`). The rest mirrors upstream's quirk and its unbounded cache. |
| 46 | The WP6 leftovers landed with the executor: the `/homeless-shelter` check (`ekabuild-build/src/local.rs:964`) and the `.attrs.*`/`passAsFile` files, which the sandbox difftest exercises. The rest mirrors upstream's `writeShell` quirks. |
| 144 | (g) and (h) are fixed and the rest is Accepted; the status should read "Fixed/Accepted". |
| 149 | (d) and (f) are fixed and the rest is Accepted. |
| 176 | Superseded by 185 and 209 (both Fixed). |

Also noted: concern 40 (marked Fixed) still lists `keep-env-derivations` as
not done, but that setting is client-only (`nix:src/nix/nix-env/nix-env.cc`).
Its other leftover, `db/reserved`, is B (202 / item 11).

## 6. Gaps found that were not concerns (added as 246–254)

- **246 (B):** module environment parity with nixpkgs' `nix-daemon.nix`
  (proxy, `nix.envVars`, CA bundle).
- **247 (B):** root-only files and hook identity under the unprivileged daemon.
- **248 (B):** `ssh://`, `ssh-ng://`, `daemon` and other-root local stores as
  substituters.
- **249 (B, fixed by Decision 40 (a)):** FODs cannot reach host loopback
  under the default `pasta`; local proxies' ports are now forwarded.
- **250–254 (N):** repair on adds, experimental gates and error texts,
  ignored settings and the `download-attempts` bug, CLI flags and store-URI
  parameters, default platforms and features.

Checked and matching upstream (no gap): the handshake (1.18–1.38, features,
version `2.37.0`, trust flag), removed ops, every trust check and its text,
the `SetOptions` untrusted whitelist and the "ignoring untrusted substituter"
filtering, the `FindRoots` censoring, `AddPermRoot`/`AddIndirectRoot`,
`BuildDerivation` trust, build logs (`drvs/xx/…bz2`, `compress-build-log`),
`trusted-users` matching rules (`@group` by primary group or member list),
the `build-users-group` refusal, and the "Failed to find a machine" warning.

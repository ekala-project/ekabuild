# M6 exit criteria: results

*Run 2026-12-26 on the author's workstation (AMD Ryzen AI 9 HX 370, 24 threads, 46 GiB RAM, NVMe, kernel 6.18.44), with KVM. The VM tests, the peer difftest and the conformance checks ran offline inside the Nix build sandbox; the W5 benchmark ran outside it (`nix run .#bench-peers`), because it shares the M4 channel fixture from `~/.cache/ekabuild-bench` into the VMs. The ekabuild package under test is the M6 tree at `bc81948` plus the WP9 changes below, built in a separate worktree: M7 work was in progress in the same tree at the same time (sandbox subuids, placement estimates, build history) and is not in it. Design: [m6-design.md](m6-design.md); WP9 is §9; the gate is §1.2 with Decision 35's revised E4.*

## Summary

| Gate | Target | Result | Pass |
|---|---|---|---|
| **E1** intermediates never touch home | 0 intermediate bytes over home's links; no relay fallback; home's link ≤ 1% of the intermediate bytes | `vm-peers` W1 pipeline (2 × 32 MiB intermediates, alternating peers): **0 relayed bytes, 0 fallbacks**; home's links carried **41.9 KB = 0.06%** of the 64 MiB (iptables counters), while A↔B carried 35.0 MB each way | **yes** |
| **E2** resumable large transfers | completes after 3 cuts; re-sent ≤ cuts × 64 MiB; never from zero | `vm-peer-faults`: a 512 MiB intermediate cut by a 30 s link drop, a receiver `SIGKILL` and a sender `SIGKILL`: completes peer to peer; A received **593.4 MB** for 536.9 MB (+10.5%, framing included; bound +201 MB). `mesh.rs`: 3 source-side cuts of a 2.6 MB fetch cost **+21.8 KB (0.8%)** | **yes** |
| **E3** builds survive peer loss | every build completes; nothing partial valid; no client-visible `Lost` | `vm-peer-faults`: a peer crashed mid-build, the build was re-placed and completed on the other peer (74.6 s after the crash). `mesh.rs`: a lost holder's intermediate is rebuilt elsewhere | **yes** |
| **E4** (Decision 35) chunk-level never ships more than path-level; estimator within its error bound | per seed, sample ≤ path bytes; every estimate within 6σ | WP9: `ekabuild-placesim affinity` (5 seeds) mean 1.06× fewer bytes but **more than path-level on 3 of 5 seeds (up to +13.7%)**, the exact oracle too; W5 in VMs (n = 1) 1.36× more bytes, 1.51× slower. **After the fix below** (`choose_guarded`): **0 of 5 seeds and 0 of 20 seeds ship more** (mean 1.10× and 1.17× fewer bytes, makespan 8% and 12% lower, no seed slower); 1 of 50 seeds ships 4.5% more (makespan +1.5%). Estimator: **0 beyond 3σ** (max 2.7σ over 24,935 estimates). W5 in VMs not re-run | estimator **yes**; bytes **yes** on the benchmark's 5 and 20 seeds (1 of 50: no) |
| **E5** peer deltas | within 1.5× of M4b's deltas, sender CPU ≤ 2× wall on 2 cores (WP8); end to end in VMs | WP8: 1.18× of M4b, 9.5 CPU-s. `vm-peers`: a 16 MiB "rebuilt" blob (every chunk changed) moved as **49.9 KB instead of 12.76 MB of chunks (256×)**, peer to peer | **yes** |
| No regression | M5's checks; 0 unchecked imports | conformance-ekabuild **222/26/5 xfail** (remote suite 8 pass + 1 xfail), control **227/26/0**, all as expected; 0 unchecked imports in every VM test and W5 run | **yes** |

## Integration tests (`ekabuildd/tests/mesh.rs`, `lease.rs`)

Three ekabuildd instances on temporary relocated stores, iroh on loopback, relays off (§9.2; the tests live in `ekabuildd/tests/` rather than `ekabuild-peer/tests/peer.rs` because they drive the daemon binary).

- **New: `peer_fetch_cut_mid_transfer_resumes` (E2, the case WP5 left open, concern 174 (h)).** B's fault hook `EKABUILD_TEST_CUT_FETCH_STREAM=262144,3` (`ekabuildd/src/cas_ops.rs`, read once, test-only) ends the first three `CasFetchStream`s it serves after about 256 KiB each, as a lost connection would (an error after `STDERR_LAST` closes the session). A re-dials B, re-presents home's grant, asks `CasMissing` and goes on: the build succeeds peer to peer with **3 resumes**, no relay and no fallback. A second fetch of an intermediate of the same size and compressibility (another generator seed) runs uncut for comparison: **2,628,520 bytes cut against 2,606,672 uncut (+0.8%)**. A restart from zero would have re-sent 3 × 256 KiB (+30%). Cuts commit the verified records (`fetch_stream` commits on a break), so what is re-sent is the cut record and the extra `CasMissing` keys.
- Existing (WP5, WP6): direct `PeerFetch` with 0 relayed bytes, a refused grant falling back to a relay, an unsigned intermediate refused, a lost holder rebuilt; leases (issue, accept, build, drain, revoke, quota, scoped reads, ticket tampering, `ekalease1`).

## VM tests (§9.3)

`nix/tests/peer-lib.nix` (on `remote-lib.nix`): home and the peers run `services.ekabuild` on the relocated store of M5's tests, configured through the module's new `peer` options (below): fixed node keys (snakeoil, `peer.nodeKeyFile`), `peer.listen = 0.0.0.0:7461`, `peer.allow.<home> = build, serve, orchestrate`, `peer.openFirewall`, the peers' `builder-1` signing key, and home's upload key (`peer.uploadKeyFile`) in the peers' `trusted-public-keys`. Home has `max-jobs = 0` and one `ekabuild://` machine per peer supporting feature `on-<name>`, so tests steer stages by feature. Direct addresses only.

| Check | What it runs | Result |
|---|---|---|
| `vm-peers` | E1: the W1 pipeline s1 (32 MiB, on B) → s2 (reads s1, writes 32 MiB, on A) → s3 (on B, a hash; only it is wanted). E5: `bump-blob` (16 MiB, base64 text with a store path every 8 KiB) built on B and fetched by A; then its "rebuild" (every store hash changed by `sed`, so no 16 KiB chunk survives) built on B and fetched by A | E1 as in the summary: per build `homeBytes = relayedBytes = 0`; A and B each fetched one 33.8 MB intermediate directly; s3's output came home (447 bytes). E5: A asked B for a `delta.v1` against the old blob it held (same name): **49,868 bytes** against 12,757,194 for the first fetch; the result equals `sed` applied to the old blob. Signed imports only; home store verifies |
| `vm-peer-faults` | E2: a 512 MiB intermediate on B fetched by A, B's egress shaped to 150 Mbit/s; at 20%, 45% and 70% received: a 30 s `iptables DROP` of A↔B, `systemctl kill -s KILL` of A's daemon (home loses the staging connection and re-places the job on A, which fetches again from what it committed), and the same on B (A re-dials B). E3: a 30 s build, the peer running it crashed (`crash()`) | E2: completes peer to peer (0 relayed, 0 fallbacks); A's counter of bytes from B: **593,350,285** (cuts at 111, 255 and 384 MB). The second fetch after the receiver kill moved 323 MB with 1 resume. E3: A crashed; the build completed on B 74.6 s later; nothing partial valid at home |
| `vm-lease` | lender (ekabuildd, `peer.lease.lend`), borrower (ekabuildd, `max-jobs = 1`), stock (the pin's `nix daemon --stdio --force-untrusted` behind `ekabuild-ekalease1-lender`, ekapkgs's protocol) | issue → accept (`--trust trusted`, the key from the ticket) → a build runs on the lender (usage: 1 build, 0.9 MB in); **drain**: the next build is placed at home; **revoke**: both sides show `revoked`; a second lease **revoked mid-build**: the build completes at home; an **`ekalease1` ticket**: the build runs on the stock lender and its `builder-1`-signed output is imported. Signed imports only |

`vm-module`, `vm-m3-builds`, `vm-remote-ekabuild`, `vm-remote-faults` and `module-owner-units` still pass with the changed module and staging; `module-peer-units` covers the new options: the latter evaluates a peer with every new option and checks the rendered `nix.conf`, the key install and the firewall, and that bad values (host names in `listen`, a short node id, `allow` without `listen`, a key in the store, a relay that is not a URL) fail their assertions.

**Relays** (D4, concern 166; added 2026-12-27): `vm-peer-relay` runs home, A and B with UDP between every pair dropped and a local `iroh-relay` server (`ekabuild-test-relay`, plain HTTP) on home; A and B are homed on it, home knows them by `relay=` only. A build on B, and an 8 MiB intermediate from B to A, both pass; the intermediate went peer to peer through the relay (0 home-relayed bytes; the relay forwarded 10.6 MB each way). It found that `relay=` was ignored with `peer-relays = none` (fixed). The other VM tests still use direct addresses.

## Peer difftest (§9.3)

`ekabuild-difftest --candidate ekabuild-peers` (`crates/ekabuild-difftest/src/peers.rs`): the candidate is an ekabuildd home with `max-jobs = 0` on the run directory (same store paths as every backend) and two ekabuildd peers over iroh on loopback, each on a relocated store with the run's logical store dir, peers signing with test keys home trusts, home countersigning with an upload key the peers trust. Every probe is built on a peer. Checks `difftest-ekabuild-peers` and `difftest-ekabuild-peers-sandbox`.

| Run | Same | Unsupported | Different | Links (home's `remote/machines.json`) |
|---|---|---|---|---|
| unsandboxed probes | **13** | 0 | 0 | 11 remote builds, 10 outputs copied home, 0 relayed bytes, 0 fallbacks, 0 unchecked imports |
| `--sandbox` (+ sandbox probes) | **18** | 1 (`sandbox-build-dir`) | 0 | 17 remote builds, 16 outputs copied home, 0 relayed, 0 fallbacks, 0 unchecked |

Normalisations, all upstream behaviour for remote builds (`record::compare_with`): imported outputs are not `ultimate` and carry the builder's signatures; a remote failure's message has the hook's prefix "build of '…' on '…' failed: "; and a probe whose client settings a remote builder does not receive is unsupported (`sandbox-build-dir`: upstream forwards only `timeout`, `max-silent-time`, `max-build-log-size` and `keep-failed`, `legacy-ssh-store.cc` `buildSettings`). Everything else — statuses, error messages, build logs (`trivial`, `failing`), narHash, narSize, references, CA, deriver, the sandbox's view (`sandbox-identity`, `-proc`, `-network`, `-fod-network`, `-seccomp`) — is identical. The peers always build in the namespace sandbox, as a relocated store must (upstream's diverted stores do the same). The probes have no stage that another stage consumes on another machine, so the peer-to-peer path count is 0 here; E1 is measured by `vm-peers` and `mesh.rs`.

## E4: chunk-level affinity (Decision 35)

`ekabuild-placesim affinity --cache ~/.cache/ekabuild-bench/channel --old paths-r7d --new paths-r0` (`crates/ekabuild-bench/src/affinity.rs`; real manifests of the glibc mass rebuild; peers A (holds R-7d), B, C; 4 slots; 100 Mbit/s home link; 50 `sleep 5` jobs; the real `cost`/`choose`). WP9 added the error-bound check: every usable estimate of every candidate with ≥ 16 sampled missing chunks, as `|est − exact| / exact` in units of `σ = √(1.36/m)`, the bound of `estimate_error_is_bounded` (< 6σ).

| seed | path MiB / s | sample MiB / s | exact MiB / s | only-A MiB / s | estimates checked / > 3σ / > 6σ (max) |
|---|---|---|---|---|---|
| 0 | 377.4 / 43.8 | 428.9 / 44.0 | 418.5 / 44.2 | 281.8 / 72.2 | 829 / 0 / 0 (2.1σ) |
| 1 | 701.5 / 68.0 | 701.5 / 68.0 | 709.2 / 68.3 | 537.1 / 95.5 | 1714 / 0 / 0 (2.6σ) |
| 2 | 439.9 / 47.6 | 449.0 / 49.8 | 449.0 / 49.8 | 298.0 / 79.7 | 734 / 0 / 0 (1.8σ) |
| 3 | 786.6 / 80.8 | 537.0 / 59.1 | 565.4 / 61.2 | 426.6 / 85.4 | 623 / 0 / 0 (2.8σ) |
| 4 | 424.7 / 49.4 | 465.7 / 54.5 | 486.2 / 52.2 | 332.8 / 80.4 | 1369 / 0 / 0 (2.2σ) |
| mean | 546.0 / 57.9 | 516.4 / 55.1 | | | 5,269 / 0 / 0 (2.8σ) |

- **The estimator holds its bound** on real data: no estimate beyond 3σ. The `ekabuild-sched` estimator tests pass (`estimate_is_unbiased`: bias < 2% over 300 stores; `estimate_error_is_bounded`: proptest, < 6σ).
- **"Never ships more than path-level" does not hold per seed.** On seeds 0, 2 and 4 chunk-level placement ships 13.7%, 2.1% and 9.7% more bytes than path-level. It is not the estimator: the exact oracle ships more on the same seeds (10.9%, 2.1%, 14.5%). With 5 s jobs `W` dominates within the first round (concern 176 (c)), and a cost model that sees the true staging bytes trades some of them for wall clock (seed 3: 31% fewer bytes and 27% faster). On the mean it is 1.06× fewer bytes and 5% faster. The measured ceiling is 1.46× ("only A", 45% slower).

### Fix: chunk samples only move a job towards fewer bytes

**Diagnosis** (the decision logs of seeds 0 and 8: every candidate's `W`, `S`, `T` and exact missing bytes at each start). Chunk-level placement did not mis-estimate; it costed shipping differently. Path-level costs a non-holder at `narSize × (1 − ρ)`, and `ρ` of an empty peer starts at 0, so B and C look expensive; chunk-level costs them at their *stored, compressed* missing bytes, about a third of that. With 5 s jobs and A's slots full within the first round, B and C then won strictly (seed 0, job 24: 27 MiB shipped to C to save 1.4 s of waiting for A) or by a near-tie decided by free slots (job 20: `T` 9.4 s on A against 9.6 s on B, 42 MiB shipped; job 37: 20 MiB). Each such decision is correct for wall clock and wrong for bytes; the exact oracle makes the same trades. A first guard that compared the chunk-level choice's bytes with the path-level choice's still lost on 3 of 20 seeds: a candidate without a usable sample estimate (< 32 sampled chunks) was compared at its NAR size against another's compressed estimate (seed 8, job 9).

**Rule** (`ekabuild-sched` `place::choose_guarded`, used by `ExecutorSet::decide` and `should_move`): every candidate is scored twice, path-level (M5) and chunk-level (M6c). The chunk-level choice is taken only when it is the path-level choice too, or when both candidates have a chunk-level estimate covering all their missing inputs and the chunk-level choice is sent at most 90% of the path-level choice's bytes and at least 1 MiB fewer; otherwise the path-level choice stands (a `debug` `affinity … kept path-level` line). Chunk samples thus only add affinity: they can find that a machine already holds the content, but never make shipping to another machine look cheaper than M5 does. A waiting job moves (`should_move`) on path-level costs as in M5, or on chunk-level costs only under the same byte condition. Tests: `cost.rs` `chunk_level_only_moves_towards_fewer_bytes`, `tests/place.rs` `chunk_samples_never_ship_more_than_path_level` (fails without the rule), and the existing `chunk_samples_pick_the_chunk_richer_machine` still passes.

**Result** (`affinity` now also reports `sample-raw`, M6c without the rule, and how often the rule kept the path-level choice; `exact` is guarded the same way):

| seed | path MiB / s | sample MiB / s | sample-raw MiB / s | exact MiB / s | kept path-level | estimates checked / > 3σ (max) |
|---|---|---|---|---|---|---|
| 0 | 377.4 / 43.8 | 377.4 / 43.8 | 428.9 / 44.0 | 377.4 / 43.8 | 43 | 997 / 0 (1.7σ) |
| 1 | 701.5 / 68.0 | 701.5 / 68.0 | 701.5 / 68.0 | 701.5 / 68.0 | 45 | 1714 / 0 (2.6σ) |
| 2 | 439.9 / 47.6 | 439.9 / 47.6 | 449.0 / 49.8 | 439.9 / 47.6 | 24 | 829 / 0 (2.0σ) |
| 3 | 786.6 / 80.8 | **541.5 / 58.7** | 537.0 / 59.1 | 541.5 / 58.7 | 24 | 785 / 0 (2.5σ) |
| 4 | 424.7 / 49.4 | 424.7 / 49.4 | 465.7 / 54.5 | 424.7 / 49.4 | 57 | 1446 / 0 (2.2σ) |
| mean | 546.0 / 57.9 | **497.0 / 53.5** | | | | 5,771 / 0 (2.6σ) |

- **5 seeds: 0 ship more** (mean 1.10× fewer bytes, makespan 7.6% lower, no seed slower). **20 seeds: 0 ship more**, mean 505.5 → 432.1 MiB (1.17×), makespan 54.3 → 47.7 s, no seed slower; on 15 of 20 seeds the result is identical to path-level, on 5 it is 20–56% fewer bytes and 17–48% faster (seeds 3, 9, 16, 18, 19). Estimator: 24,935 estimates, 0 beyond 3σ (max 2.7σ).
- **50 seeds: 1 ships more** (seed 30: 790.7 against 756.6 MiB, +4.5%, makespan +1.5%); mean 520.8 → 434.4 MiB (1.20×), 55.6 → 48.1 s. The decision log shows a correct saving followed by a lost amortisation: the rule moved job 2's closure to A (78.6 instead of 198.9 MiB to C), and a later job that needs most of that closure found A busy and shipped 120 MiB to B, where path-level had it on C already. A per-job rule cannot see that a closure shipped now serves later jobs; a closure-aware term would have to predict the queue. Margins of 75% and 50% instead of 90% do not help (1 and 2 of 50 seeds).
- Sensitivity (20 seeds each): 2 slots 1 of 20 more (+0.4%); 8 slots 1 of 20 (+18.4%, makespan +15.7%); 20 Mbit/s 0 of 20; 1 Gbit/s 2 of 20 (up to +9.9%); 60 s jobs 4 of 20 (up to +11.6%); 100 jobs 0 of 20. Means are 1.09–1.25× fewer bytes and faster in every setting. Outside the benchmark's shape, "never" is not guaranteed; on average chunk-level still wins.
- Not re-run: W5 in VMs (`nix run .#bench-peers`, 1.36× more bytes before the rule).

## W5 "bump" in VMs

`conformance/bench/peers/` (`bench.nix`, `bench.py`, `jobs.nix`, `report.py`); `nix run .#bench-peers -- DIR` (outside the sandbox: the fixture is shared from the host).

- **Fleet.** Four VMs (2 vCPU, 3 GiB each): home (ekabuildd, `max-jobs = 0`, eth1 egress shaped to 100 Mbit/s) and peers A, B, C (ekabuildd over iroh, 4 slots each, direct addresses).
- **Data.** The M4 channel fixture's CAS cache (`~/.cache/ekabuild-bench/channel`, served inside the VMs by `ekabuild-bench-serve`, since the host's packs are mode 0600). 50 jobs, each needing the closure of a random R0 path that R-7d lacks (seed 0): 264 paths, 1.16 GiB of NAR, realised at home. A holds the R-7d paths named as those of the jobs' closures, with their closures (255 paths, 0.82 GiB); the whole R-7d (7.8 GiB) overran the VMs' disk images, so A holds the relevant part of the old generation, not all of it. B and C are empty.
- **Jobs.** `sleep 5` each, all requested at once; placement chooses among A, B and C; inputs are staged from home by CAS (`CasPushStream`, no deltas).
- **Modes.** `path` (`remote-chunk-affinity = false`, M5's `narSize × (1 − ρ)`) and `sample` (M6c), each on a fresh boot with the same jobs. One run each (n = 1).

| Mode | Wall s | Staged MiB (home → peers) | Home eth1 tx MiB | Jobs A/B/C | `est=sample` lines |
|---|---|---|---|---|---|
| path (M5) | **66.0** | **343.7** | 529.6 | 19/17/14 | 0 |
| sample (M6c) | 99.7 | 466.2 | 606.2 | 19/14/17 | 785 |

**Chunk-level placement shipped 1.36× more bytes and took 1.51× longer than path-level** in this run. A took 19 jobs in both modes, but was staged 151 MB with samples against 82 MB without: the estimate did not steer the jobs whose inputs A held towards A. With n = 1, one seed and a partial old generation this is not a precise measurement, but it agrees in direction with the simulator's per-seed results (more bytes on 3 of 5 seeds) and does not support E4's "never more than path-level". Every import was signed (50 by signature, 0 unchecked) in both runs. Home's eth1 transmit counter exceeds the staged bytes by 30–54% (it also counts framing, `CasMissing` and inventory traffic, and the `.drv` uploads; not analysed further); it is reported, not used for the comparison.

## E5 and the W5 run WP8 left open

WP8 measured the codec (`research/experiments/dedup-results.md`, "M6 peer deltas": zstd 3, 1.18× of M4b's bytes, 9.5 sender CPU-seconds). WP9 adds the end-to-end run between two VM peers (`vm-peers`): a target every chunk of which changed moves as a 49.9 KB delta instead of 12.76 MB of chunks, verified against the target digest and re-chunked on arrival. W5's jobs stage from home (`CasPushStream`), which gets no deltas (concern 178 (a)), so W5 measures placement, not deltas. Still unmeasured: the weekly bump's *version-change* subset between peers (concern 178 (h)).

## Conformance

Upstream's functional tests (`checks.x86_64-linux.conformance-{ekabuild,control}`, the 2.37.0 pin, in the build sandbox), with the WP9 package:

| Check | Pass | Skip | Fail | Expectations |
|---|---|---|---|---|
| `conformance-ekabuild` | **222** | 26 | 5 (all `xfail`, including `orchestrator-post-hook`) | all match |
| `conformance-control` | **227** | 26 | 0 | all match |

The M5 remote suite (`ekabuild-remote`, `conformance/remote/`) is in the ekabuild run: 8 pass and `orchestrator-post-hook` fails as expected; upstream's own `build-remote-*` tests pass. `difftest-ekabuild-peers{,-sandbox}` as above. The workspace gate (`cargo fmt --check`, `clippy -D warnings`, `cargo test --workspace`) passes on the WP9 worktree; one test, `recursive.rs` `sandboxed_recursive_nix_sees_added_paths`, failed once while four VMs were running and passed when rerun alone. `scripts/check.sh` on the shared tree (WP9 plus the M7 work in progress) passed fmt and clippy and every test but `peer_delta::tests::falls_back_without_base_or_over_budget`, which also failed once under load and passed alone (concern 189).

## Fixes and changes in WP9

- **Home signs what it stages with its upload key** (`remote-upload-secret-key-file`, `Granter::sign_uploads`, `ekabuild-peer/src/remote/stage.rs`; concern 145 (j)). Peers never trust home as a user (§8.2), so a home-only input that is neither content-addressed nor signed (busybox in the VM tests) was refused by every peer and the build was lost after three attempts. Now the NAR infos and the CAS manifests home stages carry its signature, which the fleet's peers trust (as §8.2 and M5 §4.1 intend).
- `remote-chunk-affinity` (default `true`): `false` keeps M5's `narSize × (1 − ρ)` for peers (W5's baseline).
- The E2 fault hook `EKABUILD_TEST_CUT_FETCH_STREAM` (test-only).
- `ekabuild-ekalease1-lender` (`ekabuild-bench`): ekapkgs's `lease grant` protocol in front of any `--stdio` daemon, for `vm-lease`.
- `ekabuild-difftest`: backend `ekabuild-peers`, remote normalisations, `EKABUILD_LOG` passed to the daemons.
- NixOS module: `services.ekabuild.peer.{listen, allow, relays, nodeKeyFile, uploadKeyFile, openFirewall, lease.lend, lease.grace}` with assertions; a peering daemon starts at boot (its endpoint must listen before any client connects).

## Not covered

- NAT traversal; connection migration (a UDP port change); TLS relays. (Relays: `vm-peer-relay`, above.)
- Added later (2026-12-27, concern 188): `vm-peer-faults` covers a lying peer (corrupted chunks: rejected, relayed by home; a wrong narHash: refused) and a peer GC between grant and fetch (home's pins hold); `vm-lease` covers lease expiry mid-build (the lender's build is killed, the borrower completes at home). Still open: a GC after the pins lapse.
- The lender's FOD-network and quota refusals in a VM (`pasta` and `__noChroot` refusals are not implemented, concern 179 (g)); quota refusals are in `lease.rs`.
- E2 at the design's 2 GiB (512 MiB here) and 3 cuts in one transfer only.

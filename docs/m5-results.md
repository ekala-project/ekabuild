# M5 exit criteria: results

*Run 2026-12-26 on the author's workstation (AMD Ryzen AI 9 HX 370, 24 threads, 46 GiB RAM, NVMe, kernel 6.18.44), with KVM. Everything ran offline inside the Nix build sandbox, except the one approved fetch of Nix 2.18.9 and 2.24.14 (D4, Decision 33). The ekabuild package under test is the M5 tree at `f904a20` plus the WP9 changes below. The M6 work that was in progress in the same tree (iroh) was not in it. Design: [m5-design.md](m5-design.md); WP9 is §8.*

## Summary

| Gate (§1.4, Decision 33) | Result |
|---|---|
| VM tests `remote-builds{,-ssh-ng}` with the client on `services.ekabuild`, plus a mixed stock + ekabuildd fleet, builder loss, and ekabuildd builders with CAS staging | **6 of 6 pass** (`vm-remote-*`) |
| Client matrix: stock 2.18, 2.24, 2.34 and 2.37 against the ekabuildd orchestrator | **4 of 4 pass**, against a 2.37 builder over `ssh-ng://` and a 2.34 builder over `ssh://` |
| Benchmark, D1 thresholds on 3 VMs | **All D1 thresholds met** (5 rounds, after the fixes below): W1 3.24×, W2 2.86×, W3 1.97×, W4 16.6×; home-link bytes for W1 12.0× fewer |
| Zero unchecked imports | **0** in every VM test and benchmark run (`remote/machines.json` `imports.unchecked`) |

Two placement defects were found by the benchmark and fixed in `ekabuild-sched` (see [Fixes](#fixes)). One of them alone cost W3 its margin before the fix.

## VM tests (§8.1)

The tests share `nix/tests/remote-lib.nix`. Home (the orchestrator) runs `services.ekabuild` on a *relocated* store: logical `/nix/store`, physical `/ekabuild-root/nix/store`, socket `/run/ekabuild/socket`. Clients use `unix:///run/ekabuild/socket?root=/ekabuild-root`, because the C++ `UDSRemoteStore` reads `.drv` files from the physical store. The VM's own `/nix/store` (the host store over 9p) stays with the NixOS nix-daemon. The unprivileged daemon could not take it over: its fresh database knows none of the host's root-owned, read-only paths there (concern 170). ssh runs as the `ekabuild` user, with a key it owns and the builders' host key in `programs.ssh.knownHosts` or the machine line's column 8. Builders sign with `secret-key-files`, and home trusts that key through `builderKeys`. The keys are test-only snakeoil keys, committed in `remote-lib.nix`.

| Check | What it runs | Assertions (all pass) |
|---|---|---|
| `vm-remote-builds` | Upstream `remote-builds.nix` (2.37.0): two stock builders over `ssh://` from `nix.buildMachines` (`useNixBuildMachines`), `max-jobs = 0` at home | The build runs on builder1. Upstream relies on file order; here builder1 has `speedFactor = 2`. Two concurrent builds spread over both builders. The failing build fails with its log. Every import is checked by signature. A machine named by address (no `builderKeys` match, key not in `trusted-public-keys`) fails with the §5.2 message *lacks a valid signature by a key trusted for that machine*, counted as rejected. After `builder1.block()` the build succeeds on builder2 (about 70 s, the ssh keepalive). `nix-store --verify --check-contents` passes |
| `vm-remote-builds-mixed` | The same, with builder1 a stock `nix-daemon` over `ssh://` and builder2 an ekabuildd over `ssh-ng://…?remote-program=ekabuildd&remote-store=unix://…`, both from `services.ekabuild.machines` | As above |
| `vm-remote-builds-ssh-ng` | Upstream `remote-builds-ssh-ng.nix` | The build runs on the builder. The client's stderr has the log and no `@nix` line. `nix-store --read-log` (the log ekabuildd wrote at home) has the `setPhase` line. The output was imported by signature |
| `vm-remote-faults` | Peer loss: two stock builders, a 30 s build placed on builder1 | The remote `nix-store --serve` is SIGKILLed mid-build: `Lost(Running)`, the job is placed again and the request succeeds (32 s). `builder1.crash()` mid-build: the session dies by keepalive, the job is placed again on builder2 and succeeds (90 s). Imports are signed, the home store verifies, and no `tmp-*` is left |
| `vm-remote-ekabuild` | Two ekabuildd builders over `ssh-ng://` (`ekabuild-cas-1`) | An 8 MiB home-only input is staged by CAS (`casStagedPaths`). After a one-byte edit, staging the new version sends **58–61 KB**. Of `inter → final`, only `final` comes home (by CAS): `inter` is not valid at home, and the builder's copy hashes to what `final` recorded. With `keep-intermediates = all` (a unit drop-in), the next chain's intermediate arrives home in the background. Imports are signed, and the store verifies |
| `vm-remote-client-matrix` | See below | |

Added later (2026-12-27, concern 172): `vm-remote-faults` now also drops the link (iptables, IPv4 and IPv6) mid-stage and mid-copy-back, and runs remote GC between probe and build and in a loop during a build; `vm-remote-ekabuild` covers `verified` agreement, disagreement (`NotDeterministic`) and a trusted run winning a disagreement. Two bugs found by them are fixed: a copy-back cut mid-NAR was counted as a rejected import, and a dead pin connection lost the next run.

## Client matrix (§8.2, D4)

`vm-remote-client-matrix`: each client drives the ekabuildd orchestrator, which offloads to builder1 (the pin, 2.37, `ssh-ng://`) and builder2 (nixpkgs 2.34.8, `ssh://`).

| Client | Source | Build offloaded, valid at home | `nix-store -q --hash` | `--read-log` | `drv!out` | Failure passed through |
|---|---|---|---|---|---|---|
| 2.18.9 | `nixpkgs-old-nix` (nixos-24.11 `50ab7937`), `nixVersions.nix_2_18` | yes | yes | yes | yes | yes |
| 2.24.14 | the same, `nixVersions.nix_2_24` | yes | yes | yes | yes | yes |
| 2.34.8 | this flake's nixpkgs `nix` | yes | yes | yes | yes | yes |
| 2.37.0 | the pin's `nix-cli` | yes | yes | yes | yes | yes |

A burst of six builds from 2.37 lands on both builders. All imports are signed, none unchecked. The 2.18 and 2.24 closures were substituted once from cache.nixos.org (93 and 99 MB). The flake pins them through the input `nixpkgs-old-nix` (`flake.lock`), which nothing else uses. The main nixpkgs pin has removed those attributes (`nix_2_18 has been removed`).

## Benchmark (§8.3, D1)

`conformance/bench/remote/` (`bench.nix`, `bench.py`, `workloads.nix`); `nix build .#vmTests.x86_64-linux.bench-remote` or `nix run .#bench-remote -- DIR`.

- **Fleet.** Three VMs: home (2 vCPU, 3 GiB, also builds, `max-jobs = 2`) and two builders (2 vCPU, 2 GiB, the pin's `nix-daemon`, `maxJobs` 2, `ssh-ng://`). Every VM's eth1 egress is shaped with `tc netem rate 100mbit delay 5ms`, so the home link is 100 Mbit/s each way with a 10 ms RTT. Stores are on the VM disks (`writableStoreUseTmpfs = false`).
- **Systems.** The C++ baseline is home's `nix-daemon` of the pin (2.37) with `nix-build … --builders @/etc/bench/machines`. ekabuildd uses the same command against its socket, with the same machines file (a trusted client's `builders`, D3).
- **Workloads**, synthetic from static busybox. Run time is `sleep`; data is `/dev/urandom`, so it is incompressible.
  - **W1 "pipeline":** two chains of three stages. Each stage reads a 100 MiB home-only toolchain, a source and its predecessor, sleeps 5 s, and writes 200 MiB. The last stage writes only a hash, so it does not reference the intermediates. The last stages are requested.
  - **W2 "second generation":** W1 after a source change, with the same toolchain.
  - **W3 "fan-out":** 200 independent builds of 1 s each, all requested.
  - **W4 "cold big inputs":** one 5 s build over 4 × 256 MiB of home-only inputs.
- **Method.**
  - Rounds alternate which system goes first.
  - Every run is cold: derivations and inputs are salted per round and system.
  - Between runs, that run's paths are deleted on the builders and at home, and ekabuildd is restarted (connections, pins and learnt link stats are dropped).
  - Metrics: wall clock of each workload's `nix-build`; bytes over home's eth1 (rx + tx); ekabuildd's import counters after each workload.
- **Noise.** `sleep`-based work, shaped links, alternation, medians of 5. The spread is reported.

Five alternating rounds after the fixes (`/nix/store/…-vm-test-run-ekabuild-bench-remote`: `report.md`, `runs.jsonl`, `place.log`). Times are wall-clock seconds, median (min–max), n = 5 each. MB is the median of home eth1 rx + tx.

| Workload | C++ `--builders` s | ekabuildd s | speed-up | C++ MB | ekabuildd MB | bytes | target | pass |
|---|---|---|---|---|---|---|---|---|
| W1 pipeline | 91.4 (73.2–94.9) | 28.2 (27.7–28.8) | **3.24×** | 1349 | 112 | **12.0×** | ≥ 1.3×, bytes ≥ 2× | yes |
| W2 second generation | 56.6 (55.1–61.0) | 19.8 (18.6–21.2) | **2.86×** | 899 | 0.04 | — | ≥ 1.3× | yes |
| W3 fan-out | 83.9 (77.6–113.5) | 42.7 (42.1–44.0) | **1.97×** | 3.5 | 0.9 | — | ≥ 1.2× | yes |
| W4 cold big inputs | 98.1 (97.8–98.5) | 5.9 (5.8–6.1) | **16.6×** | 1151 | 0.002 | — | ≤ 1.05× slower | yes |

Unchecked imports across all ekabuildd runs: **0**. Every import was checked by signature: 1, 2, 198 and 0 per run of W1 to W4.

Where the wins come from, from the transfer counters and `place.log` (1,089 decisions; `ekabuild-placesim log`):

- **W1 and W2.**
  - C++: the hook sends every stage to a builder while one has a free slot and copies every 200 MiB intermediate home (W1: 1.35 GB over the link).
  - ekabuildd: each chain stays where its first stage ran. One chain runs at home and one on builder1. Only the 100 MiB toolchain crosses the link (to builder1), plus a 368-byte summary on the way back; the intermediates never move.
  - In W2 the toolchain is already on builder1 (inventory), so **nothing** crosses the link apart from protocol traffic.
  - C++ W2 is faster than its W1 (57 s against 91 s) because the toolchain is already on the builders.
- **W3.** 200 builds over 6 slots, with persistent connections and no hook process or ssh session per build. C++'s spread (78–114 s) is the hook's: per-build ssh, `current-load` locks, and machines declined while busy.
- **W4.** The cost model keeps the job at home: `S` for 1 GiB at 100 Mbit/s is about 86 s, against `R`. The hook ships the gigabyte to a builder (1.15 GB, 98 s). This is "no regression" by a wide margin, but it comes from placement, not from faster transfer (concern 173).
- **Noise.**
  - ekabuildd's spread is at most 14% (W2); C++'s is up to 35% (W3), and one W1 round took 73 s against a median of 91 s.
  - Every margin exceeds the C++ maximum over the ekabuildd minimum except W1's (73.2 / 28.8 = 2.5×, still ≥ 1.3×).
  - The worst case for every workload, C++ minimum over ekabuildd maximum, is W1 2.54×, W2 2.60×, W3 1.76×, W4 15.9×.
- **Caveats** (concern 173):
  - The builders are stock, so this benchmark does not exercise CAS transfer (`vm-remote-ekabuild` does).
  - `est(j)` is never known: every decision has `R = 60 s`, the default, because `JobShape.est` is not filled from build history yet (concern 175). Placement worked on `S` and `W` alone.
  - The design's ablations (eager copy-home; the hook's `load/speedFactor` rule) were done only in the simulator.

### Before the fixes

Round 1 of the first full run, with the tree before the fixes below, for comparison. Speed-up is C++ time over ekabuildd time.

| Workload | C++ s / home MB | ekabuildd s / home MB | speed-up |
|---|---|---|---|
| W1 | 92.7 / 1352 | 28.5 / 112 | 3.25× |
| W2 | 92.7 / 1350 | 19.3 / 0.04 | 4.80× |
| W3 | 107.9 / 3.3 | 86.0 / 1.3 | **1.25×** (marginal against 1.2×) |
| W4 | 98.1 / 1151 | 5.9 / 0.002 | 16.6× |

### Re-run at M7 (2026-12-26): no regression, with and without estimates

One full run (5 alternating rounds each) of the same benchmark with the tree at `75b5172` plus the placement changes of concern 209 (Decision 35's chunk-level rule, which stock builders never reach; the simulator fix), built in a separate worktree: `placement-estimates = off` (`vmTests.…bench-remote`, the default) and `= history` (`vmTests.…bench-remote-history`, new). The two runs ran **at the same time** on the workstation (6 VMs), so the C++ spread is wider than in the M5 run; medians of 5.

| Workload | C++ s / MB (off run) | ekabuildd `off` s / MB | speed-up | C++ s / MB (history run) | ekabuildd `history` s / MB | speed-up | target |
|---|---|---|---|---|---|---|---|
| W1 pipeline | 92.2 / 1347 | 29.1 (27.7–50.7) / **112** | **3.17×**, bytes 12.0× | 91.9 / 1347 | 29.0 (24.9–35.7) / **0.03** | **3.17×** | ≥ 1.3×, bytes ≥ 2× |
| W2 second generation | 56.8 / 899 | 21.1 (19.3–36.8) / 0.04 | **2.69×** | 57.4 / 899 | 23.4 (21.6–51.0) / 0.007 | **2.45×** | ≥ 1.3× |
| W3 fan-out | 99.5 / 4 | 43.5 (42.1–54.6) / 0.9 | **2.29×** | 88.7 / 3 | 43.7 (43.2–84.6) / 0.9 | **2.03×** | ≥ 1.2× |
| W4 cold big inputs | 98.1 / 1151 | 6.2 (5.9–6.5) / 0.002 | **15.95×** | 98.5 / 1149 | 5.9 (5.9–6.1) / 0.002 | **16.57×** | ≤ 1.05× slower |

- **Every Decision 33 threshold is met in both modes, with 0 unchecked imports.** `off` reproduces M5 (W1 112 MB, the same as M5's 112 MB): the "315 MB at HEAD" of concern 180 was the simulator, not placement (above, Placement simulator).
- With `history`, W1 ships nothing from round 3 on (rounds 1 and 2: 112 MB, as `off`; median 0.03 MB): once the stages' family has history the estimate is about 5 s, not 60 s, so `Π` no longer sends the second chain to a builder and both chains run at home (as `ekabuild-placesim estimates` predicted: 14.9 s / 0 MB in the model). Its wall clock is the same as `off` here because home runs both chains in parallel on its 2 slots.
- Results: `/nix/store/nrks259nsw3zpjw9gzciycc77jvyakk9-vm-test-run-ekabuild-bench-remote` (`off`) and `/nix/store/3ipdhshr55j7z9k4cfcq3572yw7zigyj-vm-test-run-ekabuild-bench-remote` (`history`): `report.md`, `runs.jsonl`, `place.log`.

## Fixes

Both fixes are in `ekabuild-sched/src/place/{set,cost}.rs` and `nodes.rs`, with unit tests.

1. **Re-placement thrash (W3).** A job waiting for a slot is re-evaluated on every tick and was moved whenever `decide` picked another executor. In a burst, all waiting jobs saw the same shorter queue at once, moved there together, and moved back on the next tick. The pre-fix W3 run logged **31,388 moves for 200 builds** (about 420 per second). Each move dropped the `acquire`, ran a new `decide` with probes, and wrote a debug line that the test VM forwarded to its serial console. A first fix (hysteresis only: move when beaten by more than the tie window) still logged 19,361 moves. With the placement log on the console, it also stalled the home VM (an RCU-stall trace, then the driver's backdoor broke, so that run was lost). The fix, `ExecutorSet::should_move`: a waiting job moves only if its executor is no longer a candidate, or another candidate can start it *now* (a free slot, `W = 0`) with a `T` lower by more than the near-tie window (5%) and at least one debounce period (50 ms). The benchmark also sends ekabuildd's stderr to a file instead of the journal.
2. **Near-ties gave affinity away.** The near-tie window (5% of `T`) is relative to a `T` that `R` dominates. With the 60 s default estimate, a candidate that has to ship a 20 MB intermediate (S ≈ 2 s) "ties" with the one that holds it. The free-slot choice then sent W2's stage to home, which fetched the intermediate (smoke run: W2 at 1.27×, 45 MB over the link). Now near-tied candidates must also be within the window, plus 0.5 s, in `max(W, S)`. Load balancing among executors that are equally placed for the data is unchanged; `cost.rs` `near_ties_keep_affinity` covers both directions.

WP9 also exposes `casStagedPaths` and `casFetchedPaths` per machine in `remote/machines.json` (`ekabuildd/src/remote.rs`), so the CAS path is observable.

## Placement simulator

`crates/ekabuild-bench/src/placesim.rs` (`ekabuild-placesim`, `nix run .#placesim`):

- `log` summarises decision logs (the benchmark's `place.log`): decisions per executor, near-ties, and near-ties where the chosen executor shipped inputs.
- `sweep` replays the benchmark's W1, W3 and W4 on a modelled fleet with the real `cost` and `choose`, over ε × λ × tie × delay cap. Upstream's hook rule is the reference.

Findings on the D1 fleet:

- With exact estimates, every setting in the grid keeps W1 at 0 home-link bytes (15 s, against 147 s and 1.47 GB for the hook rule) and W4 at home.
- With the 60 s default estimate and λ > 0 (the defaults: ε = 0.25, λ = 1, tie = 0.05), the bounded-load term `Π` (λ · (share − (1 + ε)/n) · R, 35 s with R = 60 s) sends the second chain to a builder: W1 takes 23.4 s and ships the 100 MiB toolchain once (105 MB), and no intermediate crosses the link. This is what the VM run measured (one chain at home, one on builder1, 112 MB). With λ = 0 both chains stay at home (15 s, 0 MB).
- *Correction (2026-12-26).* An earlier version of this section said the defaults ship nothing and that "a tie window of 0.2, or λ > 0 with ε = 0" makes W1 ship intermediates (40 s, 315 MB). At the M5 exit commit (`bc81948`) the simulator already reported 40.2 s and 315 MB for the defaults, which M7d WP12 noticed at HEAD (concern 180) and read as a regression. It is a simulator defect, not a placement change: the model charged and re-sent the home-only toolchain for **every** stage on a builder (it had no inventory for home inputs), so the remote chain shipped it three times (3 × 100 MiB = 315 MB) and each stage waited 8.4 s for it. ekabuildd's inventory knows the toolchain is there after the first staging. The simulator now records staged home inputs per executor (`Job::home_key`); the tie window never mattered for W1. The placement code that runs without `placement-estimates` or chunk samples (stock builders) is unchanged since `bc81948` apart from M7d's `history`-only paths (`git diff bc81948 -- crates/ekabuild-sched/src/place`), and the VM re-run below agrees.
- The delay cap does not matter at these scales.
- The simulator does not model per-build connection cost or re-placement churn, which is why it showed no W3 difference. The VM run found that defect (fix 1).

## Thresholds (Decision 33)

| Decision 33 criterion | Measured (median) | Result |
|---|---|---|
| ≥ 1.3× faster on the two pipeline workloads | W1 3.24×, W2 2.86× | **pass** |
| ≥ 1.2× faster on fan-out | W3 1.97× | **pass** (it was 1.25× before fix 1) |
| No regression on cold big inputs | W4 16.6× faster | **pass** |
| ≥ 2× fewer bytes over the home link (W1) | 1349 vs 112 MB, **12.0×** | **pass** |
| Zero unchecked imports | 0 in all benchmark runs and VM tests | **pass** |

**M5's exit gate is met** on this fleet, with the fixes of concern 171 (the first version of which is already in commit `d8f7a7e`; the free-slot condition of `should_move` is in the working tree).

## Reproduce

```sh
nix build .#checks.x86_64-linux.vm-remote-{builds,builds-mixed,builds-ssh-ng,faults,ekabuild,client-matrix} -L
nix build .#vmTests.x86_64-linux.bench-remote-smoke -L     # one small round, ~2 min
nix run .#bench-remote -- results/                         # 5 rounds, ~1.5 h, outside the sandbox
nix run .#placesim -- log results/place.log
nix run .#placesim -- sweep --est 60
nix build .#vmTests.x86_64-linux.bench-remote-history -L    # placement-estimates = history
```

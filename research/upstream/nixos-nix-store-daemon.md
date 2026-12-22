# NixOS/nix upstream mining: store, daemon, worker protocol, GC, substitution

Research for **ekabuild**: a Rust rewrite of `nix-daemon` whose local store sits on a **block/chunk CAS** (BLAKE3 + FastCDC style, like cachix/casita and snix castore).
Out of scope here (another agent covers them): build execution, sandboxing, scheduling, remote-build dispatch, CA derivations as a feature, and security advisories.

- **Sources:** github.com/NixOS/nix issues and PRs (open, closed, merged, and closed-unmerged), github.com/NixOS/rfcs, and the upstream release notes 2.24 → 2.36 plus `rl-next` (2.37 pre-release) from `/tmp/ekabuild-src/nix`. Discourse threads are included only where an issue links them.
- **Snapshot date:** 2026-12-21. Upstream HEAD is 2.37.0-pre.
- **Engagement** is written `r/c`: reactions / comments.
- **Verdicts:**
  - **Adopt:** include from day one.
  - **Consider:** worth doing, but not urgent.
  - **Avoid:** rejected or harmful, with the lesson learned.
  - **Solved (vX):** already fixed upstream in that version.

---

## 1. Top recommendations (most valuable findings)

1. **Make the CAS the single source of truth, with `/nix/store` as a view of it.** Most local-store pain comes from two sources of truth, the filesystem and `db.sqlite`, drifting apart. Examples:
   - you cannot rebuild the DB from the store ([#3091](https://github.com/NixOS/nix/issues/3091), 33/41);
   - repair fails on foreign keys ([#9321](https://github.com/NixOS/nix/issues/9321));
   - empty or truncated files stay registered as "valid" ([#11148](https://github.com/NixOS/nix/issues/11148), [#1218](https://github.com/NixOS/nix/issues/1218), [#8907](https://github.com/NixOS/nix/issues/8907)).

   Ericson2314 says this is the root architectural problem in [#10742](https://github.com/NixOS/nix/issues/10742) (FUSE passthrough). Design for: metadata and chunk index in one transactional store, plus a materialization layer (reflink copies, composefs/erofs, or FUSE passthrough). Include a `rebuild-index-from-chunks` tool. **Adopt.**

2. **Do not use hard links for dedup. Use reflinks (FICLONE / `copy_file_range`) or a mounted view.** Upstream maintainers now argue that hard links are observable and have broken real programs: they share inodes, `st_nlink` changes, and Wine broke ([PR #16458](https://github.com/NixOS/nix/pull/16458) discussion, xokdvium). The `.links` design has a long tail of bugs:
   - races on a non-reentrant `rand()` temp name ([#7273](https://github.com/NixOS/nix/issues/7273), 49/23, fixed by [PR #14676](https://github.com/NixOS/nix/pull/14676));
   - a flat directory that breaks ext4 near 10M entries ([#1522](https://github.com/NixOS/nix/issues/1522));
   - a GC/optimise TOCTOU ([#16773](https://github.com/NixOS/nix/issues/16773));
   - EMLINK limits ([PR #17022](https://github.com/NixOS/nix/pull/17022));
   - **linking non-identical files**, which corrupted the store through a stale `stat` cache ([#14599](https://github.com/NixOS/nix/issues/14599)).

   **Adopt** reflink- or mount-based materialization. **Avoid** inode sharing.

3. **Make dedup incremental and on by default.** `auto-optimise-store` was turned off by default for I/O cost ([#6033](https://github.com/NixOS/nix/issues/6033)). `nix-store --optimise` rescans everything ([#9450](https://github.com/NixOS/nix/issues/9450)). Chunking at ingest makes dedup free and incremental by construction. Upstream is groping toward the same thing:
   - a skip-list of already-optimised paths, a sharded `.links`, BLAKE3 links, and flock-based concurrency (tomberek, [PR #16458](https://github.com/NixOS/nix/pull/16458));
   - BLAKE3 `.links-b3` (edef, [PR #15204](https://github.com/NixOS/nix/pull/15204));
   - a multithreaded optimise ([PR #16657](https://github.com/NixOS/nix/pull/16657)).

   **Adopt.**

4. **Keep SHA-256 `narHash` compatibility, but compute it in the same pass as chunking.** `narHash` in the DB and in narinfo is always SHA-256. Maintainers note that "as long as we have NAR hashing, using anything other than sha256 makes things unavoidably worse" ([#11999](https://github.com/NixOS/nix/issues/11999), xokdvium 2026-12). In a profile of local `nix copy`, **SHA-256 was 39% of CPU** ([PR #15452](https://github.com/NixOS/nix/pull/15452), Mic92). A block CAS adds BLAKE3, so both hashes must be computed in one streaming traversal, with SHA-NI. Cache `narHash` per store object so it is never recomputed. **Adopt.**

5. **Normalize self-references and other references before chunking.** Reference stripping (`RefOffsets` or canonical placeholders) cut a real ARM binary cache by **24%** ([#1644](https://github.com/NixOS/nix/issues/1644); edolstra suggested `hash("reference-<n>")` placeholders). Upstream also had a **self-reference hashing bug from 2.17 to 2.34**: zeroing self-references while dropping their positions let different NARs collide ([#15837](https://github.com/NixOS/nix/issues/15837), fixed 2.35). For chunking: chunk the reference-normalized byte stream and keep a per-file offset table. Hash the positions too. **Consider (high value).**

6. **Make GC graph-based, in memory, and parallel.** Upstream GC does one SQLite query per path and is single-threaded ([#9581](https://github.com/NixOS/nix/issues/9581), 6/29). Referrer closures with millions of nodes make it pathological. Mic92's Rust [fast-nix-gc](https://github.com/Mic92/fast-nix-gc) loads `ValidPaths` and `Refs` once into a CSR adjacency list, runs BFS over integer IDs, and parallelizes deletion with rayon: a dry run went from about 20 s to 1 s. It stays compatible by taking `gc.lock` and serving the GC roots socket. **Adopt this design.** Add chunk-level mark-and-sweep or refcounts on top.

7. **Make temp roots daemon-owned and in memory, with a race-free GC handshake.** Upstream uses one temproots file per process plus a socket "pending" handshake. Bugs include:
   - deleting paths that had just been rooted ([PR #15469](https://github.com/NixOS/nix/pull/15469), which hit CI across many orgs);
   - temproot files leaked per connection ([#16222](https://github.com/NixOS/nix/issues/16222));
   - unrooted remote-build inputs ([#1970](https://github.com/NixOS/nix/issues/1970));
   - evaluation inputs not rooted ([#8638](https://github.com/NixOS/nix/issues/8638));
   - CA realisations not rooted ([#16845](https://github.com/NixOS/nix/issues/16845)).

   2.36 added `copyPaths` temp roots and an `addTempRoots` batch op ([PR #16113](https://github.com/NixOS/nix/pull/16113)). For our design: scope roots to the connection or session, register them in batches, and use MVCC or epoch-based GC. **Adopt.**

8. **Add LRU / last-used GC policy, a minimum age, and "only delete what is substitutable".** These are among the most-requested GC features:
   - [#7572](https://github.com/NixOS/nix/issues/7572) (24/19);
   - min-age gate [PR #14725](https://github.com/NixOS/nix/pull/14725) (16/7, still open);
   - `--delete-only-substitutable` [#2553](https://github.com/NixOS/nix/issues/2553);
   - inode-based targets [#5508](https://github.com/NixOS/nix/issues/5508).

   A block CAS can track `last_used` per object cheaply, and GC by bytes of *unique chunks* freed. **Adopt.**

9. **Use an asynchronous, multiplexed protocol engine. Avoid one blocking op per connection.** Upstream has spent years removing thread pools and callbacks:
   - store-layer async via coroutines ([#14612](https://github.com/NixOS/nix/issues/14612)); Lix moved to kj-async;
   - a tunnel-logger deadlock in `AddMultipleToStore` ([PR #16666](https://github.com/NixOS/nix/pull/16666));
   - IPC round-trips dominating eval: `nix eval` took 20 s against 9 s read-only on 8k drvs ([PR #15546](https://github.com/NixOS/nix/pull/15546)).

   Rust tokio gives this for free. Support pipelined requests and batch ops (`QueryPathInfos`, `AddTempRoots`) while staying wire-compatible. **Adopt.**

10. **Use fd passing for local clients instead of serializing NARs over the socket.** Ericson2314 and edef ([PR #13798](https://github.com/NixOS/nix/pull/13798)): send a **file descriptor** via `SCM_RIGHTS`, not a path, which also avoids confused-deputy problems. Keep NAR streaming for remote and ssh-ng clients. **Consider** as a protocol feature negotiated through the feature-set mechanism.

11. **Negotiate protocol versions and features correctly.**
    - Upstream's version negotiation did not converge until fixed: take `min(mine, theirs)` ([#9584](https://github.com/NixOS/nix/issues/9584)).
    - Fine-grained **feature sets** replaced bare version bumps to avoid fork collisions ([PR #11140](https://github.com/NixOS/nix/pull/11140)).
    - Protocols older than 18 (Nix 2.0) were dropped in 2.32 ([PR #13951](https://github.com/NixOS/nix/pull/13951)), so that is the compat floor.

    **Adopt.** Also adopt upstream's characterization tests ([#7520](https://github.com/NixOS/nix/issues/7520), [#12461](https://github.com/NixOS/nix/issues/12461)).

12. **Use a binary cache index instead of per-path probing.** narinfo probing costs O(paths × substituters) HTTP requests ([#649](https://github.com/NixOS/nix/issues/649), [#7221](https://github.com/NixOS/nix/issues/7221)). [RFC 195](https://github.com/NixOS/rfcs/pull/195) (open, Jan 2026) proposes **HLSSI**, a sharded delta-encoded hash index advertised in `nix-cache-info` with a journal plus epochs, so it survives cache GC. Mic92 recommends it over cuckoo filters ([#16468](https://github.com/NixOS/nix/issues/16468)). **Consider:** consume it as a client and expose the same thing for the local store.

13. **Use chunked, verifiable transfer: resume, early verification, and parallel decode.** The NAR plus compression stack blocks several things:
    - resuming downloads ([#16698](https://github.com/NixOS/nix/issues/16698));
    - checking a signature before downloading 6 GiB ([#13339](https://github.com/NixOS/nix/issues/13339); xokdvium points at **bao** verified streaming and snix);
    - parallel decompression ([#12355](https://github.com/NixOS/nix/issues/12355); 2.35 multi-frame zstd is groundwork);
    - knowing sizes up front: NAR puts size before content, so `fstat` lies break it ([#10667](https://github.com/NixOS/nix/issues/10667)).

    A BLAKE3 chunk protocol fixes all of these. **Adopt** for ekabuild-to-ekabuild transfer, with NAR as the compat fallback.

14. **Write all paths first, then register them in one transaction.** `nix copy` registers in dependency order, which serializes large copies ([#2559](https://github.com/NixOS/nix/issues/2559); edolstra: `addMultipleToStore` permits writing first and registering later). [PR #15452](https://github.com/NixOS/nix/pull/15452), still open, does this. 2.35 did the same for uploads: NARs are uploaded in parallel, largest first, and narinfo goes up in topological order ([PR #15957](https://github.com/NixOS/nix/pull/15957)). **Adopt.**

15. **Make durability the default, with batched fsync.**
    - `fsync-store-paths` exists but defaults to **false** ([PR #7126](https://github.com/NixOS/nix/pull/7126), 2.25).
    - Power loss truncates files ([#11457](https://github.com/NixOS/nix/issues/11457)) and leaves empty `.drv`s ([#11148](https://github.com/NixOS/nix/issues/11148)).
    - A full `sync()` per registration was too slow ([#1218](https://github.com/NixOS/nix/issues/1218), edolstra).

    A CAS with immutable chunk files can `fdatasync` chunks in batches, then `syncfs` once per transaction before committing metadata. **Adopt.**

16. **Self-exec workers, a minimal daemon binary, and config reload.**
    - 2.36 replaced fork-without-exec with **self-exec** ([PR #16659](https://github.com/NixOS/nix/pull/16659)). Reasons: shared ASLR entropy, fork-unsafe macOS TLS, and an S3 SSO crash ([#15857](https://github.com/NixOS/nix/issues/15857)).
    - The daemon still links libexpr and starts Boehm GC threads. [RFC 68](https://github.com/NixOS/rfcs/pull/68) ("minimal daemon", closed on hold) wanted a separate binary.
    - Config reload ([#8939](https://github.com/NixOS/nix/issues/8939), 17/5) is partly fixed by self-exec.

    A Rust daemon should be a small single binary with no evaluator. **Adopt.**

17. **Decouple build lifetime from client connections.** Upstream ships `KillMode=process` so restarting the daemon does not kill builds tied to connection processes ([#10964](https://github.com/NixOS/nix/issues/10964)). A rewrite should own builds in a supervisor that survives daemon restart and lets clients reattach ("detachable builds", [#7693](https://github.com/NixOS/nix/issues/7693)). **Adopt** as an architecture constraint; the details belong to the build agent.

18. **Run as non-root with least privilege.**
    - Non-root daemon: [#5208](https://github.com/NixOS/nix/issues/5208) (26/10), [#789](https://github.com/NixOS/nix/issues/789).
    - 2.34 added `nix-nswrapper` (subuid/subgid) and `nix store roots-daemon`. GC root discovery was the last thing that needed root ([PR #15143](https://github.com/NixOS/nix/pull/15143), replacing closed-unmerged [PR #5380](https://github.com/NixOS/nix/pull/5380)).
    - Downloads currently run as root ([#1705](https://github.com/NixOS/nix/issues/1705)).

    **Adopt**: a privileged helper for roots and mounts only; network and decompression in an unprivileged worker.

19. **Redesign the trust model.**
    - UX for untrusted users is the top trust complaint ([#8248](https://github.com/NixOS/nix/issues/8248), 67/15).
    - Key rotation, certificate chains, and revocation are asked for ([#14451](https://github.com/NixOS/nix/issues/14451), 26/5; [RFC 149](https://github.com/NixOS/rfcs/pull/149)).
    - CA paths are self-authenticating and accepted without signatures ([#16518](https://github.com/NixOS/nix/issues/16518)).
    - thufschmitt's "tidiest" design ([PR #4528](https://github.com/NixOS/nix/pull/4528)): the **client** downloads under its own permissions, and the daemon only accepts signed or CA objects.
    - Settings forwarding should be default-deny ([PR #16478](https://github.com/NixOS/nix/pull/16478)).

    **Consider** pluggable verification (PKCS#11 / HSM). **Adopt** default-deny forwarding.

20. **Learn from upstream's own CAS attempt: avoid small-object I/O.** Upstream's libgit2-backed tarball cache, a real CAS, caused major regressions:
    - roughly 60% slower eval ([#9684](https://github.com/NixOS/nix/issues/9684));
    - minutes-long copies on macOS ([#11098](https://github.com/NixOS/nix/issues/11098));
    - very slow tarball downloads ([#10683](https://github.com/NixOS/nix/issues/10683), 73/48).

    The causes were loose objects and slow sinks stalling a shared download thread. The fixes in 2.33 were 200× fewer syscalls and libcurl pause backpressure ([PR #14614](https://github.com/NixOS/nix/pull/14614)). **Lesson:** pack chunks, batch writes, apply backpressure per transfer, and benchmark on macOS/APFS and ZFS early.

---

## 2. Long-standing complaints a rewrite can fix structurally

| Complaint | Representative issues | Structural fix in ekabuild |
|---|---|---|
| FS and SQLite are two sources of truth; corruption cannot be repaired; DB cannot be rebuilt | [#3091](https://github.com/NixOS/nix/issues/3091), [#9321](https://github.com/NixOS/nix/issues/9321), [#9285](https://github.com/NixOS/nix/issues/9285), [#11148](https://github.com/NixOS/nix/issues/11148), [#10742](https://github.com/NixOS/nix/issues/10742) | CAS holds content and metadata. The store tree is a derived view. Verify against chunk hashes. Rebuild the index by scanning chunks. |
| Dedup is bolted on (hard links, flat `.links`, full rescans, races, off by default) | [#6033](https://github.com/NixOS/nix/issues/6033), [#1522](https://github.com/NixOS/nix/issues/1522), [#7273](https://github.com/NixOS/nix/issues/7273), [#9450](https://github.com/NixOS/nix/issues/9450), [#14599](https://github.com/NixOS/nix/issues/14599), [#15590](https://github.com/NixOS/nix/issues/15590) | Dedup at ingest (chunk level). Materialize with reflinks or a mount. No inode sharing. |
| GC is slow and single-threaded, does per-path SQL, has no LRU or min-age | [#9581](https://github.com/NixOS/nix/issues/9581), [#7572](https://github.com/NixOS/nix/issues/7572), [#14725](https://github.com/NixOS/nix/pull/14725), [#15829](https://github.com/NixOS/nix/pull/15829) | In-memory graph GC, parallel sweep, `last_used`, incremental GC. |
| Temp-root and GC races; GC needs root to scan `/proc` | [#15469](https://github.com/NixOS/nix/pull/15469), [#16222](https://github.com/NixOS/nix/issues/16222), [#1970](https://github.com/NixOS/nix/issues/1970), [#8638](https://github.com/NixOS/nix/issues/8638), [#9548](https://github.com/NixOS/nix/issues/9548) | Session-scoped roots in the daemon. Epoch or MVCC sweep. Separate privileged roots helper. |
| Synchronous protocol with high RTT, no batching, no closure query over ssh-ng | [#15546](https://github.com/NixOS/nix/pull/15546), [#13798](https://github.com/NixOS/nix/pull/13798), [#4665](https://github.com/NixOS/nix/issues/4665), [#10119](https://github.com/NixOS/nix/issues/10119), [#8794](https://github.com/NixOS/nix/issues/8794) | Pipelined async engine. Batched ops. fd passing locally. |
| Builds tied to connection processes; restart disrupts builds; config needs restart | [#10964](https://github.com/NixOS/nix/issues/10964), [#8939](https://github.com/NixOS/nix/issues/8939), [#11667](https://github.com/NixOS/nix/issues/11667) | Supervisor owns builds. Hot config reload. Explicit cancellation semantics. |
| NAR format blocks dedup, resume, streaming verification, and unknown-size input | [#1006](https://github.com/NixOS/nix/issues/1006), [#16698](https://github.com/NixOS/nix/issues/16698), [#13339](https://github.com/NixOS/nix/issues/13339), [#10667](https://github.com/NixOS/nix/issues/10667), [#1355](https://github.com/NixOS/nix/issues/1355) | Merkle tree of files and chunks with BLAKE3 and bao. NAR only at the edges. |
| Substituter probing costs O(paths × caches); one slow cache stalls everything | [#649](https://github.com/NixOS/nix/issues/649), [#7221](https://github.com/NixOS/nix/issues/7221), [#15419](https://github.com/NixOS/nix/issues/15419), [#2715](https://github.com/NixOS/nix/issues/2715), [#16961](https://github.com/NixOS/nix/issues/16961) | Cache index (RFC 195). Concurrent probing across caches. Per-cache health and timeouts. |
| Durability off by default; power loss corrupts the store | [#1218](https://github.com/NixOS/nix/issues/1218), [#7126](https://github.com/NixOS/nix/pull/7126), [#11457](https://github.com/NixOS/nix/issues/11457), [#8907](https://github.com/NixOS/nix/issues/8907) | Immutable chunks, batched fsync, then commit. |
| Daemon is root and downloads as root; large attack surface | [#1705](https://github.com/NixOS/nix/issues/1705), [#5208](https://github.com/NixOS/nix/issues/5208), [RFC 68](https://github.com/NixOS/rfcs/pull/68) | Privilege-separated workers. Small daemon binary. Memory-safe parsers. |
| Trust model is rigid and confusing | [#8248](https://github.com/NixOS/nix/issues/8248), [#14451](https://github.com/NixOS/nix/issues/14451), [#9644](https://github.com/NixOS/nix/issues/9644), [#12664](https://github.com/NixOS/nix/issues/12664) | Clear policy engine. Explicit "why untrusted" errors. Key rotation. |
| narinfo is not extensible; cache format undocumented | [#11898](https://github.com/NixOS/nix/issues/11898), [PR #14313](https://github.com/NixOS/nix/pull/14313), [RFC 196](https://github.com/NixOS/rfcs/pull/196) | Read JSON narinfo (`{` sniffing). Self-describing store manifest. |
| Little observability: which builds are running, GC progress, why a path is alive | [#3200](https://github.com/NixOS/nix/issues/3200), [#7197](https://github.com/NixOS/nix/issues/7197), [#1810](https://github.com/NixOS/nix/issues/1810), [#6141](https://github.com/NixOS/nix/issues/6141), [#16967](https://github.com/NixOS/nix/issues/16967) | Structured events, metrics endpoint, `why-alive` queries, lock-holder reporting. |

---

## 3. What upstream already landed (2.24 → 2.37-pre), store and daemon only

| Version | Change | Ref | Implication for ekabuild |
|---|---|---|---|
| 2.24 | `warn-large-path-threshold` | [#10778](https://github.com/NixOS/nix/pull/10778) | Cheap UX. Consider. |
| 2.25 | `fsync-store-paths` setting (default off) | [#7126](https://github.com/NixOS/nix/pull/7126) | Make it the default. |
| 2.25 (merged 2024-07) | Worker protocol **feature negotiation** | [#11140](https://github.com/NixOS/nix/pull/11140) | Must implement. |
| 2.27 / 2.29 | BLAKE3 hash algorithm; mmap plus multithreaded BLAKE3 | [#12379](https://github.com/NixOS/nix/pull/12379), [#12676](https://github.com/NixOS/nix/pull/12676) | `blake3` SRI hashes in FODs (still experimental). |
| 2.29 | Multiple signing keys in store URLs; 5 s connect timeout; longer 429 backoff | [#12976](https://github.com/NixOS/nix/pull/12976), [#12876](https://github.com/NixOS/nix/pull/12876), [#13052](https://github.com/NixOS/nix/pull/13052) | Parity. |
| 2.31 | WAL mode for SQLite cache DBs (eval, fetcher, narinfo caches) | [#13800](https://github.com/NixOS/nix/pull/13800) | Watch for the ZFS `-shm` latency bug ([#13515](https://github.com/NixOS/nix/issues/13515)). |
| 2.32 | Dropped worker protocol < 18 (pre-2.0) | [#13951](https://github.com/NixOS/nix/pull/13951) | Compat floor = proto 1.18+. |
| 2.32 | narinfo, `.ls`, and log `Content-Encoding` compression | [#14120](https://github.com/NixOS/nix/pull/14120) | Client must accept compressed narinfo. |
| 2.33 | HTTP uploads in constant memory; `nix nar ls/cat` streaming | [#14390](https://github.com/NixOS/nix/pull/14390), [#14273](https://github.com/NixOS/nix/pull/14273) | Baseline expectation. |
| 2.33 | Download-buffer stall fixed via libcurl pause backpressure | [#11728](https://github.com/NixOS/nix/issues/11728), [#14614](https://github.com/NixOS/nix/pull/14614) | Per-transfer backpressure. |
| 2.33 | S3 over plain HTTP with curl sigv4 (dropping aws-sdk paths); versioned S3; storage classes | [#13084](https://github.com/NixOS/nix/issues/13084), [#13752](https://github.com/NixOS/nix/pull/13752) | Do S3 as signed HTTP, not an SDK. |
| 2.33 | NAR unpacking via `openat`/`openat2` dirfds | [#14597](https://github.com/NixOS/nix/pull/14597) | Use `openat2(RESOLVE_BENEATH)` in the restore sink. |
| 2.33 | `.links` temp-name race fixed (`makeTempPath` instead of `rand()`) | [#7273](https://github.com/NixOS/nix/issues/7273), [#14676](https://github.com/NixOS/nix/pull/14676) | Use `O_TMPFILE` + `linkat`. |
| 2.33 | path-info / derivation JSON v2 (basenames, structured CA) | release notes | Speak JSON v2. |
| 2.34 | `nix store roots-daemon` (unprivileged GC root discovery) | [#15143](https://github.com/NixOS/nix/pull/15143) | Same split. |
| 2.34 | `nix-nswrapper`: daemon in an unprivileged userns (subuid/subgid) | [#15183](https://github.com/NixOS/nix/pull/15183) | Non-root mode. |
| 2.34 | `ignore-gc-delete-failure`; `narinfo-cache-meta-ttl`; mTLS for caches; `gc --dry-run` counts | [#15054](https://github.com/NixOS/nix/pull/15054), [#15287](https://github.com/NixOS/nix/pull/15287), [#13030](https://github.com/NixOS/nix/pull/13030), [#15229](https://github.com/NixOS/nix/pull/15229) | Parity. |
| 2.34 | ssh-ng no longer drops the connection per copied path | [#14998](https://github.com/NixOS/nix/pull/14998), [#6950](https://github.com/NixOS/nix/issues/6950) | Keep one connection; never reconnect per op. |
| 2.35 | HTTP/3 (opt-in) | [#15961](https://github.com/NixOS/nix/pull/15961) | Optional. |
| 2.35 | Retry with full-jitter backoff, `Retry-After`, per-substituter retry params | [#15449](https://github.com/NixOS/nix/pull/15449) | Adopt. |
| 2.35 | Multi-frame zstd (16 MiB frames, 4 threads; peak memory 600 MiB → 100 MiB) | [#15550](https://github.com/NixOS/nix/pull/15550) | Enables parallel decode and partial resume. |
| 2.35 | Parallel NAR uploads, largest first, narinfo in topological order | [#15957](https://github.com/NixOS/nix/pull/15957) | Adopt. |
| 2.35 | Concurrent substitutions of the same path download once | [#15555](https://github.com/NixOS/nix/pull/15555) | Single-flight per path. |
| 2.35 | Async `.narinfo` lookups; async `queryMissing` and closure computation | [#15474](https://github.com/NixOS/nix/pull/15474), [#14786](https://github.com/NixOS/nix/pull/14786) | Resolves [#5118](https://github.com/NixOS/nix/issues/5118) (20/16). |
| 2.35 | GC of a closure: `nix store delete --skip-alive` | [#7239](https://github.com/NixOS/nix/issues/7239) (438 reactions) | Parity. |
| 2.35 | GC robustness fixes; `keep-*` no longer blocks explicit delete | [#15992](https://github.com/NixOS/nix/pull/15992), [#15776](https://github.com/NixOS/nix/pull/15776) | Parity. |
| 2.35 | Self-reference position hashing restored (CA paths change vs 2.17–2.34) | [#15931](https://github.com/NixOS/nix/pull/15931) | Hash ref positions. |
| 2.35 | Big lock: shared lock held; exclusive only when migrating | [#15967](https://github.com/NixOS/nix/pull/15967) | Avoid migrate-on-open deadlocks. |
| 2.35 | 401/407 no longer treated as "missing" (403 only) | [#15877](https://github.com/NixOS/nix/pull/15877) | Parity. |
| 2.36 | **Self-exec daemon workers**; `--force-trusted/--force-untrusted/--process-ops` stable | [#16659](https://github.com/NixOS/nix/pull/16659), [#16637](https://github.com/NixOS/nix/pull/16637) | Worker model reference. |
| 2.36 | Reflink via `copy_file_range` when copying | [#15410](https://github.com/NixOS/nix/pull/15410) | Baseline. |
| 2.36 | Darwin runtime GC roots without `lsof`; GC can delete macOS app bundles | [#3011](https://github.com/NixOS/nix/issues/3011), [#16626](https://github.com/NixOS/nix/pull/16626) | Parity. |
| 2.36 | Temp roots registered in `copyPaths`; new `addTempRoots` op | [#16113](https://github.com/NixOS/nix/pull/16113) | Batch roots. |
| 2.36 | Building/scheduling separated from storage | [#15542](https://github.com/NixOS/nix/pull/15542) | Same layering. |
| 2.36 | Stricter NAR parser; store-path basename validation; Brotli loop fix | [#16325](https://github.com/NixOS/nix/pull/16325), [#16257](https://github.com/NixOS/nix/pull/16257), [#16575](https://github.com/NixOS/nix/pull/16575) | Fuzz the parsers. |
| 2.36 | Far fewer `internal-json` progress events for copies and downloads | [#16670](https://github.com/NixOS/nix/pull/16670) | Rate-limit progress. |
| 2.37-pre | Unparseable `trusted-public-keys` ignored with a warning | [#17000](https://github.com/NixOS/nix/pull/17000) | Parity. |

---

## 4. Findings by theme

### 4.1 Daemon architecture and concurrency

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#16659 Self-exec-ing daemon](https://github.com/NixOS/nix/pull/16659) | merged 2026-10 | 1/2 | Workers `exec` themselves in `--stdio` mode. Fixes shared ASLR and fork-unsafe macOS frameworks. xokdvium: the daemon still links libexpr and inits GC; wants an applet/dlopen design. | Use exec'd or isolated workers if we keep processes. A Rust binary must not drag in an evaluator. | Solved (2.36); Adopt the principle |
| [#15857 S3 SSO crashes daemon](https://github.com/NixOS/nix/issues/15857) | closed 2026-07 | 0/12 | Apple TLS is not fork-safe, so the daemon crashed. Drove the self-exec change. | Avoid fork-without-exec with TLS stacks loaded. | Avoid / lesson |
| [RFC 68 Minimal daemon](https://github.com/NixOS/rfcs/pull/68) | closed (on hold) 2021 | — | The daemon should be a separate executable that never links the evaluator. | Natural in Rust. | Adopt |
| [#14612 Async store layer via coroutines](https://github.com/NixOS/nix/issues/14612) | open 2025-11 | 3/4 | Replace ad-hoc callbacks and ThreadPool with structured async (Lix did kj-async). Also wants per-transfer cancellation. | tokio-native from day one. Design cancellation per operation. | Adopt |
| [#16666 Forward tunnel messages async](https://github.com/NixOS/nix/pull/16666) | open 2026-10 | 0/9 | Deadlock: client fills its send buffer while the daemon blocks writing logs. xokdvium wants an mpsc queue or event loop, not threads. | Full-duplex framing with independent log and data channels. | Adopt |
| [#12871 TunnelLogger assertion abort](https://github.com/NixOS/nix/issues/12871) | open 2025-04 | 1/5 | Daemon aborts in `enqueueMsg`. | Model logger state explicitly. | Lesson |
| [#11667 Interrupting the daemon is weird](https://github.com/NixOS/nix/issues/11667) | open 2024-10 | 1/3 | Interrupts are reported as "interrupted by user". The client does not reconnect. | Distinct error codes for daemon shutdown and cancel. Client auto-reconnect. | Adopt |
| [#10964 `KillMode=process`](https://github.com/NixOS/nix/issues/10964) | open 2024-06 | 2/7 | Builds live in per-connection workers, so stopping the unit would kill them. | Builds owned by a supervisor that survives restart. | Adopt |
| [#8939 Auto-reload config](https://github.com/NixOS/nix/issues/8939) | open, idea approved | 17/5 | `trusted-users` changes need a restart. 2.36 self-exec fixes worker settings but not `trusted-users`/`allowed-users`. | Reload on SIGHUP or inotify, atomically. | Adopt |
| [#10140 Root bypasses daemon by default](https://github.com/NixOS/nix/issues/10140) | open 2024-03 | 7/6 | `store=auto` opens the local store directly when writable, which causes ulimit and permission bugs. roberth: keeping the bypass avoids bitrot. | Always go through the daemon if a socket exists. Keep an offline mode for nixos-enter. | Adopt |
| [#5056 Move build loop into the client](https://github.com/NixOS/nix/issues/5056) | open 2021-07 | 1/6 | Graph machinery lives in the daemon and cannot see the client's eval store. Ericson2314: multiplexed reverse connections need a real RPC layer. | Affects protocol shape; coordinate with the build agent. | Consider |
| [#15542 Separate building from storage](https://github.com/NixOS/nix/pull/15542) | merged 2026-07 | 6/5 | First step of [#5025](https://github.com/NixOS/nix/issues/5025): stores no longer "know how to build". | Keep store and build traits separate. | Solved (2.36); Adopt layering |
| [#6309](https://github.com/NixOS/nix/issues/6309) / [#10119](https://github.com/NixOS/nix/issues/10119) daemon or remote instantiation slow | open | 0/15, 3/5 | Writing `.drv` via the daemon is about 10× slower than local plus copy, due to per-op RTT. | Batched `.drv` writes; write-back cache store (Ericson2314). | Adopt |
| [#15546 AddTempRootReturningPathInfo](https://github.com/NixOS/nix/pull/15546) | closed 2026-06 | 4/11 | Two IPCs per `.drv` cost 11 s of a 20 s eval. Closed in favour of a write-back cache plus async writes. | Op fusion matters; a general batch op is cleaner. | Consider (batch API) |
| [#13798 Add paths async](https://github.com/NixOS/nix/pull/13798) | open 2025-08 | 0/7 | Async `addToStore` from eval. Ericson2314: pass an fd, not a path (confused deputy). | fd passing over the unix socket. | Consider |
| [#16222 Daemon leaks temproots files per connection](https://github.com/NixOS/nix/issues/16222) | closed 2026-07 | 0/0 | One `/nix/var/nix/temproots/<pid>` per worker never unlinked. | In-memory roots. | Avoid file-based roots |
| [#11979 Concurrent instances hang in `createTempRootsFile`](https://github.com/NixOS/nix/issues/11979) | open 2024-11 | 0/1 | Lock contention on temproots. | Same. | Lesson |
| [#5208 Non-root daemon](https://github.com/NixOS/nix/issues/5208), [#789 Rootless daemon](https://github.com/NixOS/nix/issues/789) | open, idea approved | 26/10, 7/18 | Corporate blocker. 2.34 added nswrapper plus roots-daemon. | Design for non-root from day one. | Adopt |
| [#16751 Low-fidelity roadmap](https://github.com/NixOS/nix/issues/16751) | open 2026-11 | 11/11 | Upstream roadmap lists async and "internal rust". xokdvium: Rust in Nix is "incredibly unlikely". Mentions Mic92's fast-nix-gc. | Confirms a separate Rust daemon will not be duplicated upstream soon. | Context |

### 4.2 Worker protocol evolution and proposals

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#9584 Version negotiation doesn't agree](https://github.com/NixOS/nix/issues/9584) | closed 2024-06 | 3/3 | Each side used the peer's max. Fix: `min(local, remote)`. | Get the handshake right; unit-test it. | Adopt |
| [#11140 Feature-set negotiation](https://github.com/NixOS/nix/pull/11140) | merged 2024-07 | 3/1 | Exchange feature string sets and use the intersection, avoiding version collisions between forks. | We can add ekabuild features (chunk transfer, fd passing, batch ops) without bumping the version. | Adopt |
| [#13951 Remove proto < 18](https://github.com/NixOS/nix/pull/13951) | merged 2025-09 | 0/1 | Pre-2.0 clients dropped. | Compat floor. | Solved (2.32) |
| [#15155](https://github.com/NixOS/nix/pull/15155) / [#15161](https://github.com/NixOS/nix/pull/15161) version structs | merged 2026-02 | — | Versions become a struct with embedded features, no bit-shifting. | Mirror in Rust types. | Adopt |
| [#16995 BuildResult as JSON](https://github.com/NixOS/nix/pull/16995) | open 2026-12 | 1/1 | Extensible payloads embedded in the binary protocol. | Expect JSON blobs in future ops; keep a serde path. | Consider |
| [#15802 AddDerivationJson](https://github.com/NixOS/nix/pull/15802) | closed 2026-05 | 0/6 | Rejected or superseded. JSON cannot represent non-UTF-8 bytes in ATerm ([#13768](https://github.com/NixOS/nix/pull/13768) thread). | Keep byte-exact `.drv` transport. | Lesson |
| [#4655 Use a casual RPC (gRPC/Thrift)](https://github.com/NixOS/nix/issues/4655) | closed stale 2026-08 | 8/18 | Never adopted. Ericson2314: first cut down to one legacy protocol. xokdvium 2026-10: no exploitable serializer bugs; the codebase is not ready. | Do not replace the wire protocol. Add an optional second (gRPC/varlink) API for ekabuild-native clients. | Consider (side API only) |
| [#13768 Varlink sketch](https://github.com/NixOS/nix/pull/13768) / [#8602 restricted recursive socket](https://github.com/NixOS/nix/issues/8602) | open / closed 2026-08 | 1/11, 21/7 | `builder-rpc-v0` merged ([#15793](https://github.com/NixOS/nix/pull/15793)) reusing the daemon protocol. domenkozar: do not stabilize the daemon protocol as a derivation-facing ABI. | If we expose a builder socket, make it narrow and separate. | Consider (build agent) |
| [#4665 Deprecate legacy ssh store](https://github.com/NixOS/nix/issues/4665) | open 2021-03 | 21/16 | Two remote protocols diverge. rickynils 2026: **ssh-ng has no QueryClosure**, so `nix copy --from ssh-ng` does sequential `QueryPathInfo` per path. edolstra: DetSys added `QueryPathInfos` (batch). Remove PR [#16185](https://github.com/NixOS/nix/pull/16185) is open. | Implement batched path-info and closure queries. Support `nix-store --serve` only as legacy. | Adopt (batch ops) |
| [#8446 Missing worker protocol docs](https://github.com/NixOS/nix/issues/8446), [#7457 ssh-ng undocumented](https://github.com/NixOS/nix/issues/7457) | open / closed | — | Protocol defined by C++ code. fogti asked for an IDL and codegen ([#4665](https://github.com/NixOS/nix/issues/4665)). | Write a protocol spec and golden-byte tests; snix and harmonia are references. | Adopt |
| [#7520](https://github.com/NixOS/nix/issues/7520), [#11801](https://github.com/NixOS/nix/issues/11801), [#12461](https://github.com/NixOS/nix/issues/12461) cross-version tests | open | 5/0, 2/0, 2/0 | Old clients against the new daemon are under-tested. [PR #15164](https://github.com/NixOS/nix/pull/15164) adds a Nix 1.11 test. | Run upstream client test suites against ekabuild. | Adopt |
| [#16478 Daemon option forwarding default-deny](https://github.com/NixOS/nix/pull/16478) | open 2026-09 | 0/4 | Client forwards every overridden setting minus a hard-coded exclusion list. Proposal: the daemon advertises an allowlist. xokdvium: free-form string settings "just bad". | Typed, allowlisted per-connection options. | Adopt |
| [#11223 `client-only-settings`](https://github.com/NixOS/nix/pull/11223) | open 2024-07 | 0/6 | Stop forwarding e.g. `netrc-file`. | Same. | Adopt (via allowlist) |
| [#15987 Daemon closes connection when SQLite busy](https://github.com/NixOS/nix/issues/15987) | closed 2026-10 | 1/1 | Hydra hit a fatal disconnect on a transient busy. | Transient errors must not kill sessions. | Adopt |
| [#16468 Cuckoo filter / hook via daemon protocol](https://github.com/NixOS/nix/issues/16468) | open 2026-09 | 0/2 | Wants a membership summary or add/delete notifications from the daemon. Mic92: use the RFC 195 structure. | Event stream (add/delete) plus a membership index op. | Consider |

### 4.3 Local store DB and locking

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#3091 Rebuild sqlite DB from scratch](https://github.com/NixOS/nix/issues/3091) | open 2019 | 33/41 | No way to rebuild the DB from on-disk store. Users hand-edit SQL dumps. | CAS must be self-describing: metadata recoverable from objects (references, narHash, CA). | Adopt |
| [#6656 SQLite busy: warning or error?](https://github.com/NixOS/nix/issues/6656) | open 2022 | 30/6 | Confusing busy messages under concurrency. | Avoid writer contention: single writer task plus a queue. | Adopt |
| [#11719 IMMEDIATE transactions](https://github.com/NixOS/nix/pull/11719), [#15455 backoff with jitter](https://github.com/NixOS/nix/pull/15455) | open | 3/2, 0/11 | DEFERRED transactions upgrade to write and hit BUSY. Retry uses `rand()%100`. | If using SQLite: `BEGIN IMMEDIATE`, WAL, one writer. | Adopt |
| [#6666 CA deadlock "waiting for exclusive access"](https://github.com/NixOS/nix/issues/6666) | open 2022 | 7/26 | Schema migration on open; TOCTOU between shared and exclusive big-lock; old Nix kept running. 2.35 narrowed it ([#15967](https://github.com/NixOS/nix/pull/15967)). | Explicit, offline, versioned migrations. Never migrate implicitly on open. | Avoid implicit migration |
| [#16967 "Exclusive access" should list holders](https://github.com/NixOS/nix/issues/16967) | open 2026-12 | 1/4 | Users hung on upgrade because `nixd` held the store. | Report lock holders (daemon knows its clients). | Adopt |
| [#1954 DB upgrades not atomic with schema bump](https://github.com/NixOS/nix/issues/1954) | closed | 0/25 | Schema file and DB could diverge. | Version inside the DB transaction. | Lesson |
| [#13515 Multi-second opens on ZFS](https://github.com/NixOS/nix/issues/13515) | closed 2025-08 | 3/2 | WAL `-shm` on ZFS caused latency. Workaround fsyncs `-shm` ([#13826](https://github.com/NixOS/nix/pull/13826), [#16544](https://github.com/NixOS/nix/pull/16544)). | Test on ZFS; keep DB handles open in the daemon. | Lesson |
| [#7396 VFS change corrupts DB when mixing versions without WAL](https://github.com/NixOS/nix/issues/7396) | open | 1/2 | Mixed Nix versions on one DB. | ekabuild and C++ Nix must not open the same DB concurrently; document a migration path. | Lesson |
| [#10135 Storedb interface / alternate backends](https://github.com/NixOS/nix/issues/10135), [#9552 Rename LocalStore→SQLiteStore](https://github.com/NixOS/nix/issues/9552) | open | 2/2, 0/5 | roberth wants a pluggable metadata DB. lf-: most GC problems are transaction misuse, not SQLite. edolstra: show a user need. | Abstract metadata behind a trait (sqlite / redb / postgres for farms). | Adopt (trait) |
| [#9551 `json-meta://` store](https://github.com/NixOS/nix/pull/9551) | open 2023 | 2/13 | One metadata file per object, for NFS fan-out and IPFS-like mirrors. | Per-object metadata files fit CAS replication. | Consider |
| [#15462 Store basenames in SQLite](https://github.com/NixOS/nix/pull/15462) | open 2026-03 | 1/2 | Saves the redundant `/nix/store/` prefix. xokdvium: rollback compat cost too high. | Our own schema can be compact. If we must read the upstream DB, do not mutate its schema. | Consider (own schema) |
| [#15439 Drop redundant `IndexReferrer`](https://github.com/NixOS/nix/pull/15439) | merged 2026-03 | — | Schema hygiene. | Design indexes for referrer queries used by GC. | Info |
| [#13461 SQLite profiling](https://github.com/NixOS/nix/pull/13461) | closed 2025-07 | 0/5 | zimbatm noticed **VACUUM is never run** on the store DB. xokdvium prefers dtrace/systemtap probes. | Periodic compaction; tracepoints. fast-nix-gc VACUUMs after GC. | Adopt |
| [#13917 Store entries should appear atomically](https://github.com/NixOS/nix/issues/13917) | open 2025-09 | 1/5 | Outputs are moved within the same filesystem, but copies are not atomic. | Write to temp, `renameat2(RENAME_NOREPLACE)`, then register. | Adopt |
| [#12142 Lock files persist after process death](https://github.com/NixOS/nix/issues/12142), [#5304 copy-closure stuck "locking path"](https://github.com/NixOS/nix/issues/5304) | open | 6/9, 2/6 | Stale `.lock` files on disk. | Daemon-internal path locks (no fs lock files) for daemon clients. | Adopt |
| [#15856 Split locks for build-hook builds](https://github.com/NixOS/nix/pull/15856) | open 2026-05 | 3/7 | Path locks held across remote builds cause deadlocks ([#10740](https://github.com/NixOS/nix/issues/10740)). | Fine-grained, in-memory locks. | Adopt |
| [#11083 Upload lock held too long](https://github.com/NixOS/nix/issues/11083) | open 2024-07 | 7/3 | One `.upload-lock` per machine serializes builds. | Per-path single-flight, not per-host locks. | Adopt |

### 4.4 Storage efficiency and dedup (central)

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#6033 Enable `auto-optimise-store` by default?](https://github.com/NixOS/nix/issues/6033) | closed 2023 | 0/23 | Disabled long ago for I/O overhead. Still off. edolstra open to sharding `.links/<ha>/<sh>`. | Dedup must be cheap enough to always run; chunk-at-ingest is. | Avoid upstream's approach; Adopt always-on |
| [#9450 Incremental store optimisation](https://github.com/NixOS/nix/issues/9450) | open 2023 | 13/3 | Remember what has been optimised. Commenter: filesystem block dedup (ZFS/btrfs) is better. | CAS is inherently incremental. | Adopt |
| [#1522 Optimise stops at ~10M files](https://github.com/NixOS/nix/issues/1522) | open 2017 | 8/7 | ext4 htree limits on a flat `.links`. Workaround: `large_dir`. | Shard chunk directories, or use pack files. | Adopt |
| [#15590 Shard hardlink directory](https://github.com/NixOS/nix/issues/15590) | open 2026-03 | 2/6 | Pause scanning a 2M-entry `.links` after GC. | Same. Plus a per-chunk refcount index, so GC never scans directories. | Adopt |
| [#7273 `.tmp-link` → `.links` "File exists"](https://github.com/NixOS/nix/issues/7273) | closed 2025-12 | 49/23 | Racy `rand()` temp names (musl/macOS). Fixed in [#14676](https://github.com/NixOS/nix/pull/14676). | `O_TMPFILE` + `linkat`, or unique names; treat EEXIST as success when content matches. | Solved (2.33); Lesson |
| [#14599 Optimisation hard-linked non-identical files](https://github.com/NixOS/nix/issues/14599) | open 2025-11 | 1/4 | Stat-cache TOCTOU read a file mid-write; 8000 empty files linked to non-empty content. | Only dedup sealed, read-only, registered objects. Hash what you link. | Avoid (critical lesson) |
| [#16773 GC deletes `.links` entry mid-optimise](https://github.com/NixOS/nix/issues/16773), [#15904](https://github.com/NixOS/nix/pull/15904) | open / merged 2026 | — | GC and optimise race. | Single owner for chunk lifecycle (refcount under txn). | Lesson |
| [PR #16458 Skip already-optimised paths (xattrs)](https://github.com/NixOS/nix/pull/16458) | open 2026-09 | 1/10 | tomberek: xattr skip-list, sharded `.links`, BLAKE3, flock concurrency. **xokdvium: hard links are observable and broke Wine; prefer reflink (FICLONE), "pretty much unobservable"**. | Strong argument for reflink or mount-based materialization. Never add xattrs to store files (canonical metadata). | Adopt reflink; Avoid xattrs |
| [PR #15204 BLAKE3 hardlink farm `.links-b3`](https://github.com/NixOS/nix/pull/15204) | open 2026-02 | 1/0 | edef: faster optimise and "paving a path for closer integration with BLAKE3 castore". | Direct overlap with our design. Track it. | Consider (compat) |
| [PR #16657](https://github.com/NixOS/nix/pull/16657) / [#16895](https://github.com/NixOS/nix/pull/16895) / [#16025](https://github.com/NixOS/nix/pull/16025) / [#15831](https://github.com/NixOS/nix/pull/15831) | open 2026 | — | Multithreaded optimise, non-recursive walk, fewer `lstat` calls, correct inode. | Parallel hashing is expected. | Adopt |
| [fast-nix-optimise](https://github.com/Mic92/fast-nix-gc) (Mic92, Rust) | 2026 | 95 stars | `.links`-compatible. Skips already-deduped files via `d_ino` from `readdir`. Tokio concurrency. About 2× faster. | Reference implementation in Rust. | Adopt ideas |
| [#15410 Reflink via `copy_file_range`](https://github.com/NixOS/nix/pull/15410) | merged 2026-08 | 0/1 | Block cloning on ZFS/btrfs when copying files (FOD outputs, NAR unpack). xokdvium: could `sendfile` or SCM_RIGHTS next. | Materialize from the chunk store with FICLONERANGE where chunks are file-aligned. | Solved (2.36); Adopt |
| [#5513 Read-only store mount still allows reflinks](https://github.com/NixOS/nix/issues/5513) | open | 2/9 | Reflink into a read-only bind mount works. | Consider for sandbox input materialization. | Info |
| [#1006 Git tree object as alternative to NAR](https://github.com/NixOS/nix/issues/1006) | open 2016 | 1/25 | NAR cannot dedup inner files because only the root gets a hash. casync `catar` and bup suggested. Ericson2314: un-hard-code NAR. | This is exactly the castore motivation (per-file and per-dir Merkle). | Adopt (internally) |
| [#1644 Strip path references from NARs](https://github.com/NixOS/nix/issues/1644) | open 2017 | 4/7 | Mass rebuilds differ only in references. **24% cache reduction** measured. edolstra: canonical placeholder per reference index. | Chunk reference-normalized content to dedup across rebuilds. Large win for a CAS. | Consider (high value) |
| [RFC 17 Intensional store](https://github.com/NixOS/rfcs/pull/17) | open since 2017 | 206 | Content-addressed store (the CA idea in its most general form). | Background; CA itself is the other agent's area. | Context |
| [#859 Nix and IPFS](https://github.com/NixOS/nix/issues/859) | open 2016 | 212/204 | Most-engaged store issue. narfuse (FUSE over mmaped NARs) prototype. vcunat: "difficult to compete with CDNs". | p2p distribution is not worth it early. FUSE-over-archive prototype shows the mount approach. | Avoid IPFS; Consider FUSE |
| [#10742 Investigate FUSE](https://github.com/NixOS/nix/issues/10742) | open 2024-05 | 16/1 | FUSE passthrough (Linux 6.9) could make Nix the sole arbiter of store FS state. Link to [styx](https://github.com/dnr/styx). | Mount layer over the CAS: the strongest option for lazy, deduped materialization. | Consider (strong) |
| [#1355 copy-closure: use hardlink optimizations](https://github.com/NixOS/nix/issues/1355) | open 2017 | 1/4 | NAR has no notion of shared files, so identical content is re-sent. | Chunk-level have/want negotiation on transfer. | Adopt |
| [#1272 Derivations hardlink to other store files](https://github.com/NixOS/nix/issues/1272) | open 2017 | 5/12 | Copying between derivations wastes space. | Automatic in a CAS. | Solved by design |
| [#5508 GC based on inodes](https://github.com/NixOS/nix/issues/5508) | open 2021 | 6/2 | ext4 inode exhaustion on build machines. | Pack small chunks into pack files; GC targets by bytes and object count. | Adopt |
| [#8655 Fast `--content-size` via readdir](https://github.com/NixOS/nix/issues/8655) | open | 2/0 | Wants cheap store sizes. | Track unique vs logical bytes in the CAS index. | Adopt |
| [PR #15873 `nix store stats`](https://github.com/NixOS/nix/pull/15873) | open 2026-05 | 5/0 | Count paths, dedup savings, potential savings. | Expose dedup ratio and unique bytes per closure. | Adopt |
| [#2255 zstd for binary caches](https://github.com/NixOS/nix/issues/2255) | closed 2021 | 10/18 | Landed. 2.35 multi-frame. | Compress chunks individually (zstd, maybe with a dictionary). | Solved |
| [#3550 btrfs compression ignored](https://github.com/NixOS/nix/issues/3550) | closed | 5/39 | Nix used `fallocate`, which defeats btrfs compression. | Do not preallocate in a way that defeats FS compression. | Lesson |
| [#9684](https://github.com/NixOS/nix/issues/9684) / [#11098](https://github.com/NixOS/nix/issues/11098) / [#10683](https://github.com/NixOS/nix/issues/10683) libgit2 tarball-cache regressions | open | 5/6, 17/8, 73/48 | Upstream's git-object CAS for sources: 60% slower eval, minutes-long copies on macOS, and a download thread stalled by a slow sink. Fixed largely in 2.33. | **Main lesson for a chunk CAS:** avoid loose-object small I/O; batch and pack; decouple network from sink. | Avoid / lesson |
| [#12087 Multithreaded tarball-cache unpack](https://github.com/NixOS/nix/pull/12087) | merged (2.34) | — | Parallel `GitFileSystemObjectSink`. | Parallel ingest pipeline. | Adopt |

### 4.5 Garbage collection

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#9581 GC suspiciously slow](https://github.com/NixOS/nix/issues/9581) | open 2023 | 6/29 | Single-threaded. Pathological for huge referrer closures (apoelstra; has a faster algorithm branch). roberth: deleting `.trash` is embarrassingly parallel; GC could detach after 5 GB freed. | In-memory graph, parallel unlink, background continuation. | Adopt |
| [fast-nix-gc](https://github.com/Mic92/fast-nix-gc) | 2026 | — | CSR graph from one table scan; ~20 s → ~1 s dry run; rayon deletion; 64k-path delete chunks; VACUUM; `--keep-recent`, `--ensure-free`; serves the GC roots socket. | Direct template for ekabuild GC. | Adopt |
| [PR #15829 Incremental GC](https://github.com/NixOS/nix/pull/15829) | open 2026-05 | 0/0 | SQL finds dead leaves for quick partial GC. Atomic move to `.gc-trash`, then unlink outside the lock. Optional io_uring for `.links`. | Incremental GC ("free N bytes now") plus deferred unlink. | Adopt |
| [#7572 Keep paths until dead for a given time](https://github.com/NixOS/nix/issues/7572) | open 2023 | 24/19 | LRU-ish policy. kevincox: use `registrationTime` for min age. Lillecarl: `lastReferencedTime` bumped on daemon use (Lix patch for nix-csi). | Track `last_used` per object (cheap in our own DB). | Adopt |
| [PR #14725 Minimum age gate for GC](https://github.com/NixOS/nix/pull/14725) | open 2025-12 | 16/7 | Usage-bumped age gate. xokdvium positive "if db churn isn't a concern". | Same. Batch `last_used` updates to avoid churn. | Adopt |
| [#2553 `--delete-only-substitutable`](https://github.com/NixOS/nix/issues/2553) | open 2018 | 7/5 | Free space on builders without losing un-uploaded work. lheckemann: approximate via signatures. | Track "pushed to cache X" and "known substitutable" bits. | Adopt |
| [#7239 GC a closure](https://github.com/NixOS/nix/issues/7239) | closed 2026-04 | 438/12 | Highest-reacted idea-approved issue; landed as `--skip-alive`. | Parity. | Solved (2.35) |
| [#564 GC with no free space](https://github.com/NixOS/nix/issues/564) | open 2015 | 7/17 | `.trash` creation and SQLite journal need space. A reserved file is used today. | Reserve space for the metadata DB; delete-in-place fallback. | Adopt |
| [#2285 min-free auto-GC breaks its own build](https://github.com/NixOS/nix/issues/2285), [#3181 min-free deletes a generation](https://github.com/NixOS/nix/issues/3181), [PR #15879](https://github.com/NixOS/nix/pull/15879) | open | 1/10, 1/3 | Auto-GC deletes paths in use, or races with its own lock wait. | Auto-GC must respect session roots; re-check free space after the lock. | Adopt |
| [#6141 Cannot delete path with no roots](https://github.com/NixOS/nix/issues/6141), [#1810 Tell why a path is live](https://github.com/NixOS/nix/issues/1810) | open | 25/27, 27/13 | `/proc/*/environ` of the deleting process itself kept the path alive. Team: always print at least one root chain. | `why-alive` API returning the root chain; ignore own PID. | Adopt |
| [#7138 Command to add a GC root](https://github.com/NixOS/nix/issues/7138), [PR #11505](https://github.com/NixOS/nix/pull/11505) | open | 25/15, 4/13 | Needed especially for remote or daemon users (Docker sharing the host socket). | First-class `add-root` op over the protocol. | Adopt |
| [#11812 Remote GC roots](https://github.com/NixOS/nix/issues/11812) | open 2024-11 | 5/4 | Remote stores cannot have roots, so no atomicity. edolstra: who cleans them up? Suggests updating on access for LRU. | Named, owned, expiring roots (TTL / lease). | Adopt |
| [#1970 Remote builds don't lock inputs from GC](https://github.com/NixOS/nix/issues/1970) | open 2018 | 0/9 | `BasicDerivation` builds have no `.drv` referrer to keep inputs alive. Fix attempt: [PR #17049](https://github.com/NixOS/nix/pull/17049) (closed). | Root inputs for the build session. | Adopt |
| [PR #15469 GC race with concurrent `addTempRoot`](https://github.com/NixOS/nix/pull/15469) | closed 2026-06 | 10/12 | BFS "pending" check only covers the current path; the deletion phase did not re-check. Broke devenv CI widely. | Prefer a GC epoch or snapshot (MVCC) over path-by-path handshakes. | Avoid (pattern) |
| [#9548 GC vs build race](https://github.com/NixOS/nix/issues/9548), [#8638 Flake inputs not safe during eval](https://github.com/NixOS/nix/issues/8638), [#16845 CA realised output lacks temp root](https://github.com/NixOS/nix/issues/16845) | open | 4/0, 2/1, 0/0 | Many unrooted windows. | Root on first reference in the session. | Adopt |
| [#5149 Non-blocking GC](https://github.com/NixOS/nix/pull/5149) | merged 2021 | 8/5 | GC no longer blocks builds; roots are registered via the GC socket. | Same model, but in memory. | Solved |
| [#15143 roots-daemon](https://github.com/NixOS/nix/pull/15143), [PR #5380](https://github.com/NixOS/nix/pull/5380) | merged 2026-02 / closed | 1/1, 26/29 | External daemon discovers runtime roots (`/proc` needs CAP_SYS_PTRACE). #5380 ran in production for years before being superseded. | Separate privileged roots helper. | Solved (2.34); Adopt |
| [#3011 GC slow on macOS (lsof)](https://github.com/NixOS/nix/issues/3011) | closed 2026-10 | 0/3 | Now uses libproc. | Native APIs. | Solved (2.36) |
| [#15595 Skip `/proc/*/fd`](https://github.com/NixOS/nix/issues/15595) | open 2026-03 | 1/2 | Root scanning cost. | Configurable runtime-root scanning. | Consider |
| [#2226 Interrupted GC leaves `.trash`](https://github.com/NixOS/nix/issues/2226), [#4492 GC silently deletes trash](https://github.com/NixOS/nix/issues/4492) | open | 0/6, 1/3 | Crash recovery is implicit. | Explicit tombstone log for crash recovery. | Adopt |
| [#7197](https://github.com/NixOS/nix/issues/7197) / [#7063](https://github.com/NixOS/nix/issues/7063) / [#13576](https://github.com/NixOS/nix/issues/13576) GC progress, [PR #15603](https://github.com/NixOS/nix/pull/15603) | open | — | No structured GC progress. | Structured GC events. | Adopt |
| [#2793 GC respecting creation date](https://github.com/NixOS/nix/issues/2793), [#11443](https://github.com/NixOS/nix/issues/11443), [PR #10426](https://github.com/NixOS/nix/pull/10426) | open | 4/16, 5/0, 25/7 | Generation retention policies (count and age). | Profile policy is the CLI's job; the store provides timestamps. | Consider |

### 4.6 Substitution and binary-cache protocol

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#5118 Substituter query parallelism too low](https://github.com/NixOS/nix/issues/5118) | closed 2026-03 | 20/16 | A thread-pool cap made queries 50× slower than possible. domenkozar wanted batched narinfo lookup. Fixed via async. | Async HTTP/2 multiplexed probing. | Solved (2.35) |
| [RFC 195 Binary Cache Index Protocol](https://github.com/NixOS/rfcs/pull/195) | open 2026-01 | 18 | HLSSI: manifest in `nix-cache-info`, append-only journal, immutable sharded delta-encoded shards per epoch, differential updates; scales to 1B paths and survives cache GC. | Implement the client early; serve the same index from ekabuild caches. | Consider (strong) |
| [#649 Binary cache bloom filter](https://github.com/NixOS/nix/issues/649), [#7221 Optimize exists check](https://github.com/NixOS/nix/issues/7221) | closed stale / open | 0/7, 2/4 | edolstra: listing does not scale (old MANIFEST); a bloom filter is ~1 MiB per 1M paths. thufschmitt: multiple caches are probed **sequentially** per path. | Probe all caches concurrently; use an index when advertised. | Adopt |
| [#4028](https://github.com/NixOS/nix/issues/4028) / [#4478](https://github.com/NixOS/nix/issues/4478) negative narinfo caching | closed / open | 10/10, 6/6 | One-hour negative cache confuses users ("I pushed, why is it building?"). Wants a cache-advertised TTL. | Short negative TTL; honour server hints; `--refresh` per cache. | Adopt |
| [#16175 Pusher caches its own unsigned narinfo](https://github.com/NixOS/nix/issues/16175) | open 2026-07 | 2/4 | `nix copy --to` writes the locally built narinfo into the client cache for 30 days, then rejects it from sign-on-serve caches. | Do not cache uploaded narinfo as authoritative. | Avoid |
| [#11898 narinfo as JSON](https://github.com/NixOS/nix/issues/11898) | open 2024-11 | 0/7 | edolstra: sniff a leading `{`; no second file. roberth: `JSON:` field first. Ericson2314: content negotiation. | Read both formats; write legacy until upstream reads JSON. | Adopt (read) |
| [RFC 196 Self-describing store](https://github.com/NixOS/rfcs/pull/196) | open 2026-01 | 11 | `nix-store.json` replacing `nix-cache-info`, with feature requirements for forward compatibility. | Advertise chunk-protocol capability this way. | Consider |
| [PR #4464 NAR URLs by narHash](https://github.com/NixOS/nix/pull/4464) → [reverted #4535](https://github.com/NixOS/nix/pull/4535) | merged then reverted 2021 | 0/25 | For Trustix. Objections: files are no longer content-addressed by actual bytes; recompression overwrites; cache layout is a server concern (grahamc). | Do not hard-code URL layout; follow narinfo `URL`. Address stored blobs by the hash of their stored bytes. | Avoid / lesson |
| [#15419 Per-substituter timeout/retry/failure](https://github.com/NixOS/nix/issues/15419) | open 2026-03 | 15/4 | Global timeouts let one bad cache stall rebuilds. Retry config landed in 2.35; per-cache connect and stall timeouts still open. Points to [ncro](https://github.com/manic-systems/ncro) ("substituter list is not a routing table"). | Per-cache health, timeouts, circuit breaker, latency-based routing. | Adopt |
| [#16961 Queued transfer times out and disables cache 60 s](https://github.com/NixOS/nix/issues/16961) | open 2026-12 | 0/0 | Connect-timeout counted while waiting in curl's queue. | Do not count queue time as a connect timeout. | Lesson |
| [#2715 Try each cache in order](https://github.com/NixOS/nix/issues/2715), [#3796 `--fallback` vs downed cache](https://github.com/NixOS/nix/issues/3796), [#15785](https://github.com/NixOS/nix/issues/15785), [PR #16441](https://github.com/NixOS/nix/pull/16441) | open / merged 2026-09 | 7/6, 9/10 | Unreachable caches fail builds. | Degrade gracefully by default. | Adopt |
| [#2794 Retry on "unexpected end-of-file"](https://github.com/NixOS/nix/issues/2794) | open 2019 | 17/43 | Common transient failure. | Retries at chunk granularity. | Adopt |
| [#16698 Resume downloads](https://github.com/NixOS/nix/issues/16698) | open 2026-10 | 2/2 | xokdvium: hard without seekable compression. | Chunked transfer resumes by construction. | Adopt (chunk protocol) |
| [#12355 Parallel decompression](https://github.com/NixOS/nix/issues/12355) | open 2025-01 | 1/0 | xz is the bottleneck. 2.35 multi-frame zstd lays groundwork. | Decode frames in parallel; per-chunk zstd. | Adopt |
| [#13339 Verify signature before downloading](https://github.com/NixOS/nix/issues/13339) | open 2025-06 | 1/4 | xokdvium: needs verified streaming (bao); narHash SHA-256 requires the whole NAR; snix progressed here. grahamc: narinfo signatures can still be checked up front. | Check narinfo signature before fetching; bao-verify chunks incrementally. | Adopt |
| [#14451 Configurable signature verification](https://github.com/NixOS/nix/issues/14451), [RFC 149](https://github.com/NixOS/rfcs/pull/149), [PR #15926](https://github.com/NixOS/nix/pull/15926), [PR #16960](https://github.com/NixOS/nix/pull/16960) | open | 26/5 | Rotation, cert chains, revocation. xokdvium: PKCS#11. Upstream refactoring toward multiple key types. | Pluggable verifier trait; key validity windows. | Consider |
| [PR #14313 `RequiredSignatures` in nix-cache-info](https://github.com/NixOS/nix/pull/14313) | open 2025-10 | 1/4 | Cache-advertised signature requirements, including multi-party. | Same idea via RFC 196. | Consider |
| [#9644 Non-transitive substituter trust](https://github.com/NixOS/nix/issues/9644) | open 2023 | 5/9 | emilazy: a machine trusting a bad cache is itself untrustworthy, so the extra metadata adds little. | Low priority. | Avoid (for now) |
| [#8400 OCI registry as binary cache](https://github.com/NixOS/nix/issues/8400) | open 2023 | 8/15 | thufschmitt keen (GHCR for CI). See oranc. Ericson2314: generic CA blob stores via RFC 133. | Chunks map well to OCI blobs. | Consider |
| [#11234 S3 and other stores as plugins](https://github.com/NixOS/nix/issues/11234) | open 2024-08 | 13/7 | aws-sdk adds about 13% closure. Superseded by curl sigv4. | Cargo features or separate crates. | Consider |
| [#13084 aws-sigv4 via curl; drop SDK](https://github.com/NixOS/nix/issues/13084) | closed 2025-10 | 14/2 | S3 substitution was buggy; HTTP store with sigv4 is battle-tested. | S3 = HTTP + sigv4. | Solved (2.33); Adopt |
| [#15208 S3 TIME_WAIT exhaustion](https://github.com/NixOS/nix/issues/15208), [#15023 S3 rate-limited](https://github.com/NixOS/nix/issues/15023) | closed 2026 | — | Missing connection reuse; retry policy. | Pooled connections, jittered backoff. | Solved |
| [#13833 Repair broken remote stores](https://github.com/NixOS/nix/issues/13833) | open 2025-08 | 3/8 | CI caches evict NARs but keep narinfo. Ericson2314: a store type where metadata and content vanish together. | Treat missing NAR as a miss; self-heal; atomic object layout. | Adopt |
| [#13333](https://github.com/NixOS/nix/issues/13333) / [#7527](https://github.com/NixOS/nix/issues/7527) Exclude paths already upstream | open | 13/2, 13 | Push only the delta vs cache.nixos.org (Cachix and Attic do this). | Chunk-level push dedup does this automatically. | Adopt |
| [#15730 Extra info in narinfo 404](https://github.com/NixOS/nix/issues/15730), [#15249 push-vs-pull header](https://github.com/NixOS/nix/issues/15249), [#15946 DNS SRV](https://github.com/NixOS/nix/issues/15946) | open 2026 | small | Operator-requested protocol niceties. | Cheap to support. | Consider |
| [PR #14877 `queryValidPaths` via HEAD](https://github.com/NixOS/nix/pull/14877), [PR #14837](https://github.com/NixOS/nix/pull/14837) | open / merged | 0/7, 4/5 | Stop querying all substituters; HEAD instead of GET+parse. xokdvium: libcurl is a single worker thread; use async. | HEAD for existence; full GET only when needed. | Adopt |
| [#11728 Download buffer full](https://github.com/NixOS/nix/issues/11728) | closed 2025-11 | 69/26 | A slow consumer stalled all transfers. Fixed with libcurl pause. | Per-stream backpressure (tokio does this). | Solved (2.33) |
| [#12403 S3 buffers whole download in memory](https://github.com/NixOS/nix/issues/12403) | closed | 11 | Memory blow-up. | Always stream. | Solved |
| [#4533 Truncated downloads cached](https://github.com/NixOS/nix/issues/4533) | open 2021 | 11/29 | No Content-Length means a truncated tarball is cached as success. | Verify the hash before committing any cache entry. | Adopt |
| [#1607 How to check if a cache has a path (multi-user)](https://github.com/NixOS/nix/issues/1607) | open 2017 | 17 | No clear API. | Expose `query-substitutable` with per-cache results. | Adopt |

### 4.7 Store-copy performance

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#1681 `nix copy` uses too much memory](https://github.com/NixOS/nix/issues/1681) | open (reopened 2026-08) | 8/57 | xokdvium: copy and upload now stream in constant memory; `--import/--export` still buffer. nh2 wants `maxresident` proof. | Constant-memory everything; CI test with a memory cap. | Mostly solved; Adopt test |
| [#2559 `nix copy` transfers in dependency order](https://github.com/NixOS/nix/issues/2559) | open 2018 | 6/11 | Topological gating serializes large copies. Cachix does not do this. | Write everything, then register atomically (closure invariant at commit). | Adopt |
| [PR #15452 Parallelize `nix copy` to local store](https://github.com/NixOS/nix/pull/15452) | open 2026-03 | 0/7 | Two phases: parallel write, single `registerValidPaths` transaction. Gains on AWS; **SHA-256 = 39% CPU**. | Same design, plus single-pass multi-hash. | Adopt |
| [#4665 comment / DetSys `QueryPathInfos`](https://github.com/NixOS/nix/issues/4665) | 2026 | — | ssh-ng closure copy does sequential per-path queries even when everything exists locally. | Batch path-info and "which of these do you have". | Adopt |
| [#6950 copy from ssh-ng very slow](https://github.com/NixOS/nix/issues/6950) | closed 2026-01 | 9/2 | Coroutine bug reconnected per path. | Never tie connection lifetime to an operation. | Solved (2.34) |
| [#8794 SSH substituter: many small requests](https://github.com/NixOS/nix/issues/8794), [#3372 ssh-ng slower than ssh](https://github.com/NixOS/nix/issues/3372) | closed | 8/2, 0/14 | Per-query SSH handshakes. | Persistent multiplexed sessions. | Lesson |
| [#7287 copy-closure ≪ scp on high-latency links](https://github.com/NixOS/nix/issues/7287), [#2545](https://github.com/NixOS/nix/issues/2545), [#5026](https://github.com/NixOS/nix/issues/5026) | open / closed | 5/0, 6 | Small windows and RTT-bound request/response. | Pipelining and large in-flight windows; multiple streams. | Adopt |
| [#14615 Copy hangs with `max-connections > 1`](https://github.com/NixOS/nix/issues/14615) | open | 3/3 | Deadlock in SSHMaster; fixed in 2.32 ([#13902](https://github.com/NixOS/nix/pull/13902)). | Test multi-connection pools. | Solved |
| [#3017 `nix copy` hangs forever](https://github.com/NixOS/nix/issues/3017) | open 2019 | 6/15 | Often stale lock files from cancelled commands ([#5304](https://github.com/NixOS/nix/issues/5304)). | No fs lock files; timeouts everywhere. | Adopt |
| [PR #13969 `nix nario` (export/import replacement)](https://github.com/NixOS/nix/pull/13969) | open 2025-09 | 31/9 | Versioned "NAR in/out" archive with a required `--format`. DetSys v2 puts metadata before content. roberth: formally documented binary formats ([PR #14345](https://github.com/NixOS/nix/pull/14345)). | Support nario v1/v2 import/export for interop and offline transfer. | Consider |
| [#10667 Nix trusts fstat size](https://github.com/NixOS/nix/issues/10667) | open 2024-05 | 0/4 | NAR is length-prefixed, so FUSE or procfs files with size 0 break. | Chunker handles unknown length; NAR serialization only from sealed objects. | Adopt |
| [#2389 File corruption during `nix copy`](https://github.com/NixOS/nix/issues/2389), [#11457 Truncation on power loss](https://github.com/NixOS/nix/issues/11457) | open | 4, 3/1 | Non-durable writes. | fsync before register. | Adopt |
| [#4221](https://github.com/NixOS/nix/issues/4221) / [#4981](https://github.com/NixOS/nix/issues/4981) signatures not merged if path exists | open | 13, 5 | Existing paths do not gain new signatures or trust. | Merge signatures on re-add. | Adopt |
| [#9088](https://github.com/NixOS/nix/issues/9088) / [#8108](https://github.com/NixOS/nix/issues/8108) copy progress wrong | closed | 15/11, 20 | Overreported bytes. | Report actual transferred vs deduped bytes separately. | Adopt |

### 4.8 Store kinds and layering

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [RFC 152 local-overlay store](https://github.com/NixOS/rfcs/pull/152), [PR #8397](https://github.com/NixOS/nix/pull/8397) | RFC open; impl merged 2024-04 (experimental) | 99; 15/10 | Writable upper store over a read-only lower store (Replit). Issues: k8s permissions ([#10991](https://github.com/NixOS/nix/issues/10991), [#11840](https://github.com/NixOS/nix/issues/11840)); roots-daemon and `ignore-gc-delete-failure` gated on it. | A CAS layered over shared chunk pools (lower = shared read-only CAS) is a natural fit. | Consider (strong) |
| [#2764 Overlay/union-mounted stores](https://github.com/NixOS/nix/issues/2764) | open 2019 | 16/14 | Per-user private stores over a system store. | Same as above. | Consider |
| [#10742 FUSE](https://github.com/NixOS/nix/issues/10742) | open | 16/1 | See 4.4. | Mount-based view. | Consider |
| [#9549 Relocatable store objects](https://github.com/NixOS/nix/issues/9549) | open 2023 | 19/11 | edolstra: cannot see it happening (nixpkgs absolute paths everywhere). xokdvium experimenting with ELF `$ORIGIN`. | Do not depend on relocation. | Avoid |
| [#1971 Rootless Nix: path rewriting](https://github.com/NixOS/nix/issues/1971) | open 2018 | 24/34 | Rewriting hashes for a different storeDir. | Same caution. | Avoid |
| [#9389 Store that works well on Windows](https://github.com/NixOS/nix/issues/9389), [#3197](https://github.com/NixOS/nix/issues/3197) | open | 20/15 | Encoding, case-hack, path length. | Avoid Unix-only assumptions in the CAS core. | Consider |
| [#9318 `use-case-hack` is a store property](https://github.com/NixOS/nix/issues/9318), [#9319](https://github.com/NixOS/nix/issues/9319) | open | 6/3, 8/6 | macOS case-insensitivity hack is global and observable. | Store-level property in the store manifest. | Adopt |
| [#8356 Read-only DB filesystem](https://github.com/NixOS/nix/pull/8356), [#16475](https://github.com/NixOS/nix/issues/16475), [#6835](https://github.com/NixOS/nix/issues/6835) | merged 2023 / open | 18 | Opening the store or a local cache read-only still writes (chown, SQLite). | First-class read-only mode. | Adopt |
| [#9551 `json-meta://`](https://github.com/NixOS/nix/pull/9551) | open | 2/13 | See 4.3. | Per-object metadata files for replication. | Consider |
| [PR #7912 `mounted-ssh-ng://`](https://github.com/NixOS/nix/pull/7912) | merged 2023 (experimental) | 1/59 | Remote store sharing a filesystem, allowing out-links. Ericson2314: `addPermRoot` should be gated in privileged daemons. | Shared-FS build farms; remote roots. | Consider |
| [#5025 Separate eval / build / destination stores](https://github.com/NixOS/nix/issues/5025) | open 2021 | 9/7 | edolstra: `buildPaths` becomes a function over a `Stores` struct. First step merged ([#15542](https://github.com/NixOS/nix/pull/15542)). | Model eval store and dest store separately in our API. | Adopt |
| [#15533 Builder stores](https://github.com/NixOS/nix/issues/15533) | open 2026-03 | 0/2 | Lightweight stores implementing only build. xokdvium: need proper cancellation; building `BasicDerivation` is privileged. | Coordinate with the build agent. | Consider |
| [#859 IPFS](https://github.com/NixOS/nix/issues/859), [PR #3727 Trustful IPFS store](https://github.com/NixOS/nix/pull/3727), [RFC 122 IPFS CID on narinfo](https://github.com/NixOS/rfcs/pull/122) | open / open / closed | 212/204, 3/14 | Years of work, nothing merged. RFC 122 author abandoned it: a local cache solved the need. | p2p is not worth it. | Avoid |
| [RFC 133 Git hashing](https://github.com/NixOS/rfcs/pull/133), [#8919](https://github.com/NixOS/nix/issues/8919), [#16727](https://github.com/NixOS/nix/issues/16727) | RFC merged 2023; partly implemented | 135; 11/6 | Git-object CA method (SHA-1 and SHA-256 in 2.31). edef: no more SHA-1 in the store layer. roberth: follow-up "after tree hashing". | Support `git:` CA method for compat; do not base the CAS on git objects. | Consider (compat) |
| [RFC 134 Store-only Nix](https://github.com/NixOS/rfcs/pull/134) | merged 2023 | 73 | Carve out libstore without the evaluator. | Validates a store-only daemon. | Context |
| [PR #9839 StoreReference](https://github.com/NixOS/nix/pull/9839), [#11106 Structured store URL settings](https://github.com/NixOS/nix/issues/11106), [#10582](https://github.com/NixOS/nix/issues/10582) | merged / open | — | Store URL parsing quirks (percent-encoding fixed in 2.34). | Parse store URIs exactly like upstream (golden tests). | Adopt |

### 4.9 Integrity and repair

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#4917 fs-verity support](https://github.com/NixOS/nix/issues/4917) | open 2021 | 28/15 | Kernel-verified read-only files; IMA/EVM alternative (nix-evm). | Seal materialized files with fs-verity; composefs uses it too. | Consider (strong) |
| [#9321 verify --repair wrong order](https://github.com/NixOS/nix/issues/9321) | open 2023 | 14/0 | Foreign-key failure when repairing a heavily corrupted store. | Repair as an ordered transaction over the CAS graph. | Adopt |
| [#9285 Missing .drv not repairable](https://github.com/NixOS/nix/issues/9285), [#11148 Empty .drv blocks rebuild](https://github.com/NixOS/nix/issues/11148) | open | 8/10, 12/18 | `.drv` files are not on caches. roberth: valid paths are assumed uncorrupted for performance. Happens after power loss. | Verify-on-read cheaply (chunk hashes); durable writes. | Adopt |
| [#8656 Async corruption scanning](https://github.com/NixOS/nix/issues/8656) | open 2023 | 0/5 | Team: record last-check timestamps; know about invalid paths. | Background scrubber over chunks (like ZFS scrub). | Adopt |
| [#2735 verify fails on I/O errors](https://github.com/NixOS/nix/issues/2735), [#1760 verify ignores perms/mtime](https://github.com/NixOS/nix/issues/1760), [#900](https://github.com/NixOS/nix/issues/900) | open | 0/9, 3, 12 | Verify aborts or is incomplete. | Continue on error; check metadata canonicalization. | Adopt |
| [#11919 Merkle verification of non-CA data](https://github.com/NixOS/nix/issues/11919) | open 2024-11 | 0/4 | Ericson2314: closure-level hash for input-addressed closures; could live in JSON narinfo. | CAS can compute closure Merkle roots cheaply. | Consider |
| [#15837 Self-reference hash collision](https://github.com/NixOS/nix/issues/15837) | fixed 2.35 | — | Positions of self-references were not hashed from 2.17 to 2.34. | Hash positions with zeroed references. | Solved; Lesson |
| [#8113 CA rewriting can produce malformed NARs](https://github.com/NixOS/nix/issues/8113) | open 2023 | 5/10 | Context-free hash rewriting breaks NAR entry order. | Rewrite at the tree level, not the byte-stream level. | Adopt |
| [#16325 Stricter NAR parser](https://github.com/NixOS/nix/pull/16325), [#16257](https://github.com/NixOS/nix/pull/16257), [#16793 git tree checks](https://github.com/NixOS/nix/pull/16793) | merged 2026 | — | Reject malformed input (duplicate or unsorted entries). | Strict canonical parsers plus fuzzing. | Adopt |
| [#14597 dirfd-based NAR unpack](https://github.com/NixOS/nix/pull/14597) | merged 2025-11 | — | `openat`/`openat2` everywhere in the restore sink. | Same (cap-std / `openat2`). | Adopt |
| [PR #15638 Mach-O codesign repair on ingest](https://github.com/NixOS/nix/pull/15638) | closed 2026-07 | 22/28 | xokdvium NACK: no format-specific (Mach-O) logic in the store. Root cause is hash rewriting. | Keep the store format-agnostic. | Avoid |
| [#4533 Truncated download cached](https://github.com/NixOS/nix/issues/4533), [#3271 git cache corrupt](https://github.com/NixOS/nix/issues/3271) | open / closed | 11/29 | Cache entries not verified. | Verify before commit. | Adopt |
| [#13384 Path metadata (deriver) wrong](https://github.com/NixOS/nix/issues/13384) | closed 2025-06 | 0/7 | Output→deriver is 1:N; the `deriver` field is a hint. | Store derivers as a set, or treat as advisory. | Adopt |

### 4.10 Multi-user and trust

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#8248 Better info for untrusted users](https://github.com/NixOS/nix/issues/8248) | open 2023 | 67/15 | Warnings are ignored or unhelpful. `@wheel` in trusted-users is like passwordless sudo. | Actionable errors with remediation; safe defaults. | Adopt |
| [#6672 Untrusted substituter warning](https://github.com/NixOS/nix/issues/6672) | closed 2023 | 42/44 | Improved the message ([#7461](https://github.com/NixOS/nix/pull/7461)). | Parity. | Solved |
| [#12664 Incorrect `trusted-public-keys` warning](https://github.com/NixOS/nix/issues/12664), [#13681 "Trusted user or not??!"](https://github.com/NixOS/nix/issues/13681), [#9643 trusted-settings.json undocumented](https://github.com/NixOS/nix/issues/9643) | open | 19/0, 3, 21/1 | Confusing restricted-setting semantics. | Clear per-setting policy table, surfaced via `store info`. | Adopt |
| [PR #4528 Deprecate trusted substituters](https://github.com/NixOS/nix/pull/4528) | closed unmerged | 0/14 | thufschmitt: trusted-substituters exist to stop untrusted users making the daemon fetch arbitrary URLs. Tidiest design: **frontend downloads, daemon accepts signed paths**. | Consider a client-side fetch path for untrusted users. | Consider |
| [#16518 ssh-ng copy imports unsigned path](https://github.com/NixOS/nix/issues/16518) | closed 2026-09 | 0/1 | Not a bug: CA paths are self-authenticating, so no signature is needed. | Accept CA objects from untrusted users; chunks are always self-verifying. | Adopt |
| [#11393 Daemon doesn't check realisation signatures](https://github.com/NixOS/nix/issues/11393) | closed 2026-12 | 6/2 | Untrusted users could register realisations. | Verify every trust-bearing record at the daemon boundary. | Adopt |
| [#1705 Downloads should not run as root](https://github.com/NixOS/nix/issues/1705) | open 2017 | 2/7 | Fetch and unpack run as root. | Unprivileged fetch/decompress worker. | Adopt |
| [RFC 97 Unset read bit on /nix/store](https://github.com/NixOS/rfcs/pull/97), [RFC 143 Store ACLs](https://github.com/NixOS/rfcs/pull/143), [#8 Private files in store](https://github.com/NixOS/nix/issues/8) | merged / open / closed stale | 43; 55; 131/77 | Private store objects; edolstra did ACL work (gist). Dictionary-attack concerns on private CA content. | Per-object ACLs are easier with a mount layer. Note: dedup across ACL boundaries leaks existence. | Consider (careful) |
| [PR #8510](https://github.com/NixOS/nix/pull/8510) / [#15114](https://github.com/NixOS/nix/pull/15114) numeric uids/gids in `allowed-users`; [#5885 group membership on macOS](https://github.com/NixOS/nix/issues/5885) | closed / open | — | Identity matching bugs. | Use peer creds plus NSS correctly; support numeric IDs. | Adopt |
| [#1734 Untrusted users offloading FODs](https://github.com/NixOS/nix/issues/1734), [#2271 subset of builders](https://github.com/NixOS/nix/issues/2271) | open | 0/11, 1/5 | Granular capabilities for untrusted users. | Capability-based policy. | Consider |

### 4.11 Observability

| Item | State / date | r/c | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#1829 Logging in nix-daemon](https://github.com/NixOS/nix/issues/1829) | open 2018 | 11/9 | Log requests and ops. edolstra: too spammy per request; use journald severity. | `tracing` spans per op; sampling; journald fields. | Adopt |
| [#3200 Which derivations are being built](https://github.com/NixOS/nix/issues/3200), [PR #15979 `nix ps`](https://github.com/NixOS/nix/pull/15979) | open | 2/11, 23/2 | No way to list active work. Requests for memory per build ([PR #16055](https://github.com/NixOS/nix/pull/16055), [PR #16680](https://github.com/NixOS/nix/pull/16680)). | Daemon `ps` op (builds, substitutions, clients, locks). | Adopt |
| [#14486 USDT probes](https://github.com/NixOS/nix/issues/14486) | open 2025-11 | 6/0 | Zero-cost tracepoints (Lix did libcurl USDT). | `usdt` crate probes for ops, DB, and transfers. | Consider |
| [PR #13461 SQLite profiling](https://github.com/NixOS/nix/pull/13461) | closed | 0/5 | Prefer dtrace/systemtap. | Same. | Consider |
| [PR #15603 GC activity logging](https://github.com/NixOS/nix/pull/15603), [#7197](https://github.com/NixOS/nix/issues/7197), [#13576](https://github.com/NixOS/nix/issues/13576) | open | 5/5 | Structured GC progress. | Structured events. | Adopt |
| [#16670 Fewer internal-json updates](https://github.com/NixOS/nix/pull/16670) | merged 2026-10 | — | nix-output-monitor bottlenecked parsing tens of MB/s of JSON. | Rate-limit and coalesce progress. | Solved (2.36); Adopt |
| [PR #15873 `nix store stats`](https://github.com/NixOS/nix/pull/15873) | open | 5/0 | Store summary statistics. | Dedup ratio, chunk counts, unique bytes. | Adopt |
| [#16967 List processes holding the store](https://github.com/NixOS/nix/issues/16967) | open 2026-12 | 1/4 | See 4.3. | Lock-holder introspection. | Adopt |
| [#13857 `nix store ping` cached](https://github.com/NixOS/nix/issues/13857), [#4146 Debug whether caches are set up](https://github.com/NixOS/nix/issues/4146) | open | 2/3, 9 | Health checks are misleading. | Live per-cache health in `store info`. | Adopt |
| [#4698 Signal that GC is running](https://github.com/NixOS/nix/issues/4698) | open | 0/1 | External visibility of GC. | Status endpoint or event. | Consider |

---

## 5. RFCs (NixOS/rfcs) relevant to store and daemon

| RFC | State | Engagement | Summary | Verdict for ekabuild |
|---|---|---|---|---|
| [0017 Intensional Store](https://github.com/NixOS/rfcs/pull/17) | open since 2017 | 206 | Fully content-addressed store. | Context (CA is the other agent's area) |
| [0062 Content-addressed paths](https://github.com/NixOS/rfcs/pull/62) | merged 2022 | 108 | CA derivations foundation. | Context |
| [0068 Minimal daemon](https://github.com/NixOS/rfcs/pull/68) | closed (on hold) 2021 | 35 | Daemon as a separate small executable without libexpr. | Adopt |
| [0097 Unset read bit on /nix/store](https://github.com/NixOS/rfcs/pull/97) | merged 2022 | 43 | Prevent listing the store. | Adopt (store dir mode 1735-style) |
| [0122 IPFS CID in narinfo](https://github.com/NixOS/rfcs/pull/122) | closed (abandoned) 2022 | 17 | Author found a local cache sufficient. | Avoid |
| [0133 Git hashing and git-hashing remote stores](https://github.com/NixOS/rfcs/pull/133) | merged 2023 | 135 | `git:` ingestion method; remote CA stores unaware of Nix. | Consider (compat) |
| [0134 Store-only Nix](https://github.com/NixOS/rfcs/pull/134) | merged 2023 | 73 | Separable store layer. | Context; validates our split |
| [0143 Nix Store ACLs](https://github.com/NixOS/rfcs/pull/143) | open (in discussion) | 55 | ACLs for sharing a store among users without exposure. | Consider; mind dedup leaks |
| [0149 Cache key rotation](https://github.com/NixOS/rfcs/pull/149) | open | 34 | Rotate cache.nixos.org key; multi-key signing landed in 2.29. | Adopt multi-key |
| [0152 local-overlay store](https://github.com/NixOS/rfcs/pull/152) | open; impl experimental | 99 | Layered stores. | Consider (strong) |
| [0195 Binary Cache Index Protocol](https://github.com/NixOS/rfcs/pull/195) | open 2026-01 | 18 | HLSSI membership index. | Consider (strong) |
| [0196 Self-describing store](https://github.com/NixOS/rfcs/pull/196) | open 2026-01 | 11 | `nix-store.json` with feature requirements. | Consider (advertise chunk protocol) |
| [0203 Towards stable CA and dynamic derivations](https://github.com/NixOS/rfcs/pull/203) | open 2026-12 | 14 | Roadmap to finalize formats and protocols. | Track (affects protocol and realisations) |
| [0005 Nix encryption](https://github.com/NixOS/rfcs/pull/5), [0141 Private derivations](https://github.com/NixOS/rfcs/pull/141) | closed | 70, 16 | Secrets in store. | Avoid for v1 |

---

## 6. External projects referenced in upstream threads

| Project | Context | Why it matters |
|---|---|---|
| [Mic92/fast-nix-gc](https://github.com/Mic92/fast-nix-gc) (Rust) | [#16751](https://github.com/NixOS/nix/issues/16751) | CSR-graph GC and a tokio optimiser compatible with upstream `gc.lock` and roots socket. Directly reusable design. |
| snix / tvix castore (BLAKE3 Merkle) | [#11999](https://github.com/NixOS/nix/issues/11999), [#13339](https://github.com/NixOS/nix/issues/13339), [PR #15204](https://github.com/NixOS/nix/pull/15204) | Upstream maintainers point to it for verified streaming and BLAKE3 trees. |
| Lix kj-async store layer; Lix libcurl pause patch | [#14612](https://github.com/NixOS/nix/issues/14612), [#11728](https://github.com/NixOS/nix/issues/11728) | Async store precedent. Backpressure fix upstream adopted. |
| harmonia (Rust) | [#16751](https://github.com/NixOS/nix/issues/16751) comments | Rust store implementations already exist; possible code reuse. |
| ncro / "substituter list is not a routing table" | [#15419](https://github.com/NixOS/nix/issues/15419) | Latency-based cache routing proxy. |
| oranc, Attic, Cachix, ncps | [#8400](https://github.com/NixOS/nix/issues/8400), [#13333](https://github.com/NixOS/nix/issues/13333), RFC 195 | OCI-as-cache, upstream-delta push, index ideas (ncps issue 343). |
| styx (dnr) | [#10742](https://github.com/NixOS/nix/issues/10742) | FUSE / EROFS lazy store with chunk dedup. Closest prior art to a mounted CAS view. |
| narfuse (cleverca22) | [#859](https://github.com/NixOS/nix/issues/859) | FUSE over mmaped NARs (2016). |
| bao (verified streaming) | [#13339](https://github.com/NixOS/nix/issues/13339) | Incremental verification of BLAKE3 streams. |

---

## 7. Verdict roll-up

- **Adopt from day one:**
  - CAS as single source of truth, with a rebuild tool;
  - reflink or mount materialization; no hard links;
  - always-on dedup at ingest with sharded or packed chunk storage;
  - single-pass SHA-256 + BLAKE3;
  - durable batched fsync;
  - write-all-then-register copies;
  - in-memory graph GC with parallel sweep, LRU/min-age, and substitutable-only modes;
  - session-scoped temp roots; GC root ops over the protocol; `why-alive`;
  - async multiplexed protocol engine with correct min-version and feature-set negotiation (floor proto 1.18);
  - batch ops (`QueryPathInfos`, `AddTempRoots`);
  - default-deny option forwarding;
  - per-cache health, timeouts, and concurrent probing; per-transfer backpressure; jittered retries;
  - read JSON narinfo;
  - strict NAR and path parsers with `openat2`;
  - small non-root-capable daemon with a privileged roots helper; hot config reload;
  - builds owned by a supervisor rather than connections;
  - observability: `ps`, `stats`, structured GC and copy events, lock-holder reporting.
- **Consider:**
  - reference-normalized chunking (about 24% measured);
  - RFC 195 index client and server; RFC 196 manifest;
  - fd passing for local adds;
  - FUSE passthrough or composefs view; fs-verity sealing;
  - local-overlay / layered chunk pools;
  - nario import/export; OCI blob backend; PKCS#11 verification;
  - a side gRPC/varlink API (keep the worker protocol on the wire);
  - git-hash CA method for compat.
- **Avoid:**
  - hard-link dedup;
  - xattrs on store files;
  - deduping files that are not sealed;
  - implicit on-open schema migrations;
  - fs lock and temproots files;
  - per-path SQL GC;
  - path-by-path GC/root handshakes;
  - one-op-per-RTT protocols and per-op reconnects;
  - caching unverified downloads or self-uploaded narinfo;
  - loose-object small-I/O CAS layouts (the libgit2 tarball-cache lesson);
  - IPFS / p2p distribution;
  - relocatable store paths;
  - format-specific (Mach-O) logic in the store;
  - hard-coding cache URL layout (the reverted PR #4464).

---

## Appendix A. Method

- Label listings used `gh issue list -R NixOS/nix --label <l> --state all --limit 300 --json number,title,state,comments,reactionGroups,createdAt,closedAt,labels,url`, sorted locally by reactions plus comments.
- Store PRs used `gh pr list -R NixOS/nix --label store --state all --limit 400 --json …`.
- Keyword sweeps used the GraphQL `search(type: ISSUE)` API, scoped `repo:NixOS/nix` (issues and PRs, all states, top 25–60 by relevance, re-sorted by engagement). This kept well inside the REST search limit of 30 requests per minute.
- Bodies and comments were read via GraphQL `issueOrPullRequest { body comments(first:100) }`, filtered to the top comments by reactions plus maintainer comments (edolstra, Ericson2314, roberth, xokdvium, Mic92, thufschmitt, fricklerhandwerk, cole-h, tomberek, domenkozar, grahamc, lheckemann, emilazy).
- RFCs used GraphQL search scoped to `repo:NixOS/rfcs`, and `gh pr view N -R NixOS/rfcs`. Full text was fetched for RFC 195 (kalbasit fork) and RFC 68 (Ericson2314 fork).
- Release notes: `/tmp/ekabuild-src/nix/doc/manual/source/release-notes/rl-2.24.md` … `rl-2.36.md` and `doc/manual/rl-next/*.md`.
- External: `gh api repos/Mic92/fast-nix-gc/readme`.
- Not done: Discourse threads were not opened. Linked ones are noted inline (RFC 195 → "garbage collecting cache.nixos.org"; #16967 → 26.11 exclusive-access hang).

## Appendix B. Queries run

**Label listings (NixOS/nix issues, all states, limit 300).** Count of results in parentheses:

- `store` (114), `protocol` (17), `gc` (3), `performance` (82), `security` (19), `feature` (300, capped), `profiles` (16)
- `idea approved` (125), `RFC` (12), `significant` (24), `breaking` (14)
- `remote build` (45), `settings` (49), `new-cli` (251), `fetching` (137)
- `daemon`, `substitution`, `binary-cache`: 0 (these labels do not exist)

**PR listing:** `gh pr list --label store --state all --limit 400` (400).

**GraphQL keyword searches, `repo:NixOS/nix` (total hits):**

- *Daemon and protocol:*
  - `"database is locked"` (1); `sqlite` (529); `database locked` (16); `WAL in:title,body sqlite` (21)
  - `daemon memory` (151); `daemon threads` (81); `multithreaded daemon` (6); `nix-daemon fork per connection` (17)
  - `too many open files` (310); `connection limit daemon` (18); `worker protocol` (117); `daemon protocol version` (115)
  - `big lock` (177); `fsync` (37)
  - `in:title daemon` (321); `in:title "nix-daemon"` (195)
  - `in:title trusted-users` (8); `in:title untrusted` (24); `in:title trust` (54)
  - `in:title protocol` (52); `in:title "worker protocol"` (15); `in:title sqlite` (48)
  - `in:title lock store` (10); `in:title "big-lock"` (4); `in:title "lock"` (217)
- *Storage efficiency:*
  - `optimise` (144); `in:title optimise` (21); `in:title optimize` (54); `auto-optimise-store` (68)
  - `in:title hardlink` (11); `in:title "hard link"` (7); `.links` (524); `EMLINK` (5); `reflink` (10)
  - `dedup` (51); `deduplication` (58); `in:title chunk` (3); `casync` (3)
  - `in:title compression` (26); `zstd` (194)
  - `in:title "store size"` (1); `in:title "disk space"` (7); `in:title "disk usage"` (0)
- *GC:*
  - `in:title gc slow` (0); `in:title "garbage collect"` (78); `in:title "garbage collection"` (20); `in:title "garbage collector"` (14); `in:title gc` (160)
  - `temproots` (226); `in:title "gc roots"` (18); `in:title "gc root"` (13); `in:title auto-gc` (8)
  - `min-free` (62); `keep-outputs` (271); `in:title "keep-derivations"` (6)
  - `gc while building` (105); `gc lock` (162); `in:title collect-garbage` (78)
- *Substitution and copy:*
  - `in:title substituter` (51); `in:title substitution` (36); `in:title narinfo` (31); `in:title "binary cache"` (147)
  - `in:title parallel download` (0); `http2` (48); `max-substitution-jobs` (27)
  - `in:title "nix copy" slow` (6); `in:title "nix copy"` (182); `nar streaming` (16)
  - `in:title ssh-ng` (44); `in:title copy-closure` (47); `in:title s3` (140)
  - `in:title "download-buffer"` (9); `in:title "http-connections"` (1)
- *Store kinds, integrity, observability:*
  - `in:title local-overlay` (11); `in:title overlay store` (10); `in:title read-only store` (9); `in:title "chroot store"` (25)
  - `in:title "store path length"` (1); `in:title rootless` (5); `in:title unprivileged` (13)
  - `in:title "store layer"` (8); `in:title "store API"` (14); `in:title "content-addressed store"` (2)
  - `in:title ipfs` (3); `in:title "git hashing"` (13)
  - `in:title verify` (47); `in:title repair` (22); `in:title corruption` (11); `in:title corrupt` (27); `in:title "hash mismatch" store` (4)
  - `in:title fuse` (3); `in:title "lazy" store` (3); `in:title "store" windows` (9)
  - `in:title metrics` (0); `in:title prometheus` (0); `in:title tracing` (4); `in:title "nix ps"` (2); `in:title "json-log"` (13); `in:title progress copy` (11)
  - `in:title blake3` (11); `in:title blake` (1); `in:title async store` (1); `in:title nario` (1); `in:title fs-verity` (1); `in:title "store stats"` (1)
  - `in:title "path-info" size` (2); `in:title closure size` (10)
  - `in:title "max-connections"` (5); `in:title "connection pool"` (0); `in:title keepalive` (2); `in:title "socket activation"` (2); `in:title "reload" config daemon` (1)
  - `in:title addToStore` (15); `in:title "addMultipleToStore"` (4); `in:title "queryPathInfo"` (6); `in:title "queryValidPaths"` (2); `in:title "temp root"` (1)

**GraphQL searches, `repo:NixOS/rfcs` (total hits):**

- `store` (74), `daemon` (26), `binary cache` (38), `cache` (54), `garbage` (12), `hash` (43)
- `content-addressed` (37), `ipfs` (7), `nar` (19), `substitut` (0), `signing` (13), `key rotation` (2)
- `protocol` (27), `trust` (64), `git` (63), `blake3` (0), `chunk` (7), `dedup` (1), `deduplication` (7)
- `compression` (9), `index` (32), `narinfo` (8), `nix-store` (74), `closure` (39)
- `multi-user` (36), `permissions` (25), `remote store` (21), `unprivileged` (14)

**Detailed reads** (body plus key comments), NixOS/nix:

- *Dedup and storage:* #859, #1006, #1272, #1355, #1522, #1644, #4917, #6033, #7273, #8400, #9450, #10742, #11999, #12355, #14599, #15204, #15410, #15590, #16458, #16468
- *GC:* #564, #1810, #1970, #2553, #5508, #6141, #7138, #7572, #9581, #11812, #14725, #15143, #15469, #15829
- *DB and locking:* #1218, #3091, #4533, #6656, #6666, #10135, #11457, #11719, #13515, #13917, #15967, #15987, #16967
- *Substitution:* #649, #2715, #2794, #4028, #4464, #5118, #7221, #11898, #13084, #13339, #14313, #14451, #14837, #14877, #15419, #16175, #16698, #16961
- *Copy:* #1681, #2559, #3017, #7287, #8794, #11083, #13333, #14615, #15452
- *Daemon and protocol:* #4655, #4665, #5056, #6309, #8602, #8939, #9584, #10119, #10964, #11140, #11667, #13768, #13798, #14612, #15542, #15546, #15857, #16659, #16666, #16751, #16995
- *Store kinds:* #2764, #5025, #7912, #8397, #8919, #9549, #9551, #9552, #11234, #15462, #15533, #16727
- *Integrity:* #8113, #8656, #9285, #9321, #10667, #11148, #11919, #13384, #13833
- *Trust:* #1705, #4528, #5208, #8248, #9644, #10140, #11223, #11393, #16478, #16518
- *Observability:* #1829, #3200, #13461, #14486, #15603, #15873, #15979
- *Other:* #3727, #5380, #6530, #8, #9684, #10683, #11098, #13969, #15555, #15638, #15957, #16773, #16895

**Detailed reads, NixOS/rfcs:** 68, 122, 143, 149, 152, 195, 196, 203.

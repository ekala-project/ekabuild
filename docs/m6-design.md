# M6 design: peers and lease

*Proposed 2026-12-25. Inputs: `research/README.md` (Decisions 6–9, 19, 22–24, 26, 30, 33), `research/architecture-roadmap.md` (M6 row), `research/orchestrator.md` (cited as **OR §n**: §1.6 `lease`, §3 affinity, §4.2–4.3 the peer protocol, §5 failures, §7 decisions), `research/prior-art.md`, `research/cas/casita.md`, `research/rust-stack.md`, `docs/m4-design.md`, `docs/m5-design.md` (cited as **M5 §n**), `docs/concerns.md` (141–161), the code in `crates/ekabuild-peer/src/remote`, `crates/ekabuild-wire/src/cas.rs`, `crates/ekabuild-sched/src/place`, `crates/ekacas/src/delta.rs`, and ekapkgs-cli `crates/ekapkgs/src/commands/lease/*`. Design only; nothing is implemented. Items for the user are marked **DECISION NEEDED** and collected in §11.*

## 0. Summary

- **Adds:** ekabuildd↔ekabuildd peers over iroh (QUIC), carrying the *same* worker protocol and `ekabuild-cas-1` ops as M5's ssh transport, plus a small `ekabuild-peer-1` feature: hello, push inventories, direct peer-to-peer fetches, streamed and resumable packs, chunk samples, on-demand deltas.
- **`lease`** becomes an executor type (Decision 9): a ticket names a lender's endpoint; the lender runs ekabuildd, and borrowers are never trusted users there.
- **Intermediates move peer to peer** under a grant signed by the orchestrator, which also countersigns the path infos, so Decision 33's import rule holds without the bytes passing home.
- **Not in M6:** reservations, late binding and fair share across orchestrators, hedging (M7); `bao-tree` (§6, D2); casita slicing (§7, D3).

## 1. Scope, split and exit

### 1.1 Split

| Part | Content | Exit (roadmap) |
|---|---|---|
| **M6a** trusted mesh | iroh transport, peer sessions and roles, push inventories, streamed resumable CAS ops, direct peer-to-peer intermediates | "Peer-to-peer intermediates never touch home; resumable large transfers"; peer difftest; fault injection on peer loss |
| **M6b** lease | tickets, lease executor, lender limits and visibility, `ekalease1` interop | lease VM test; the §8 abuse tests |
| **M6c** chunk affinity and deltas | chunk samples in inventories and the cost model; on-demand `delta.v1` between peers, behind an experiment (D3) | E4 and E5 below |

M6a stands alone. M6b needs M6a's session roles. M6c needs M6a's push inventories. M6b and M6c can run in parallel.

### 1.2 Exit criteria

**DECISION NEEDED (D1): M6 exit targets.** Proposal, on the M5 benchmark fleet (M5 §8.3: 3 VMs, shaped links) with all three machines running ekabuildd peers:

| # | Criterion | How measured | Target |
|---|---|---|---|
| E1 | Intermediates never touch home | W1 (M5 pipeline) with home at `max-jobs = 0` and stages forced onto alternating peers; nftables counters per link pair | intermediate bytes on home's links = **0**; relay fallbacks = 0; home link carries only requested outputs, logs and control (≤ 1% of intermediate bytes) |
| E2 | Resumable large transfers | a 2 GiB closure staged peer to peer, cut 3× (30 s `DROP`, receiver `kill -9` and restart, sender restart) | completes; re-sent bytes ≤ cuts × one commit window (64 MiB); never restarts from zero |
| E3 | Peer loss | `vm-peer-faults` (§9.3) | every build completes or fails with the expected status; no partial path valid anywhere; no client-visible `Lost` |
| E4 | Chunk affinity (M6c) | W5 (§9.4): after a channel bump, 50 short jobs over the new closure, peer A holding the old generation | ≥ 2× fewer bytes staged than M5 placement, wall clock not worse |
| E5 | Peer deltas (M6c, if D3 = a) | the weekly bump's rebuild subset staged peer to peer | within 1.5× of M4b's published-delta bytes, sender CPU ≤ 2× the transfer's wall time on 2 cores |
| — | No regression | M5's W1–W4 over ssh; `remote/imports` counter | unchanged; **0** unchecked imports |

Options: (a) the table; (b) E1–E3 only (the roadmap's literal exit), with E4/E5 reported but not gating; (c) (a) without E5. **Recommendation: (a).** E4 and E5 are what make M6c worth its code; if their experiments fail, the parts are dropped, not shipped unmeasured.

## 2. The peer protocol

### 2.1 One protocol, three transports (Decision 6)

The protocol is the **worker protocol** with feature-negotiated private ops, over any byte stream. M5 already runs it over ssh `--stdio` and unix sockets, with a client generic over `AsyncRead + AsyncWrite` (`ekabuild-wire::client`) and pooled `RemoteConn`s (`ekabuild-peer/src/remote/pool.rs`). M6 adds iroh as a third transport; it does not add a second protocol.

| Transport | When | What it adds |
|---|---|---|
| ssh `--stdio` (M5) | stock remotes; ekabuildd remotes reachable by ssh | nothing new; gains M6's streamed CAS ops |
| unix (M5) | local | — |
| **iroh** (M6) | ekabuildd peers, leases | node-key identity, one QUIC connection with many streams, NAT traversal, connection migration, direct dialling between peers without ssh accounts |

**Why iroh, not ssh alone.** Peer-to-peer fetches need B to dial A. With ssh, every builder would need an account and key on every other builder, and the daemon user's ssh setup is already a migration trap (M5 risks). With iroh, a peer is a public key plus address hints, and the orchestrator can authorise one fetch (§4.2). Leases need NAT traversal, which ssh lacks. **Why iroh, not bare quinn:** quinn would give QUIC but not node-key dialling, hole punching or relays, which we would rebuild; ekapkgs `lease` already runs on iroh 1.5.

**Dependency** (Appendix A): `iroh = { version = "=1.5.0", default-features = false, features = ["tls-ring"] }`, the version ekapkgs-cli pins. It resolves and builds offline. No n0 DNS discovery (`presets::Minimal`, as ekapkgs). `portmapper` and metrics are off.

### 2.2 Connections and streams

- **ALPN** `ekabuild/peer/1`. Either side may dial; once connected, either side opens streams. A builder behind NAT without a relay lists its orchestrator in `peer-connect` and dials out (the Hydra model, OR §4.3).
- **Each bidirectional stream is one worker-protocol session**: handshake (1.38, features `ekabuild-cas-1` and `ekabuild-peer-1`), then ops. M5's pool roles map one to one onto streams: one *control* stream, up to `maxJobs` *job* streams, `remote-transfer-connections` *transfer* streams. Opening a stream costs no round trip; the per-session handshake costs one.
- **The acceptor lives in ekabuildd**, beside the unix acceptor, and hands each stream to the existing session code with a `Peer` identity (§8.2) instead of `SO_PEERCRED`. This removes the M5 single-session limit of `ekabuildd --stdio` on a peer (concerns 146, 151).
- **Unidirectional streams** from the server carry pushed inventory deltas (§4.3).
- **Liveness:** QUIC keepalive 5 s, idle timeout 30 s (M5 used ssh `ServerAliveInterval=15 × 3`). Connection migration and relay↔direct path changes are invisible to sessions.

### 2.3 `ekabuild-peer-1` ops

Private range `0x6b10+`, after `ekabuild-cas-1`'s `0x6b00`–`0x6b05`, framed exactly as concern 154 describes. Offered only on iroh sessions and to ekabuildd ssh remotes.

| Op | Request | Response | Section |
|---|---|---|---|
| `PeerHello` | node info: version, systems, `extra-platforms`, features (supported, mandatory), cores, memory, chunker params, sample divisor `k`, store dir, signing key **names**, trusted key names | the same from the other side | §2.4 |
| `Ping` | — | slots free/total, running, queued, PSI cpu/mem/io, free disk (store, build), transfers in flight | feeds `W` |
| `InventoryWatch` | epoch, seq, `samples: bool` | opens a uni-stream of deltas | §4.3, §5 |
| `PeerFetch` | grant, source endpoint, paths with countersigned infos | progress frames, then per-path result | §4.2 |
| `CasPushStream` / `CasFetchStream` | streamed variants of `CasPushPack` / `CasFetch` | commit acks / records as read | §6 |
| `CasDeltas` | (base, target) blob digest pairs | a delta record or "none" per pair | §7 (M6c) |
| `LeaseRedeem` | lease secret | status, expiry, limits | §3 |

`Reserve`/`Granted` (OR §4.2) stay in M7. Builder-side admission keeps M5's policy: local clients first, FIFO across orchestrators, `remote-orchestrator-max-slots`.

### 2.4 Identity: node keys, separate from signing keys

- Every ekabuildd with peering enabled has an ed25519 **node key** at `<state>/peer/node.key` (0600), created on first start; `ekabuild peer id` prints the node id.
- **Outputs are still signed with Nix signing keys** (`secret-key-files`), as in M5, so signatures stay meaningful to stock Nix, caches and `nix store verify`.
- The two are separate: a leaked transport key does not forge outputs, and either key rotates alone. Deriving one from the other was considered and rejected: it couples rotation and reuses one key in two protocols.
- `PeerHello` key names are informational. The import rule uses only daemon-side configuration (`builder-keys`, `trusted-public-keys`; Decision 33), never keys a peer claims.

### 2.5 Discovery and configuration

No mDNS and no automatic trust (OR §4.3). Three sources:
1. **Machines lines with a new scheme** in ekabuild's own machines file (`services.ekabuild.machines`, never `/etc/nix/machines`, which C++ Nix also reads): `ekabuild://<node-id>?addr=10.0.0.2:7461,[fd00::2]:7461&relay=<url> x86_64-linux - 8 2 kvm,big-parallel -`. The other columns keep upstream meaning (M5 §1.1); the host-key column is unused because the node id is the key.
2. **Lease tickets** (§3).
3. **Inbound authorisation:** `peer-allow = <node-id>=<roles> …` with roles `build` (may run builds here), `serve` (may read paths and objects here) and `orchestrate` (grants it signs are honoured here, §4.2).

| Setting | Default | Meaning |
|---|---|---|
| `peer-listen` | empty (peering off) | UDP bind address, e.g. `[::]:7461` |
| `peer-relays` | `none` | `none`, `default` (n0's public relays) or URLs; per-peer `relay=` overrides it |
| `peer-allow` | empty | inbound roles per node id |
| `peer-connect` | empty | node ids to dial and keep connected (NAT'd builders) |
| `peer-pending-quota`, `peer-max-streams`, `peer-bandwidth` | 8 GiB, 64, unlimited | per-peer limits (§8.3) |
| `peer-handshake-rate`, `peer-handshake-burst` | 60/min, 30 | inbound handshakes per source IP (IPv6 /64; relayed: node id), §8.3, concern 270 |

The daemon contacts no third party unless relays are configured. `ekabuild lease grant` defaults to n0's relays as ekapkgs does, because a lease crosses NATs; the ticket carries the relay URL.

## 3. The `lease` executor (M6b)

### 3.1 What a lease is

A **time-boxed, capacity-bounded grant** of build slots by a lender ekabuildd to one borrower node, created interactively and redeemed once. It is the ad-hoc edge of the mesh (OR §7.1): no prior configuration on either side.

- **Grant** (lender, trusted user): `ekabuild lease grant --for 4h --jobs 4 [--systems …] [--features …] [--disk 20G] [--relay default|none|URL]`. ekabuildd stores `(lease_id, BLAKE3(secret), expiry, limits, redeemed_by = NULL)` in its DB and prints an `ekalease2…` ticket: base64url of a versioned binary record with the lender's `EndpointAddr`, a 32-byte secret, expiry, systems, features, jobs, and optionally the lender's signing public key.
- **Redeem** (borrower, trusted user): `ekabuild lease add <ticket> [--trust verified|untrusted|trusted]`. The daemon dials and sends `LeaseRedeem`. The lender compares in constant time, binds the borrower's node id (single redemption; only that node may reconnect), and grants role `build` plus a lease-scoped `serve` (§3.3). The borrower adds executor `lease:<id>` to its `ExecutorSet`, persisted in its DB until expiry.
- **Manage:** `ekabuild lease list` (both sides: expiry, usage) and `ekabuild lease revoke <id>`.

### 3.2 Joining and leaving

- **Join:** on redemption; inventories start empty and fill through `InventoryWatch`.
- **Expiry drain:** a job is eligible on a lease only if `1.5 × est(j) < remaining`. At `expiry − 5 min` the lender sends `LeaseEnding`; the borrower places nothing new and pulls home any outputs with demand.
- **End:** at expiry, revocation or lender shutdown, running jobs become `Lost(Running)` and are re-placed (M5 §6). The lender keeps the lease's pins for `remote-pin-lease` (15 min) so copy-back can finish, then drops them; its GC reclaims the rest.
- **Leaving early:** `ekabuild lease revoke` on either side; the borrower's executor is retired like a removed machine (concern 149 (a)).

### 3.3 Limits, accounting and visibility (lender side)

- **No billing.** Per-lease counters only: CPU seconds (from the per-build cgroups, concern 97), bytes in and out, builds, peak disk. Shown by `lease list` on both sides.
- **Limits:** `--jobs` slots (inside Decision 22's daemon-wide pool, so lending never oversubscribes the lender), cores per job, `build-memory-max` per build, `max-build-log-size`, lender maxima for `timeout`/`max-silent-time`, and a **disk quota** covering pending objects plus paths adopted or built for the lease. Exceeding the quota refuses further pushes and adopts; it never evicts the lender's own data.
- **Visibility:** a borrower reads only its **lease set**: paths it uploaded or built under the lease, and their closures. `CasManifests`, `CasFetch*` and `NarFromPath` are filtered to it, and object keys are checked against the lease set's manifests, since small chunks are guessable (OR §4.3, serving trust). `QueryValidPaths` answers truthfully for paths outside the set (upstream behaviour; needed for staging) but their contents are not served.

### 3.4 Trust defaults

| Side | Default | Notes |
|---|---|---|
| Borrower's class for the lease | **`verified`** (Decision 7's own example) | `--trust untrusted` limits it to FODs; `--trust trusted` requires the lender's signing key (from the ticket or `--key`), pinned as that executor's `builder-keys` |
| Lender's view of the borrower | **never a trusted user** (OR §7.2) | inputs must be CA, signed by a key in the *lender's* `trusted-public-keys`, or substitutable by the lender (upstream untrusted rules, `nix:src/libstore/daemon.cc:547,990`); IA builds go through `.drv` upload and `BuildPathsWithResults` (`daemon.cc:686`) |
| Lender sandbox | required | peer jobs never use `sandbox-fallback`, `__noChroot` is refused, and FODs need `fod-network = pasta` (else refused) so a borrower cannot reach the lender's LAN (§8.4) |

Placement learns the lender's trusted key names from `PeerHello`. An input that is unsigned for the lender and not substitutable there makes the lease ineligible for that job, instead of failing at staging.

### 3.5 `ekalease1` interop

A borrower also accepts ekapkgs `ekalease1` tickets (ALPN `ekapkgs/lease/1`, OR §1.6). The lender then runs `nix daemon --stdio --force-untrusted`, so this is M5's `WorkerExecutor` over an iroh stream with the untrusted-remote path. Imports follow Decision 33: the lender needs `secret-key-files`, or the borrower opts that executor out (`trusted-unsigned`, warned per import). This costs about 150 lines on top of WP1 and lets existing ekapkgs lenders join. Whether ekapkgs-cli's `grant` later moves onto ekabuildd is left to ekapkgs-cli.

## 4. Peer-to-peer intermediates (M6a)

### 4.1 Staging sources

`StageSource` (`ekabuild-sched/src/place/plan.rs`) gains `Peer(ExecutorId)`: the target fetches the path *directly* from another peer. Placement chooses, per missing path:

| Source | When | Path of the bytes |
|---|---|---|
| `SelfSubstitute` | as M5 | cache → e |
| `Home` | valid at home | home → e |
| **`Peer(e')`** | e' and e both iroh peers, e' holds it, e' serves e under a grant | **e' → e** |
| `Relay(e')` | e' or e is a stock or ssh remote | e' → home memory → e (M5, concern 157) |

`S(j, e)` charges each source at its own link EWMA (`bw(e'→e)`, learned per pair from `PeerFetch` reports). Home's uplink no longer bounds peer-to-peer work.

### 4.2 Grants and countersigned path infos

1. **Home checks the output first.** Before an intermediate on e' may feed a consumer elsewhere, home applies its import rule (M5 §5.2, Decision 33) to e''s path info: signature by a key in e''s `builder-keys` (else `trusted-public-keys`), CA verification, or `verified` agreement. Home does this **without the bytes**: narHash binds the content.
2. **Home countersigns** the `1;` fingerprint (path, narHash, narSize, refs) with its upload key (`remote-upload-secret-key-file`, M5 §4.1), which the fleet's peers trust. The rule "a peer imports only paths signed by a key it trusts" thus holds on e without e trusting e''s key. A peer that also trusts e''s key directly accepts the original signature too.
3. **Home sends e `PeerFetch{grant, e' endpoint, paths + infos}`.** The grant is `{issuer = home node, subject = e, source = e', path hash parts, expiry ≤ 1 h, nonce}`, signed with home's node key.
4. **e dials e'** (or reuses a connection) and presents the grant. e' honours it only if home has role `orchestrate` at e' *and* the paths are readable by home there (the whole store for fleet peers; the lease set for leases). e then runs `CasManifests` → local diff → `CasFetchStream` → `CasAdoptPaths` locally, references first. Adoption re-renders the tree and checks narHash (M5 §2.4), then the signature rule.
5. **e reports** bytes, time and the result to home; home marks the paths present on e in the inventory (optimistic update, OR §3.3).

**Fallbacks.** If e cannot reach e' (no route, grant refused), home falls back to `Relay(e')` and increments `remote/relay-fallbacks`; E1 requires 0. A NAR-only source (no manifest) is relayed as NARs, as in M5.

**`verified` executors.** Their outputs stay quarantined until agreement (M5 §5.1); quarantined outputs are never granted onward.

### 4.3 Inventories, generalised

- **Push for peers.** `InventoryWatch` replaces M5's `InventorySince` polling for iroh peers: a snapshot (or a delta since `(epoch, seq)`) then a stream of `{seq, +paths, −paths, +samples, −samples}` driven by the inventory journal (concern 155). The peer's GC emits `−paths` **before** deleting (OR §3.3). A seq gap or new epoch resnapshots.
- **ssh ekabuildd remotes keep polling**, and stock remotes keep probing (M5 §3.1).
- **Holders** (`place::Holders`) already map path → executors; peer entries now count as first-class sources, not only relay sources.
- **Cost:** one subscription per (orchestrator, peer), O(N) per orchestrator. A mesh of M orchestrators costs M·N streams, about 2 MB per snapshot (OR §3.2); acceptable at tens of machines. Gossip is not needed.
- **Pins** follow M5 §4.3: an output with outstanding demand anywhere stays pinned on its holder under the session lease. A `PeerFetch` target pins on adopt.

## 5. Chunk-level affinity (M6c)

M5 approximates staging bytes for ekabuildd remotes as `narSize × (1 − ρ(e))`, with `ρ` an EWMA of past dedup (`cost.rs`, `ExecStats::dedup`). After a channel bump path overlap is ~0, and ρ cannot tell which peer holds yesterday's chunks (OR §3.1). M6c replaces ρ with a sample estimate (OR §3.2).

- **Sample rule:** a chunk object (kind 1, which includes single-chunk files) is sampled iff `u64::from_le_bytes(digest[0..8]) < 2⁶⁴ / k`, with **k = 64** fixed in `PeerHello`. BLAKE3 is uniform, so every party samples the same ids (Decision 19's plain BLAKE3 makes this free).
- **Store side:** a table `sampled(key, raw_size, stored_size)` plus `path_samples(path, key)`, kept by ingest, adoption, GC and compaction (about 1/64 of objects: ~80k rows and ~3 MB per 5 M objects). Samples ride on `InventoryWatch` (`±samples`, and with `+paths` their per-path sample keys).
- **Estimate** for job j on e: for each missing input p (path level, as M5), take p's sampled keys `K_p` (from home's table if home holds p, else from the holder's pushed per-path samples), and
  `est_missing_bytes(j, e) = k · Σ_p Σ_{c ∈ K_p, c ∉ sample(e)} stored_size(c)`.
  `cas-only` paths on e count as present at `materialise_bw` (OR §3.3).
- **Small closures:** with fewer than 32 sampled keys in the needed set, the error (∝ 1/√n) is too large; placement uses ρ(e) as today.
- **Integration:** `CostInput` gains `missing_cas_bytes: Option<f64>`; when set, `S` uses it with `dedup = 0`. Estimates are cached per (path, executor, inventory seq). The decision log adds `est=sample|rho`.
- **Not modelled:** delta savings (§7). They are measured (E5) and left to calibration (`bw` absorbs them) until data says otherwise.

## 6. Verified, resumable streaming

### 6.1 What needs resuming

Every ekacas object is verified on arrival: chunks are at most 64 KiB (FastCDC 4/16/64 KiB) and BLAKE3-addressed, blob indexes and directories are BLAKE3-addressed, and `CasAdoptPaths` re-renders narHash before anything is valid. What M5 lacks is **streaming**: `CasPushPack` and `CasFetch` bodies are held in memory (up to `MAX_REQUEST` 256 MiB and `MAX_RESPONSE` 1 GiB; concern 154 (a)), so a lost connection loses the whole body.

### 6.2 Design

- `CasPushStream` and `CasFetchStream` send pack records as they are read. The receiver verifies each record and ingests it as a pending object of the session's CAS lease, and **commits every 64 MiB or 2 s**, acking the commit. Pending objects survive a lost session under `remote-pin-lease`.
- **Resume = re-run `CasMissing`.** Objects are idempotent and content-addressed, so a retry sends only what is missing, losing at most one uncommitted window (E2). No offsets, tokens or transfer state are kept.
- **Durable windows and acks (concern 167 (a), (b); concern 320).** Every window is committed durably (pack fdatasync, then the index rows in a `synchronous=FULL` commit), so a power loss keeps every committed window. Under the worker feature `ekabuild-cas-stream-ack-1` (on top of `ekabuild-cas-stream-1`; no new opcode, no body change), the `CasPushStream` receiver sends after each durable window a `STDERR_RESULT` with activity `0`, type `0x6b06` and two `Int` fields: the stream's records covered so far and how many of them were rejected (cumulative). The sender drops acknowledged keys for good: a resumed attempt starts after the last ack, neither asking `CasMissing` about them nor sending them again; a window with rejections goes back through `CasMissing`. A peer without the feature sends and expects no acks and resumes by `CasMissing` alone. `CasFetchStream` needs none: its receiver is the asker, which commits durably and resumes from its own store.
- **The largest single objects** are a big file's blob index (about 10 MB for 4 GiB at 16 KiB chunks), a huge directory, and a `delta.v1` (≤ 64 MiB, `MAX_DELTA_LEN`). They are verified whole and re-sent whole after a loss, which is bounded.
- These streamed ops also serve ssh ekabuildd remotes, so M5's transfers gain resumption.
- NAR transfers to stock remotes stay non-resumable (upstream framing); `AddMultipleToStore` keeps per-path commits (M5 §6).

### 6.3 Bao (D2)

The roadmap lists "bao streaming". Bao verifies byte ranges of one large BLAKE3 object against its root, which matters when the transfer unit is a whole multi-GB blob (casita, iroh-blobs). In ekacas the unit is already a ≤ 64 KiB chunk named by its own BLAKE3, so a bao outboard would verify what the chunk digests already verify. `bao-tree` is also not in the offline cache (Appendix A).

**DECISION NEEDED (D2).**
- (a) **No bao in M6.** Resumable verified streaming is chunk-granular (§6.2). If a verified range read of one large blob is ever needed (iroh-blobs or casita interop), implement it with `blake3::hazmat` (`merge_subtrees_*`, in the cached blake3 1.8.9) without a new dependency.
- (b) Fetch `bao-tree` 0.17 (network) and keep outboards for blobs > 1 MiB, for interop with iroh-blobs and casita verified reads.

**Recommendation: (a).** It meets "resumable large transfers" with less code and no outboard storage. Interop is speculative; Decision 5 says no casita engagement.

## 7. Byte-level deltas between peers (M6c)

**Where we are.** M4b's published `delta.v1` (`zstd --patch-from`, level 19) made the weekly bump **7.36×** (244 vs 1797 MiB). The rebuilds collapsed to tiny patches; what remains is mostly version changes, files without a base, and manifests (9%). casita's slicing (sampled 1 KiB CDC copy/literal tokens, computed by a sender that holds the base) reported 40–3000× on hash-only rebuilds and 8× on a rebuilt closure, but against 256 KiB chunks and without zstd deltas. Against M4b, its marginal gain on hash-only rebuilds is small: both reduce a 24-byte difference to a few hundred bytes.

**What peers add.** Between peers the sender holds both base and target, so deltas can be **computed on demand**, which static caches cannot do (M4 D13 (c)). That applies to intermediates and peer-held closures, which M4b never sees.

**DECISION NEEDED (D3): the peer delta codec.**
- (a) **On-demand `delta.v1`, no casita slicing.** The receiver picks bases exactly as M4b's push does (the same file of the same-name path it holds) and asks `CasDeltas{(base, target)}`. If the sender holds the base, it computes `--patch-from` at `peer-delta-level` (default 9, long mode, window ≤ 2³¹), caches the result in an LRU, and returns it. The receiver applies and verifies it with the existing `ekacas::delta` (BLAKE3 equals target, else chunks). Only for targets with ≥ 256 KiB and ≥ 50% of chunk bytes missing; sender concurrency capped at 2. Same format, same verifier, no new code on the receiving side. Gated by an experiment: the weekly rebuild subset between two peers at levels 3, 9 and 19 (bytes, sender CPU); go if E5 holds at some level.
- (b) casita-style slicing as a second codec under `CasFetchStream`: cheaper sender CPU, a new format and verifier.
- (c) Neither: peers use chunks plus any published deltas only.

**Recommendation: (a).** M4b showed the codec reaches the target; the open question is CPU at lower levels, which the experiment answers.

**Experiment (WP8, 2026-12-26; `research/experiments/dedup-results.md`, "M6 peer deltas"): go, with two changes.** The weekly rebuild subset moves as 118 MiB instead of 548 MiB of chunks at zstd **3** (1.18× of M4b's published deltas; 9.5 CPU-seconds, so E5's CPU bound holds on links up to ~200 Mbit/s). Level 9 misses the CPU bound above 37 Mbit/s for 8% fewer bytes, so `peer-delta-level` defaults to 3. Eligibility is targets ≥ 2 KiB (as M4b's publisher): "≥ 256 KiB and ≥ 50% missing" sends 204 MiB and fails E5. The asker's budget is half the raw bytes of the target's missing chunks. Slicing (b) is reconsidered only if (a) misses its CPU bound. This retires Decision 30's "casita slicing stays M6".

## 8. Security

### 8.1 Authentication

- QUIC with TLS 1.3 and raw ed25519 public keys (iroh): the dialled node id *is* the authenticated key. Relays forward ciphertext only; they see node ids, timing and volume.
- **Unknown node ids are rejected at accept**, before any stream is read: an inbound connection needs a `peer-allow` entry, a configured machine, a live lease binding, or a valid pending lease redemption (one `LeaseRedeem` stream, then close on failure).
- Grants (§4.2) are signed with node keys and carry an expiry (with 5 min skew tolerance) and a nonce; e' rejects reused nonces within the expiry window.

### 8.2 Authorisation: peers are never trusted users

A `Peer{node, roles, lease}` session is **not** a trusted user on the receiving daemon (OR §7.2 for leases; extended to the whole fleet so one rule covers everything). Concretely:
- restricted settings in `SetOptions` are ignored, as for untrusted clients (`daemon.cc:298-308`);
- imports (`AddToStore*`, `CasAdoptPaths`) need CA or a signature by a key in the receiver's `trusted-public-keys`; fleets put home's upload key there (M5 §4.1);
- `BuildDerivation` only for CA derivations; IA builds go through the uploaded `.drv` (`daemon.cc:686`);
- `ekabuild-cas-1` ops, trusted-only in M5 (concern 154), are opened to `Peer` sessions with role checks: `CasMissing`/`CasPush*` within `peer-pending-quota`; `CasManifests`/`CasFetch*`/`InventoryWatch` need `serve` (lease-scoped for leases); `PeerFetch` must come from an `orchestrate` peer.

Fleet ssh remotes keep M5 behaviour (trust is whatever the remote daemon grants the ssh user).

### 8.3 Resource limits and abuse

| Threat | Limit |
|---|---|
| Stream or connection floods | `peer-max-streams` per connection (iroh `max_concurrent_bidi_streams`); handshakes rate-limited per source IP; lease redemption attempts limited to 5 per ticket |
| Disk exhaustion by pushes | `peer-pending-quota`; pending objects expire with the session lease; lease disk quota (§3.3) |
| Memory | streamed bodies (§6.2); `delta.v1` bounds (`MAX_DELTA_BLOB` 512 MiB); `CasDeltas` sender capped at 2 concurrent |
| CPU | slots inside Decision 22's pool; `remote-orchestrator-max-slots`; cgroup per build; lender caps on `timeout`/`max-silent-time` |
| Bandwidth | `peer-bandwidth` token bucket per peer, plus M5's `remote-upload-bandwidth` |
| Lying peers | everything is verified: chunk BLAKE3, narHash re-render, signature rules, delta target digest. A lying inventory only costs time, since staging re-checks exactly. Three verification failures in a session quarantine the peer (M5 `remote-quarantine`) |
| Ticket theft | 256-bit secret, stored hashed, constant-time compare, single redemption bound to a node id, expiry, revocation; a stolen-and-redeemed ticket shows "already redeemed" to the real borrower, who revokes it |

### 8.4 Lender exposure

- **Network:** iroh's hole punching reveals each side's IP addresses to the other. That is documented for leases; `--relay` with `peer-relays` only hides it from third parties, not from the peer.
- **FODs from strangers** would get the host network with `fod-network = host` (Decision 27's M3b default) and could reach the lender's LAN. Peer jobs therefore require `pasta`, or are refused.
- **Sandbox:** peer jobs never run with `sandbox-fallback` or `__noChroot`. Decision 26's single build uid means a lender's concurrent builds share a uid; leases are therefore documented as "for machines whose builds you would run anyway" until per-build subuids land.

## 9. Tests

### 9.1 Unit and property tests

- ticket and grant codecs, signatures, expiry and nonce reuse;
- the sample estimator: property test that it is unbiased on random closures, and that it falls back below 32 samples;
- streamed CAS ops: cut a transfer at random byte offsets; the final stores are identical and re-sent bytes ≤ one window;
- the authorisation matrix (role × op × lease set × signature);
- lease drain arithmetic and quota accounting.

### 9.2 Integration (`ekabuild-peer/tests/peer.rs`)

Three ekabuildd instances on temporary chroot stores (as concern 148), iroh on loopback with relays off (direct addresses work offline): direct `PeerFetch`, grant refusal falling back to relay, lease redeem/expiry/revoke, `ekalease1` against a C++ `nix daemon --stdio --force-untrusted` behind a test iroh splice, and a peer killed mid-stream.

### 9.3 Peer difftest and VM tests (KVM)

- **Peer difftest** (`ekabuild-difftest`, gate): the probe set and the nixpkgs sample (concern 99) built (a) by the C++ daemon locally and (b) by an ekabuildd home with `max-jobs = 0` and two peers. Compare output narHashes, `BuildResult` statuses, `nix log` and path-info (signatures normalised). Also assert per-link byte counters: intermediates never on home's link.
- **`vm-peers`:** 3 nodes, peers over iroh with direct addresses; W1 with E1's counters; `keep-intermediates = all` brings intermediates home in the background.
- **`vm-peer-faults`** (E3), each case at random points of staging, build, peer-to-peer fetch and copy-back: `iptables DROP` for 30 s; `kill -9` of the source, target or home daemon; a UDP port change (migration); lease expiry mid-build; a peer GC between grant and fetch; a lying peer (corrupted chunk, wrong narHash, unsigned output).
- **`vm-lease`:** grant on one node, redeem on another, run W3, revoke mid-run; the lender's FOD-network and quota refusals.
- **Relay path:** needs a relay server. `iroh-relay`'s `server` feature does not resolve offline (Appendix A); see D4.

### 9.4 Benchmarks (`conformance/bench/peers/`)

W1–W4 as M5 (no regression), plus **W5 "bump"**: the M4 channel fixture's R-7d closure realised on peer A only, then 50 short (`sleep 5`) jobs over R0's closure; M5 placement (ρ) against M6c placement (samples), bytes and wall clock (E4). The M6c delta experiment (D3) lives in `research/experiments/delta-measure/` beside M4b's. Results go to `docs/m6-results.md`.

## 10. Work packages and risks

| WP | Part | Content | Files | Depends on |
|---|---|---|---|---|
| 1 | a | iroh dependency, node key, endpoint, acceptor, `IrohConnector` for the M5 pool, `ekabuild://` machines scheme, settings | `Cargo.toml`, `ekabuild-peer/src/iroh/{endpoint,accept,connect}.rs`, `ekabuildd/src/mesh.rs` (new; `peer.rs` is `SO_PEERCRED`), `ekabuild-config/src/{machines,settings}.rs` | — |
| 2 | a | `Peer` session identity, roles, the §8.2 authorisation, quotas | `ekabuildd/src/{session,cas_ops,server}.rs`, `ekabuild-config` | 1 |
| 3 | a | Streamed `CasPushStream`/`CasFetchStream`, commit windows, resume by `CasMissing` (also for ssh) | `ekabuild-wire/src/{cas.rs,client/cas.rs}`, `ekabuildd/src/cas_ops.rs`, `ekabuild-peer/src/remote/cas.rs` | — |
| 4 | a | `PeerHello`, `Ping`, `InventoryWatch` (push), peer executor | `ekabuild-wire/src/cas.rs` (`ekabuild-peer-1`), `ekabuild-store/src/inventory.rs`, `ekabuild-peer/src/remote/{mod,pool}.rs` | 1, 2 |
| 5 | a | `StageSource::Peer`, grants, countersigning, `PeerFetch`, relay fallback, per-pair EWMAs, counters | `ekabuild-sched/src/place/{plan,cost,inventory}.rs`, `ekabuild-peer/src/remote/{stage,grant}.rs`, `ekabuildd/src/remote_import.rs` | 3, 4 |
| 6 | b | Lease: tickets, DB tables, `ekabuild lease`, lease executor, drain, lender limits and lease sets, `ekalease1` | `ekabuild-peer/src/lease/*`, `ekabuildd/src/lease.rs`, `ekabuild-store` (migration), `ekabuild-cli/src/lease.rs` | 2, 4 |
| 7 | c | Chunk samples: tables, maintenance, `±samples`, estimator, `CostInput.missing_cas_bytes` | `ekabuild-store/src/samples.rs`, `ekabuild-sched/src/place/{cost,inventory}.rs` | 4 |
| 8 | c | Delta experiment, then `CasDeltas` (D3) | `research/experiments/delta-measure/`, `ekabuildd/src/cas_ops.rs`, `ekabuild-peer/src/remote/cas.rs` | 3 |
| 9 | all | Integration tests, peer difftest, VM tests, W5 benchmark, `docs/m6-results.md`; NixOS module options | `ekabuild-peer/tests/peer.rs`, `ekabuild-difftest`, `nix/tests/{peers,peer-faults,lease}.nix`, `conformance/bench/peers/`, `nix/module.nix` | 5 (6, 7, 8 for their parts) |

**Order.** 1 and 3 in parallel; then 2 and 4; then 5, and the M6a parts of 9 (gate E1–E3). Then 6 (M6b) in parallel with 7 and 8 (M6c).

**Risks:**
- **Dependency weight.** iroh adds about 180 crates (Cargo.lock 285 → 462) and some duplicates (Appendix A). It is confined to `ekabuild-peer` and ekabuildd; build time is watched.
- **iroh version.** 1.5.0 is what is cached and what ekapkgs-cli pins; 1.7 is current. Upgrading needs a network fetch, later and with ekapkgs-cli.
- **UDP-hostile networks.** QUIC can be blocked. Relays cover NAT; where UDP is blocked entirely, the same peer can be configured as an `ssh-ng://` ekabuildd machine and gets everything except direct peer-to-peer fetches.
- **Making peers non-trusted** (§8.2) changes M5's assumption that ekabuildd remotes see a trusted orchestrator: fleets must put home's upload key in `trusted-public-keys`. The module sets this up when `services.ekabuild.peers` is used.
- **Lender safety** rests on the M3b sandbox, `pasta` and cgroups; the single build uid (Decision 26) is the weakest point for leases.
- **Sample estimates** are noisy for small closures (fallback to ρ) and blind to deltas; E4 measures whether it matters.
- **On-demand delta CPU** (concern 159: libxul took 10 min at level 19); the experiment and the concurrency cap bound it.
- **Relay untested offline** (D4).

## 11. Decisions needed

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | M6 exit targets (§1.2) | (a) E1–E5 table; (b) E1–E3 gate, E4/E5 reported; (c) (a) without E5 | **(a)** |
| D2 | Bao (§6.3) | (a) no bao; chunk-granular verified, resumable streaming, `blake3::hazmat` if ever needed; (b) fetch `bao-tree` 0.17 and keep outboards | **(a)** |
| D3 | Peer delta codec (§7) | (a) on-demand `delta.v1`, gated by an experiment, no casita slicing; (b) casita slicing as a second codec; (c) neither | **(a)**; retires "slicing stays M6" from Decision 30 |
| D4 | Relay testing (§9.3) | (a) direct-address tests only, relays untested; (b) one-time network fetch of the crates `iroh-relay`'s `server` feature needs (at least `reloadable-state`) for an in-VM relay; (c) test against n0's public relays (networked test) | **(b)**: leases depend on relays across NAT, and a self-hosted relay keeps the test offline afterwards |

Settled here without the user, following earlier decisions:
- iroh 1.5.0 over QUIC as the peer transport, with ssh kept (Decisions 6, 9); it resolves offline, so no fetch is needed.
- Node keys are separate from Nix signing keys; outputs stay signed with Nix keys (Decision 33).
- Peers are never trusted users on the receiving daemon (OR §7.2, extended to the fleet).
- Lease default class `verified` (Decision 7's example); borrowers' FODs need `pasta` on the lender.
- No billing; per-lease usage counters only.
- Push inventories for iroh peers; no gossip.
- `peer-relays = none` by default; `lease grant` defaults to n0's relays, as ekapkgs.

## Appendix A. Dependency findings (2026-12-25)

Offline cargo cache (`~/.cargo/registry/cache`):
- **Cached:** `iroh` 1.5.0 with `iroh-base`, `iroh-dns`, `iroh-relay` 1.5.0, `iroh-metrics` 1.0.3 (+ derive 1.0.1), `noq`/`noq-proto`/`noq-udp` 1.5.0 (iroh 1.x's own QUIC; **it does not use `quinn`**), `n0-error` 1.0.3, `n0-future` 0.3.2, `n0-watcher` 1.0.1, `netwatch`/`portmapper` 0.20.2; `quinn` 0.11.11 and 0.11.12, `quinn-proto` 0.11.15/17/18/19, `quinn-udp` 0.5.14–0.5.16; `rustls` 0.21.12 and 0.23.35–0.23.48; `rcgen` 0.13.2 and 0.14.12; `blake3` 1.8.7 and 1.8.9; `ed25519-dalek` 2.2.0 and 3.0.0.
- **Not cached:** `bao`, `abao`, `bao-tree`, `iroh-blobs`, `iroh-io`.

Resolution, with cargo/rustc 1.99.1 from the store:
- **iroh 1.5.0 resolves and builds offline.** A scratch crate locks 363 packages. Added to `ekabuild-peer` in a copy of this workspace, `cargo tree --offline` resolves (Cargo.lock 285 → 466 packages with default features, **462** with `default-features = false, features = ["tls-ring"]`), and `cargo check --offline -p ekabuild-peer` succeeds. iroh's MSRV is 1.88 and noq's 1.91, equal to the workspace's `rust-version`. New duplicates: `base64` 0.22/0.23, `getrandom` 0.2/0.4, `crypto-common`, `cpufeatures`, `lru`, `syn` 2/3, and `ed25519-dalek` 3 beside the workspace's 2.2. All licences are permissive (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, CDLA-Permissive-2.0 for `webpki-roots`; `r-efi` is MIT OR Apache-2.0 OR LGPL and is used under MIT).
- **quinn 0.11** with default features does **not** resolve offline (`fastbloom` is missing). With `default-features = false, features = ["runtime-tokio", "rustls-ring"]`, plus `rustls` 0.23 and `rcgen` 0.14, it resolves and checks. It is not needed if iroh is used.
- **`iroh-relay` with feature `server`** (a self-hosted or in-test relay) does **not** resolve offline: `reloadable-state` is missing (D4).
- **Environment:** CLAUDE.md's `gcc-wrapper-15.2.0` (`zk145…`) is gone from the store (concerns 140, 143); the check used `/nix/store/3d1c302vw7kc8a5vknhmn34c0pd7zm6m-gcc-wrapper-15.3.0/bin`.

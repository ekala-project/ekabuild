# Single-round-trip CAS sync between ekabuildd peers

*Proposal, 2026-12-30. **Implemented 2026-12-30** (§§1–4 and §8 step 1; §5 fast open and §8
steps 2–3 not done), on the project owner's explicit approval over Decision 39's freeze; see
[§11](#11-implementation-2026-12-30) for what was built, where the code diverges from this text,
and the decisions taken. It implements the "single-round-trip negotiation" of Decision 18 and
the optional server (c) of
[substitution-protocol.md §2.2, §4.8](../substitution-protocol.md#22-options), which
`docs/m4-design.md` scheduled for M6 as "server-side have-root pruning" and M6 did not build.*

## 0. Summary

Today a builder that pulls paths from a peer spends three sequential round trips negotiating
before the first chunk arrives (`CasManifests` → `CasDeltas` → `CasFetchStream`). A cold dial
adds two or three more. Staging from home spends one round trip (`CasMissing`) before the data
and one (`CasAdoptPaths`) after it. Every "have/want" exchange also carries the flat list of
every object key, 33 bytes each, which is about 4 MB for a 2 GiB closure.

This proposal adds two ops under a new feature, `ekabuild-cas-sync-1`:

- **`CasSync` (pull):** one request names the wanted paths and a few **have hints**: paths the
  receiver holds, with their `CASRoot`. The sender answers with one stream: manifests based on
  the hinted paths (the `ekm.v2` mechanism), byte deltas against them, then the remaining
  objects in reference order.
- **`CasStage` (push):** the sender already knows the receiver's paths from its inventory. It
  sends based manifests and objects in one stream, and the receiver's single answer is either
  "adopted" or the exact keys that were still missing.

The hints only decide **what is sent**, never **what is accepted**. The receiver diffs the
received trees against its own CAS exactly, as it does today (option (a)). Anything a wrong
hint left out is fetched by a repair request on a second stream, which overlaps the main
stream. Adoption still re-renders the narHash, and the signature and grant rules do not change.

| Flow | Negotiation round trips before data, today | Proposed |
|---|---|---|
| Peer fetch, warm connection | 3 (`CasManifests`, `CasDeltas`, `CasFetchStream`) | **1**, plus one overlapped repair when a hint was wrong |
| Peer fetch, cold dial | 3 + handshake, `PeerHello` (~5–6) | 1 + handshake (~3), or ~1 with §5's fast open |
| Staging from home | 1 (`CasMissing`) before data, 1 (`CasAdoptPaths`) after | **0** before data, 1 after (it carries the repair list) |
| Staging from a relay | 2 before, 1 after | 1 before, 1 after |
| Have/want bytes, 2 GiB closure | ~4 MB of object keys | a few KB of path hints |

Large closures add more round trips today, because batches run one after another:
`CasFetchStream` takes `STREAM_KEYS` = 65,536 keys per request (`ekabuild-wire/src/cas.rs`),
`CasMissing` 262,144 (`MISSING_KEYS`, `client/cas.rs`), and `CasDeltas` 4,096 pairs
(`MAX_DELTA_PAIRS`); see `client/cas.rs` (`for batch in missing.chunks(...)`). `CasSync` is one
stream whatever the size.

## 1. Today in detail

From `crates/ekabuild-peer/src/remote/cas.rs` and `crates/ekabuild-wire/src/client/cas.rs`.
A worker-protocol session runs one op at a time, so each step below waits for the previous one.

**Staging** (home or a relay → builder e, `stage`):
1. The source reads the manifests of the paths. Free at home; `CasManifests` on a relay.
2. `CasMissing` with the union of every object key of every manifest (flat: directories, blob
   indexes and every chunk). Batches of 262,144 keys.
3. `CasPushStream` (or `CasPushPack`) with the missing objects; commits every 64 MiB or 2 s.
4. `CasAdoptPaths`, references first. e re-renders each tree and checks narHash.

**Peer fetch** (`PeerFetch`, `docs/m6-design.md` §4.2): home sends e a grant and the path list.
e dials e' (QUIC, then the worker handshake and `PeerHello` per stream), then:
1. `CasManifests` for the paths (with their flat key lists).
2. A local diff, then `CasDeltas` for (base, target) pairs in batches of 4,096
   (with `ekabuild-cas-delta-1`).
3. `CasFetchStream` for what is still missing, in batches of 65,536 keys.
4. Local adoption, references first.

**Copy-back** (builder → home) is the same as a peer fetch, run by home.

**Resumption** re-runs `CasMissing` (or the local diff) and re-sends only what is missing
(E2, `docs/m6-results.md`). That mechanism becomes the repair path below.

**Inventory**: `InventoryWatch` (iroh peers) and `InventorySince` (ssh ekabuildd remotes) give
home each builder's valid paths and a 1/64 chunk sample. Placement uses them only to estimate
missing bytes.

The flat key list is what makes the current exchange large. Its size grows with the number of
chunks: 33 bytes per key, and FastCDC's average is about 16 KiB, so roughly 0.2% of the content.
That is small against the content, but on a 20 Mbit/s lease uplink 4 MB is 1.6 s, more than the
round trips cost.

## 2. What the CAS already gives us

- **Based manifests (`ekm.v2`, M7c, `crates/ekacas/FORMATS.md` §8,
  `ekacas::manifest_v2::ManifestV2::based`).** A manifest relative to a base path carries only
  the directories, blob indexes and chunk locations not in the base's tree. The rest is the
  base's. A static cache already uses it; a peer can compute it on demand.
- **Base selection (`ekacas::delta_base`).** `NameIndex` picks base paths by name (same
  `name-version`, then without the version, then the same `pname`). `FileMatcher` picks the
  base file. The publisher, the static client and `CasDeltas` all use it, so sender and
  receiver agree on bases without negotiating them.
- **On-demand deltas (M6c).** The sender holds base and target and computes `delta.v1` at
  `peer-delta-level` (3). The receiver verifies (BLAKE3 equals the target, else chunks).
- **Verified, resumable record streams (M6 §6).** Every record is checked on arrival and
  committed per window; a cut loses at most one window.

## 3. `CasSync`: pull in one round trip

### 3.1 Request

```text
CasSync {
  want:   [store path]                         the paths to fetch (references first or any order)
  have:   [(store path, CASRoot)]              hints: paths the receiver holds, with its root
  deltas: bool                                 the receiver accepts delta.v1 records
  budget: u64                                  the delta budget, as CasDeltas
}
```

**Which hints.** The receiver sends, for each wanted path it lacks, up to two base candidates
from its own `NameIndex` (the rule `CasDeltas` uses, `ekabuildd/src/peer_delta.rs`, and the
static client, `ekabuild-subst/src/cas/mod.rs` `base_candidates`). It also sends the wanted paths it already holds, if any (a re-fetch after a
partial failure). About 2 × |want| × 52 bytes; 1,000 wanted paths cost about 100 KB at most,
usually far less.

**Why the `CASRoot`.** An input-addressed path can have different contents on two machines
(a non-deterministic build ran on each). The sender uses a hint only if its own copy of that
path has the same `CASRoot`. Otherwise the hint is ignored. That costs bytes, not correctness.

### 3.2 Response: one stream

In order:

1. **A manifest per wanted path the sender holds**: the `ekm.v2` based manifest against the
   first hint the sender holds with an equal root (else complete), with signatures as today.
   Paths the sender does not hold are listed as unavailable.
2. **Deltas** (if `deltas`): the sender runs the receiver's base selection itself, since it
   holds the hinted bases, and computes `delta.v1` for eligible targets (≥ 2 KiB, as M6c),
   within `budget` and the sender's delta concurrency cap.
3. **Objects**: every object of the wanted trees that is neither in a hinted base's tree nor
   covered by a delta that was sent, **in reference order** of the paths (a path's objects
   after its references'), so the receiver can adopt paths while the stream is still running.
4. **A trailer**: counts, and per path the keys the sender skipped only because of a hint.

Commit windows (64 MiB or 2 s), record verification and the response size cap are as for
`CasFetchStream`.

### 3.3 Receiver

1. As each manifest arrives, it resolves the tree against its **own** CAS: a based manifest only
   against a base whose path is valid locally with the same root (FORMATS §8.2's rule). This is
   option (a), exact, and runs while the stream continues.
2. Anything the tree needs that is neither present nor coming (a hinted base it no longer holds
   in full, a GC race, a delta that does not verify) goes into a **repair** `CasFetchStream` on
   a second stream. Opening an iroh stream is free, but each stream's worker handshake costs a
   round trip (m6 §2.2), so the receiver opens and handshakes the repair stream alongside the
   `CasSync` request, before it knows whether it needs one.
3. Each path is adopted as soon as its objects and its references' are present, with the same
   re-render, narHash and signature checks as `CasAdoptPaths` today.

**Cost of a wrong hint**: one repair request that overlaps the main stream. It adds latency
only if the repair is the last thing to finish. ekapkgs' bloom filter dropped chunks silently
because it had no step 2 ([ekapkgs-cli.md §6.3](ekapkgs-cli.md)); here step 2 is the normal
path, the same code as E2's resumption.

### 3.4 Resumption

After a cut, the receiver re-sends `CasSync` with the paths still not adopted, adding the paths
it has adopted since as hints. Committed objects are present, so the receiver's diff drops them.
No transfer state is kept, as M6 §6.2.

## 4. `CasStage`: push with no negotiation

Home (or a relay) already holds e's valid paths from the inventory (`InventoryWatch`, or
`InventorySince` within `remote-inventory-ttl`). The inventory is a hint for the same reasons
as §3.1. The peer's GC sends `−paths` before deleting (m6 §4.3), but a race is still possible.

```text
CasStage {
  manifests: [ekm.v2 based on paths the inventory says e holds, else complete]
  records:   the objects not in those bases, in reference order
}
→ per path: adopted | missing [keys]       (after the stream ends)
```

- The sender picks bases with `NameIndex` against e's inventory. It does not know e's
  `CASRoot`s, so the inventory entry has to carry them. That is 32 bytes more per path, on the
  `InventoryWatch` delta.
- e resolves each tree exactly, as §3.3. Paths that are complete are adopted. For the rest, e
  answers the missing keys. The sender pushes those with `CasPushStream` and asks
  `CasAdoptPaths` for those paths, as today.
- Happy path: no round trip before the data, one after it (the answer the current
  `CasAdoptPaths` already costs).

Deltas on push need the sender to hold the base too. Home usually does (it built or fetched
the previous generation). If it does not, the object goes whole.

## 5. The cold dial (optional)

On a new connection, the QUIC handshake, the worker-protocol handshake and `PeerHello` cost two
to three round trips before `CasSync`. For leases and WAN peers that is now most of the
negotiation. Options, in order of increasing work:

- **Keep connections warm.** Home already holds a connection to each peer (`InventoryWatch`),
  and e may reuse its connection to e' from an earlier `PeerFetch` (m6 §4.2). Keeping peer-to-peer
  connections and a handshaked idle stream open for a while after a fetch removes the handshake
  from the next one. This is the cheapest option and may be enough.
- **Fast open.** Cache the peer's protocol version and features by node id from the last
  `PeerHello`, and send the handshake, `PeerHello` and `CasSync` in the first flight without
  waiting. If the peer's answer shows different features, fall back to the current sequence on
  that stream. This is only for private-feature sessions between ekabuildd nodes; the upstream
  handshake with stock clients is unchanged.
- **QUIC 0-RTT** (iroh/quinn session resumption): has replay risks for anything that is not
  idempotent. `CasSync` is a read, but the grant is not single-use. Only worth looking at after
  the first two.

## 6. Trust, privacy and limits

- **Nothing new is trusted.** The hints and the sender's choice of what to send are
  unauthenticated. Every object is verified by its BLAKE3 digest, every tree by `CASRoot`,
  every path by its narHash on adoption, and the import rule (signatures, CA, `verified`
  agreement, Decision 33) applies before anything is valid. Roles as today: `CasSync` needs
  `serve` on the sender (the `READ` role in `remote/cas.rs`), `CasStage` needs `build`.
- **Privacy.** Hints reveal a few of the receiver's paths: older versions of the packages it
  is fetching. Between fleet peers that is already in the inventory. For **leases**, the
  borrower's hints show the lender some of the borrower's store. A lease session should send
  hints only for paths the lease's own transfers put there (the lease set), or none.
- **Sender cost.** The sender loads the manifests of hinted paths and computes based manifests
  and deltas. Bounds: at most two hints per wanted path, hints whose path it does not hold are
  dropped, and the delta concurrency cap and budget are M6c's. The response size cap is
  `CasFetchStream`'s.
- **Receiver cost.** Unchanged: the diff is the one it runs today, on smaller trees.

## 7. Fallback and compatibility

- New feature string `ekabuild-cas-sync-1`, negotiated like the other `ekabuild-*` features.
  Without it on either side, the current sequence runs unchanged.
- `CasManifests`, `CasMissing`, `CasDeltas` and the streams stay. `CasSync` repair and
  `CasStage`'s fallback use them.
- No on-disk format changes: `ekm.v2` is frozen and its rules already cover based manifests.
  The inventory gains a `CASRoot` per path (§4), a wire change on `InventoryWatch` and
  `InventorySince` only.
- Nothing observable by stock Nix clients changes.

## 8. Measure first

None of this is measured yet. `docs/m6-results.md` reports bytes, not where the time goes, and
on a LAN three round trips are about 1–2 ms. Before building it:

1. Add per-phase timings to peer fetch and staging: dial, handshake, `PeerHello`, each
   negotiation op, the data, adoption (re-render, narHash, DB). Spans on the existing counters
   are enough.
2. Run `vm-peers` (the W1 pipeline and the `bump-blob` fetch) and a W5-style channel bump with
   `netem` latency of 0, 20, 80 and 150 ms and a 20 Mbit/s and a 1 Gbit/s link.
3. Record the time to first build of a job whose inputs come from a peer.

**Go** if, at 50 ms or more, negotiation (round trips plus key-list bytes) is at least ~10% of
staging wall time on either workload. **Otherwise** the time is in the data or the adopt
pipeline, and the next work is there: adopting while the stream runs (§3.2's reference order
helps both designs) and the narHash re-render.

## 9. Open questions

1. **Hint source for `CasStage`.** Carry `CASRoot` in the inventory (§4), or have the sender
   assume equal roots and rely on repair? The second avoids a wire change but turns every
   non-deterministic path into a repair.
2. **Pruning depth.** `ekm.v2` prunes against one base path. A path whose files came from two
   older paths (a split output, a merged package) is only partly covered. Several bases per
   manifest would need a format change; measure how often it matters first.
3. **Does `CasStage` replace `CasPushStream` for ssh ekabuildd remotes too?** The same op works
   over ssh, and staging round trips cost more there (no stream multiplexing for the repair).
4. **Fast open** (§5) touches the session handshake. It needs a careful review against concern
   154's framing, and conformance of the stock handshake must stay exact.
5. **Leases** (§6): no hints, or only lease-set hints?

## 10. Work estimate

| Piece | Where | Size |
|---|---|---|
| Op codecs `CasSync`, `CasStage`, feature string | `ekabuild-wire/src/cas.rs`, `client/cas.rs` | S |
| Sender: based manifests on demand, hint filtering, reference-ordered stream, inline deltas | `ekabuildd/src/cas_ops.rs`, `ekacas::manifest_v2` | M |
| Receiver: diff while streaming, repair stream, adopt while streaming | `ekabuild-peer/src/remote/cas.rs`, `ekabuild-subst/src/cas/local.rs` | M |
| Inventory `CASRoot` | `ekabuild-wire` peer ops, `ekabuild-sched::place` | S |
| Timings and the latency runs (§8) | `ekabuild-peer`, `nix/` VM tests, `conformance/bench/peers/` | S–M |
| Tests: wrong hints (GC'd base, different root, missing delta base), cuts, a sender without the feature | `ekabuild-peer/tests/peer.rs`, `ekabuildd/tests/mesh.rs` | M |

## 11. Implementation (2026-12-30)

**Code.** Feature `ekabuild-cas-sync-1`, ops `CasSync` (`0x6b09`) and `CasStage` (`0x6b0a`).

| Piece | Where |
|---|---|
| Feature, opcodes, op table (`CasSync` needs `serve`, `CasStage` `build`; a grant opens `CasSync` on its paths) | `ekabuild-wire/src/{version,worker}.rs`, `daemon/ops.rs`; `ekabuildd/src/peer_auth.rs`, `peer_fetch.rs` (`check_scope`) |
| Codecs: `SyncRequest`, the sync stream (`SyncItem`, tags 1–7), `StageResult`, `root_id`, inventory roots | `ekabuild-wire/src/cas.rs`, `peer.rs` (`WatchRequest::roots`, `WatchEntry::roots`) |
| Receiver driver (`sync_paths`): exact resolve, repair, in-order adoption, resumption, per-phase timings | `ekabuild-wire/src/client/sync.rs` |
| Sender (`SyncSender`), resolver, hints, `CasStage` receiver, home's stage body | `ekabuildd/src/cas_sync.rs` |
| `PeerFetch` by `CasSync` (two sessions handshaked together), fallback, phase log | `ekabuildd/src/peer_fetch.rs` |
| Copy-back by `CasSync`, staging by `CasStage`, inventory roots (`InventorySince`/`InventoryWatch`) | `ekabuild-peer/src/remote/{cas,peer,stage}.rs`, `ekabuild-sched/src/executor.rs` (`CasImport::sync_*`) |
| Tests | `ekabuild-wire` codec tests; `ekabuildd/src/cas_sync_tests.rs`; `ekabuildd/tests/mesh.rs` (`peer_without_cas_sync_falls_back`, roots in `inventory_watch_pushes_and_resumes`, and the existing peer tests now run the new ops) |

**Where the code diverges from §§3–4** (concern 265):

1. **Stream order is per path**, not "all manifests, then all deltas, then all objects": a
   path's manifest, its deltas, its objects (each object once in the stream, with the first path
   that needs it), then an explicit end-of-path entry; paths in the request's order. The end
   entry is what lets the receiver commit, diff and adopt a path while the stream continues
   (§3.2's reference order alone does not say when a path's objects are complete). The trailer
   carries counts only, not per-path skipped keys: the receiver's exact diff makes them
   unnecessary.
2. **Resumption (§3.4) does not re-send `CasSync` for paths whose manifest already arrived.**
   The sender keeps no state and cannot know what the receiver committed, so a second `CasSync`
   would re-send every object of a half-received path. Paths with a known tree go to the
   repair path instead (`CasFetchStream` of exactly what is missing: at most one window is sent
   twice, as E2); only paths whose manifest never arrived are asked again, with fresh hints.
3. **The repair session** is opened and handshaked alongside the main one for every
   `PeerFetch` with the feature (one extra iroh stream and handshake per fetch, used or not).
   Copy-back has no second session (its pooled connection may be ssh, without multiplexing):
   repairs run on the same connection after the stream.
4. **Hints.** The receiver sends up to two base candidates per wanted path (by name, as the
   static client), not the wanted paths it already holds (they are filtered out before the
   request). The sender uses the first candidate, in sorted order, whose root equals its own
   copy's. A based manifest elides only what the base's tree has; a receiver that cannot
   complete the tree from its own CAS (object by object, verified) repairs the path with its
   complete manifest (`CasManifests`), whatever the reason (a collected base, a wrong root).
5. **`CasStage`** answers `adopted`, `refused`, `missing [keys]` or `no tree` (the manifest
   could not be resolved there). Home then pushes the missing keys (or the whole tree's, with
   `CasMissing` first) and adopts those paths with `CasAdoptPaths`, as the complete sequence.
   The receiver adopts each path at its end entry, while the body is still arriving. Home adds
   its countersignatures to the staged manifests, as it does to `ekm.v1` ones. **Relays keep
   the complete sequence** (a relay source has no stage body); so does any source other than
   home's own store. If the stage stream is cut, home reconnects and runs the complete sequence,
   whose `CasMissing` skips what was committed. **`CasStage` is used only when every path to
   stage has a base on the builder** (by name in its inventory, with the root home's copy has):
   a path without one would go whole, where `CasMissing` dedups it against every object the
   builder holds, whichever path brought it (the first gate run caught this as a 2 MiB re-send
   of a one-byte edit; concern 269). **`CasSync` has the same rule**: the receiver uses it only
   when every wanted path has a hinted base (`SyncOptions::require_bases`), else the complete
   sequence runs (the gate's copy-back of the same edit received 2 MiB by sync). Objects the
   receiver holds outside its hinted bases are still sent again and dropped by its exact diff:
   hints trade those bytes for the round trips, which is what §8's measurements have to weigh.
   So fresh intermediates (no older version on the receiver) keep the complete sequence.
6. **Inventory roots** are a section after each `InventorySince`/`InventoryWatch` answer (one
   32-byte root id per added path, zeros for a path without content), present only when the
   request asked for it (a third `u64` for `InventorySince`, a fourth for `InventoryWatch`),
   which a client does only when the feature was negotiated. A root id is BLAKE3 of the
   `CASRoot` text. This answers §9 question 1: roots in the inventory.
7. **Leases** (§9 question 5): `CasSync` is not opened by a lease (it needs `serve` or a grant),
   so a borrower copying back from a lender is refused up front and runs the complete sequence:
   **no hints are sent to lenders**. `CasStage` to a lender is allowed (`build`), counts against
   the lease quota, and records what it adopted in the lease set.
8. **Refusals.** A `CasSync` refused before `STDERR_LAST` (no feature, no role, a malformed or
   oversized request: more than 65,536 wanted paths) makes the receiver fall back to the
   complete sequence. A refusal after `STDERR_LAST` (a grant scope check in `serve_stream`)
   closes the session, as for `CasFetchStream` today (concern 266).
9. **Test hooks.** `EKABUILD_TEST_NO_CAS_SYNC` makes a daemon neither offer nor use the
   feature (the fallback test). `EKABUILD_TEST_CUT_FETCH_STREAM` and
   `EKABUILD_TEST_LIE_TO_GRANTEES` also apply to `CasSync` streams, so E2 and the lying-peer
   checks exercise the new path.

**Decisions taken** (within this proposal's scope; none changes a numbered Decision):
roots in the inventory (§9 Q1); one base per manifest, as `ekm.v2` (§9 Q2, not measured);
`CasStage` used for every ekabuildd builder with the feature, ssh or iroh (§9 Q3); no hints to
lenders (§9 Q5); deltas computed one at a time per stream, under the holder's existing
`COMPUTE_SLOTS` and memory budget; the delta budget sent is 1 GiB in all, and per target half
the raw bytes of its chunks the sender would otherwise send (as `CasDeltas`).

**§8 step 1 (timings).** `PeerFetch` logs dial, worker handshake, grant (there is no
`PeerHello` on a fetch session), the time to open both sessions, the time to the first stream
entry, the stream, repairs and adoption (`fetched … by sync: … (…)`), and for the complete
sequence dial, handshake, grant, manifests, deltas, data and adoption. Staging and copy-back
log their phases at debug (`staged … by CasStage`, `copy-back from … by sync`, and the
complete sequence's `staging to …` and `copy-back from …` lines). Steps 2–3 (`netem` latency
runs in `vm-peers`, time to first build) were not run, so the go/no-go of §8 is still open.


//! Garbage collection for ekabuild (milestone M2b): root discovery, temp
//! roots, liveness and deletion with Nix semantics, plus the C++
//! interoperability protocols (`gc.lock`, `gc-socket`, `temproots/*`).
//!
//! Reference: `nix:src/libstore/gc.cc`, `nix:src/libstore/local-gc.cc`,
//! `nix:src/libstore/include/nix/store/gc-store.hh` (Nix 2.37.0), and
//! `research/coexistence.md` §4–6 for Determinate's changes.
//!
//! # Pieces
//!
//! - [`GcLayout`]: the state dir layout and root discovery: `gcroots/` and
//!   `profiles/` walks (indirect roots, stale `gcroots/auto` removal),
//!   runtime roots from an injectable procfs or a roots daemon, and
//!   [`GcLayout::add_indirect_root`] (op 12). Results use upstream's
//!   [`Roots`] shape, with [`CENSORED`] labels for untrusted clients.
//! - [`find_temp_roots`] / [`TempRootsClient`]: both sides of the
//!   `temproots/*` file protocol.
//! - [`TempRootRegistry`]: in-memory temp roots of daemon sessions and the
//!   GC epoch (below); in coexistence `guest` also published to the C++
//!   GC through a [`TempRootsClient`] per session ([`CppTempRoots`]).
//! - [`GcSocketServer`]: `<state>/gc-socket/socket` for C++ store users.
//! - [`GarbageCollector`]: `FindRoots` and `CollectGarbage` over any store
//!   implementing [`GcStore`].
//! - [`policy`]: retention policies of a whole-store run
//!   (`gc-retention-*`, off by default): recently used and unsubstitutable
//!   dead paths kept as extra roots.
//! - [`mark`]: the in-memory whole-store mark (`gc-mark`, Decision 42
//!   (j)): a CSR snapshot of the graph and liveness seeded in one pass,
//!   with the walk's answers.
//! - [`fsutil`]: `gc.lock`, upstream's `deletePath` byte accounting, the
//!   `tmp-*` lock rule and `.links` cleanup, for store backends to reuse.
//! - [`Trash`]: dead paths renamed out of the store dir and unlinked in
//!   the background after the run (Decision 42 (j)), with upstream's byte
//!   accounting.
//!
//! # Semantics
//!
//! The walk is upstream's `maybeDeleteReferrersClosure`, kept exactly
//! because it is observable: which paths `ReturnLive`/`ReturnDead` list,
//! where `maxFreed` stops, the `DeleteSpecific` error text. For each
//! candidate (each requested path, or each store-dir entry for whole-store
//! GC) a BFS over referrers — plus, for whole-store GC only, a `.drv`'s
//! outputs whose deriver is that `.drv` (`keep-derivations`) and a path's
//! valid derivers (`keep-outputs`) — looks for anything alive, rooted or
//! temp-rooted. If nothing is found, the visited set is dead and is deleted
//! in topological order, referrers first. `ignoreLiveness` drops permanent
//! and runtime roots but keeps temp roots. Deletion stops once
//! `bytesFreed > maxFreed`; a whole-store run with `maxFreed == 0` does
//! nothing.
//!
//! # Concurrency design
//!
//! Upstream serialises with files: each store user holds
//! `temproots/<pid>` locked and appends roots to it; the GC holds `gc.lock`
//! exclusively, reads the files once, and learns about later roots through
//! `gc-socket`, whose handler blocks while the GC is deleting that exact
//! path (`pending`). ekabuild keeps the same protocol, in memory:
//!
//! - **Sessions.** Each client connection owns a [`TempRootSession`]. Its
//!   roots live in a sharded `hash part → holders` map in the
//!   [`TempRootRegistry`] and disappear when the session is dropped, as
//!   when a worker exits. Roots are compared by hash part, so `.lock`,
//!   `.chroot` and `.check` siblings are covered, as upstream.
//! - **Epoch.** [`TempRootRegistry::begin_gc`] returns a [`GcEpoch`] guard;
//!   one runs at a time (the in-process half of `gc.lock`; the file lock is
//!   also taken for C++ users). Roots that only matter for this run
//!   (`gc-socket` clients, `temproots/*` files read at start) are registered
//!   as epoch-scoped holders and released when the epoch ends.
//! - **The handshake.** Adding a root inserts it into its shard *first*,
//!   then waits while `pending == hash`. The GC, before visiting or
//!   deleting a path, takes that path's shard lock, checks membership and,
//!   if absent, sets `pending = hash` *before releasing the shard lock*.
//!   So either the insert happened first and the GC sees the root, or the
//!   GC claimed the path first and the adder waits until that deletion is
//!   finished (then re-creates the path, exactly like a C++ client after
//!   its `'1'` ack). Deletion re-checks just before each unlink, so a root
//!   registered between the BFS and the sweep still wins (Determinate
//!   #9).
//! - **No lock while marking.** Only the membership check and `pending`
//!   are serialised; closure marking runs lock-free on GC-private state
//!   (Determinate #769), so registrations never stall behind a mark.
//! - **Adds.** The rule for the store: a path is temp-rooted in its
//!   session *before* it becomes valid or appears under its final name in
//!   the store. A path that became valid during the run is therefore either
//!   rooted or was never seen by this run.
//! - **C++ users.** [`GcSocketServer`] feeds the same registry, so C++
//!   `addTempRoots` callers (who find `gc.lock` taken) get the same
//!   guarantee, including the `pending` wait before the `'1'` ack.
//!
//! [`GarbageCollector::collect_garbage`] is synchronous: the daemon runs it
//! on a blocking thread. [`TempRootSession::add`] blocks only while the GC
//! deletes that very path.
//!
//! # Determinate improvements adopted
//!
//! Numbers are rows of `research/coexistence.md` §6.
//! 1. Marking stops at already-alive paths (#805, `D:gc.cc:778-805`).
//! 2. No shared lock while computing closures (#769, `D:gc.cc:854-871`).
//! 3. A cache-clearing hook at GC start, under the lock (#806,
//!    [`GcStore::gc_started`]).
//! 4. Temp-roots files named `pid | rand << 22`, created `O_EXCL`, and
//!    stale files deleted only after an `fstat`/`lstat` inode check (#696,
//!    `D:gc.cc:59-145, 255-275`).
//! 5. Stage and progress reporting (#808, [`GcObserver`]).
//! 6. "Why alive" explanations ([`AliveReason`], #130, `D:gc.cc:827-865`);
//!    the upstream error text is unchanged on the wire.
//! 8. A `PathInUse` path stays alive instead of logging "BUG" (`D:gc.cc:966-975`).
//! 9. A path temp-rooted after the BFS leaves the dead set (`D:gc.cc:913-956`).
//! 10. A `tmp-*` dir stays locked until its deletion finishes (`D:gc.cc:667-685`).
//! 12. Continue past undeletable paths (#83), and never ignore directory
//!     read errors while finding roots (#754).

pub mod clientlog;
pub mod collect;
pub mod error;
pub mod fsutil;
pub mod mark;
pub mod paths;
pub mod policy;
pub mod registry;
pub mod roots;
pub mod socket;
pub mod temproots;
pub mod trash;

pub use collect::{
    AliveReason, CppInterop, GarbageCollector, GcAction, GcObserver, GcOptions, GcPathInfo,
    GcPaths, GcProgress, GcResults, GcSettings, GcSnapshot, GcStage, GcStore, MarkStrategy,
    NoObserver,
};
pub use error::{BoxError, DeleteError, GcError};
pub use policy::GcRetention;
pub use registry::{CppTempRoots, GcEpoch, TempRootHold, TempRootRegistry, TempRootSession};
pub use roots::{CENSORED, GcLayout, PathValidity, Roots, RuntimeRoots};
pub use socket::GcSocketServer;
pub use temproots::{StaleTempRoots, TempRootsClient, find_temp_roots};
pub use trash::Trash;

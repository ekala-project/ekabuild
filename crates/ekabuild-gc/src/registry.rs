//! In-process temp roots and GC epochs: the daemon's replacement for
//! upstream's per-worker `temproots/<pid>` files plus the `gc-socket`
//! handshake. See the crate docs for the protocol and why it is race-free.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use ekabuild_core::{StoreDir, StorePath};
use parking_lot::{Condvar, Mutex};

use crate::error::GcError;
use crate::roots::{CENSORED, GcLayout, Roots};
use crate::temproots::TempRootsClient;

const SHARDS: usize = 64;

/// Hash part of a store path (32 nix32 chars), the unit temp roots are
/// compared by (so `<path>.lock`, `.chroot`, `.check` siblings are covered).
type HashPart = Box<str>;

#[derive(Default)]
struct GcState {
    /// A GC is running (between [`TempRootRegistry::begin_gc`] and the drop
    /// of its [`GcEpoch`]).
    running: bool,
    /// Hash part the running GC is visiting or deleting right now.
    pending: Option<HashPart>,
    /// Roots that only live for this GC run: `gc-socket` clients and
    /// `temproots/*` files read at GC start.
    gc_scoped: Vec<HashPart>,
}

/// The registry of temp roots held by daemon sessions, and the GC epoch
/// state that synchronises them with a running GC.
pub struct TempRootRegistry {
    hasher: RandomState,
    /// Hash part → number of holders (sessions + GC-scoped entries).
    shards: Box<[Mutex<HashMap<HashPart, u32>>]>,
    sessions: Mutex<HashMap<u64, SessionEntry>>,
    next_session: AtomicU64,
    epoch: AtomicU64,
    gc: Mutex<GcState>,
    /// Signalled when `pending` changes or a GC ends.
    wakeup: Condvar,
    /// Where sessions also publish their roots for a C++ GC
    /// ([`TempRootRegistry::publish_to_cpp`]).
    cpp: OnceLock<CppTempRoots>,
    /// Hash part → last time (unix seconds) it was temp-rooted: the "last
    /// use" of the GC's retention policy (`gc-retention-period`), sharded
    /// like `shards`.
    uses: Box<[Mutex<HashMap<HashPart, u64>>]>,
}

/// Unix seconds now.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A C++ Nix state dir whose GC must see this daemon's session roots
/// (coexistence `guest`: the C++ daemon owns the store and runs the GC;
/// `research/coexistence.md` §3.3, "follow `temproots` and the `gc-socket`
/// client protocol when reading Nix-owned paths"). Each session publishes
/// its roots through its own [`TempRootsClient`], created on its first
/// root and removed when the session ends, as each upstream worker process
/// has its own `temproots/<pid>` file (`nix:src/libstore/gc.cc`,
/// `LocalStore::addTempRoot`).
#[derive(Debug, Clone)]
pub struct CppTempRoots {
    pub store_dir: StoreDir,
    pub temproots_dir: PathBuf,
    pub gc_lock: PathBuf,
    pub gc_socket: PathBuf,
}

impl CppTempRoots {
    /// The upstream files of `layout`'s state dir.
    pub fn of(layout: &GcLayout) -> Self {
        Self {
            store_dir: layout.store_dir.clone(),
            temproots_dir: layout.temproots_dir(),
            gc_lock: layout.gc_lock_path(),
            gc_socket: layout.gc_socket_path(),
        }
    }

    /// A new client (a new, locked temp-roots file).
    pub fn client(&self) -> Result<TempRootsClient, GcError> {
        TempRootsClient::create(
            self.store_dir.clone(),
            &self.temproots_dir,
            &self.gc_lock,
            &self.gc_socket,
        )
    }
}

/// A session's side of [`CppTempRoots`].
#[derive(Default)]
struct Published {
    client: Option<TempRootsClient>,
    paths: HashSet<StorePath>,
}

struct SessionEntry {
    label: String,
    paths: Arc<Mutex<BTreeSet<StorePath>>>,
}

impl fmt::Debug for TempRootRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempRootRegistry")
            .field("epoch", &self.epoch.load(Ordering::Relaxed))
            .field("sessions", &self.sessions.lock().len())
            .finish_non_exhaustive()
    }
}

impl Default for TempRootRegistry {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            sessions: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            gc: Mutex::new(GcState::default()),
            wakeup: Condvar::new(),
            cpp: OnceLock::new(),
            uses: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }
}

impl TempRootRegistry {
    /// A new, empty registry.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// From now on, every session also publishes its roots to the C++ GC
    /// of `cpp` ([`CppTempRoots`]). Set once; later calls are ignored.
    /// Roots held without a session ([`Self::hold`]) are not published.
    pub fn publish_to_cpp(&self, cpp: CppTempRoots) {
        let _ = self.cpp.set(cpp);
    }

    fn shard(&self, hash: &str) -> &Mutex<HashMap<HashPart, u32>> {
        let i = self.hasher.hash_one(hash) as usize % SHARDS;
        &self.shards[i]
    }

    /// Record a use of `hash` now (a new temp root of a session, a
    /// scheduler hold, a `gc-socket` client).
    fn note_use(&self, hash: &str) {
        let i = self.hasher.hash_one(hash) as usize % SHARDS;
        self.uses[i].lock().insert(hash.into(), unix_now());
    }

    /// Hash part → last use (unix seconds): when a client last temp-rooted
    /// the path (ops 11/49, every path a session adds, substitutes or
    /// builds, the scheduler's inputs, `gc-socket` clients), since the
    /// daemon started or the last [`Self::load_last_uses`].
    pub fn last_uses(&self) -> HashMap<String, u64> {
        let mut out = HashMap::new();
        for shard in self.uses.iter() {
            for (h, t) in shard.lock().iter() {
                out.insert(h.to_string(), *t);
            }
        }
        out
    }

    /// Merge persisted last uses (keeping the later time per path).
    pub fn load_last_uses(&self, uses: impl IntoIterator<Item = (String, u64)>) {
        for (h, t) in uses {
            let i = self.hasher.hash_one(h.as_str()) as usize % SHARDS;
            let mut shard = self.uses[i].lock();
            let e = shard.entry(h.into_boxed_str()).or_insert(t);
            *e = (*e).max(t);
        }
    }

    /// Forget the last uses for which `keep` is false.
    pub fn retain_last_uses(&self, mut keep: impl FnMut(&str, u64) -> bool) {
        for shard in self.uses.iter() {
            shard.lock().retain(|h, t| keep(h, *t));
        }
    }

    fn incr(&self, hash: &str) {
        *self.shard(hash).lock().entry(hash.into()).or_insert(0) += 1;
    }

    fn decr(&self, hash: &str) {
        let mut shard = self.shard(hash).lock();
        if let Some(n) = shard.get_mut(hash) {
            *n -= 1;
            if *n == 0 {
                shard.remove(hash);
            }
        }
    }

    /// Block while the running GC is deleting `hash`. Called *after* the root
    /// is visible in its shard (see the crate docs).
    fn wait_not_pending(&self, hash: &str) {
        let mut gc = self.gc.lock();
        while gc.pending.as_deref() == Some(hash) {
            tracing::debug!("synchronising with deletion of '{hash}'");
            self.wakeup.wait(&mut gc);
        }
    }

    /// Upstream's rule for a temp root registered while a GC runs: the
    /// running GC keeps it until the run ends (`nix:src/libstore/gc.cc`,
    /// the `gc-socket` handler inserts into `shared.tempRoots`, which only
    /// grows), even if its holder lets go first, as a client that adds a
    /// root and disconnects before the GC reaches the path (concern 287).
    /// Called after the holder's own `incr`; takes an extra hold, which the
    /// run's end releases.
    fn pin_for_running_gc(&self, hash: &str) {
        // The extra hold first, then (under the GC lock) hand it to the
        // running epoch, or take it back: pushing first would let an epoch
        // ending in between release a hold not taken yet.
        self.incr(hash);
        let handed = {
            let mut gc = self.gc.lock();
            if gc.running {
                gc.gc_scoped.push(hash.into());
            }
            gc.running
        };
        if !handed {
            self.decr(hash);
        }
    }

    /// Temp-root `path` while the returned guard lives, without a session
    /// (the build scheduler's roots: a goal's derivation, inputs and known
    /// outputs). Like [`TempRootSession::add`], but the caller waits:
    /// before relying on the path, call [`TempRootHold::wait`] when
    /// [`TempRootHold::deleting`] (blocking), since the running GC may have
    /// claimed it just before. A GC running now keeps it until its end.
    pub fn hold(self: &Arc<Self>, path: &StorePath) -> TempRootHold {
        let hash: HashPart = path.hash_part().into();
        self.incr(&hash);
        self.pin_for_running_gc(&hash);
        self.note_use(&hash);
        TempRootHold {
            registry: self.clone(),
            hash,
        }
    }

    /// Whether `hash` is currently temp-rooted by anyone.
    pub fn is_temp_root(&self, path: &StorePath) -> bool {
        self.shard(path.hash_part())
            .lock()
            .contains_key(path.hash_part())
    }

    /// Open a session (one per client connection). `label` names it in
    /// `FindRoots` as `{temp:<label>}`; upstream uses the worker PID.
    pub fn session(self: &Arc<Self>, label: impl Into<String>) -> TempRootSession {
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let paths = Arc::new(Mutex::new(BTreeSet::new()));
        self.sessions.lock().insert(
            id,
            SessionEntry {
                label: label.into(),
                paths: paths.clone(),
            },
        );
        TempRootSession {
            registry: self.clone(),
            id,
            paths,
            cpp: Mutex::default(),
        }
    }

    /// Every session root with its label (`{temp:<label>}` or censored), for
    /// `FindRoots`.
    pub fn session_roots(&self, censor: bool, roots: &mut Roots) {
        for s in self.sessions.lock().values() {
            let label = if censor {
                CENSORED.to_owned()
            } else {
                format!("{{temp:{}}}", s.label)
            };
            for p in s.paths.lock().iter() {
                roots.entry(p.clone()).or_default().insert(label.clone());
            }
        }
    }

    /// Whether a GC is running now.
    pub fn gc_running(&self) -> bool {
        self.gc.lock().running
    }

    /// Number of GC runs started so far.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Start a GC run, blocking while another one is running (the in-process
    /// half of upstream's exclusive `gc.lock`).
    pub fn begin_gc(self: &Arc<Self>) -> GcEpoch {
        let mut gc = self.gc.lock();
        if gc.running {
            crate::print_info!("waiting for the big garbage collector lock...");
        }
        while gc.running {
            self.wakeup.wait(&mut gc);
        }
        gc.running = true;
        gc.pending = None;
        let number = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        GcEpoch {
            registry: self.clone(),
            number,
        }
    }

    /// Add a root that lives until the running GC ends (a `gc-socket`
    /// client). Blocks while that path is being deleted, then returns: the
    /// caller may re-create it. Without a running GC this is a no-op, since
    /// the client also writes its temp-roots file.
    pub fn add_gc_scoped(&self, path: &StorePath) {
        let hash = path.hash_part();
        self.note_use(hash);
        {
            let mut gc = self.gc.lock();
            if !gc.running {
                return;
            }
            gc.gc_scoped.push(hash.into());
        }
        self.incr(hash);
        self.wait_not_pending(hash);
    }
}

/// A client session's temp roots. Dropping it releases them, as a worker
/// exiting releases `temproots/<pid>`.
pub struct TempRootSession {
    registry: Arc<TempRootRegistry>,
    id: u64,
    paths: Arc<Mutex<BTreeSet<StorePath>>>,
    /// Its roots as published to a C++ GC, if the registry publishes.
    cpp: Mutex<Published>,
}

impl fmt::Debug for TempRootSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempRootSession")
            .field("id", &self.id)
            .field("roots", &self.paths.lock().len())
            .finish()
    }
}

impl TempRootSession {
    /// Temp-root `path` (ops 11 `AddTempRoot`, 49 `AddTempRoots`, and every
    /// path the daemon adds or builds for this session *before* it becomes
    /// valid). Once this returns the running GC (if any) will not delete
    /// `path`; if it was being deleted, this waited for the deletion to
    /// finish so the caller can re-create it.
    ///
    /// Blocks only while the GC deletes this exact path; call it from a
    /// blocking context (`spawn_blocking`/`block_in_place`) when
    /// [`TempRootRegistry::gc_running`].
    ///
    /// When the registry [publishes to a C++ GC](TempRootRegistry::publish_to_cpp),
    /// the path is then also published; a failure there is logged (use
    /// [`Self::try_add_all`] to see it).
    pub fn add(&self, path: &StorePath) {
        self.add_all(std::slice::from_ref(path));
    }

    /// [`Self::add`] for several paths.
    pub fn add_all<'a>(&self, paths: impl IntoIterator<Item = &'a StorePath>) {
        if let Err(e) = self.try_add_all(paths) {
            tracing::warn!("publishing temp roots to the Nix garbage collector: {e}");
        }
    }

    /// [`Self::add_all`], failing if the roots could not be published to
    /// the C++ GC (as upstream's `addTempRoot` throws; ops 11 and 49).
    /// They are temp roots here either way, and a later call publishes
    /// what is still unpublished.
    pub fn try_add_all<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
    ) -> Result<(), GcError> {
        let paths: Vec<&StorePath> = paths.into_iter().collect();
        for path in &paths {
            if !self.paths.lock().insert((*path).clone()) {
                continue;
            }
            let hash = path.hash_part();
            self.registry.incr(hash);
            self.registry.pin_for_running_gc(hash);
            self.registry.note_use(hash);
            self.registry.wait_not_pending(hash);
        }
        let Some(cpp) = self.registry.cpp.get() else {
            return Ok(());
        };
        let mut published = self.cpp.lock();
        let new: Vec<StorePath> = paths
            .into_iter()
            .filter(|p| !published.paths.contains(*p))
            .cloned()
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let client = match &mut published.client {
            Some(c) => c,
            c @ None => c.insert(cpp.client()?),
        };
        client.add(&new)?;
        published.paths.extend(new);
        Ok(())
    }

    /// The roots this session holds.
    pub fn roots(&self) -> BTreeSet<StorePath> {
        self.paths.lock().clone()
    }
}

impl Drop for TempRootSession {
    fn drop(&mut self) {
        self.registry.sessions.lock().remove(&self.id);
        for p in self.paths.lock().iter() {
            self.registry.decr(p.hash_part());
        }
    }
}

/// A temp root without a session ([`TempRootRegistry::hold`]), released
/// on drop.
pub struct TempRootHold {
    registry: Arc<TempRootRegistry>,
    hash: HashPart,
}

impl fmt::Debug for TempRootHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempRootHold")
            .field("hash", &self.hash)
            .finish()
    }
}

impl TempRootHold {
    /// Whether the running GC is deleting the path right now (it claimed
    /// it before this hold was visible): [`Self::wait`] before relying on
    /// it.
    pub fn deleting(&self) -> bool {
        self.registry.gc.lock().pending.as_deref() == Some(&*self.hash)
    }

    /// Block while the running GC deletes the path; afterwards it is
    /// either valid and kept, or gone and may be re-created.
    pub fn wait(&self) {
        self.registry.wait_not_pending(&self.hash);
    }
}

impl Drop for TempRootHold {
    fn drop(&mut self) {
        self.registry.decr(&self.hash);
    }
}

/// A running GC. Exactly one exists at a time per registry. Dropping it ends
/// the run: GC-scoped roots are released and waiters woken.
pub struct GcEpoch {
    registry: Arc<TempRootRegistry>,
    number: u64,
}

impl fmt::Debug for GcEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcEpoch")
            .field("number", &self.number)
            .finish()
    }
}

impl GcEpoch {
    /// This run's epoch number.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The registry this run belongs to.
    pub fn registry(&self) -> &Arc<TempRootRegistry> {
        &self.registry
    }

    /// The GC-side check: if `path` is temp-rooted return `true`; otherwise
    /// mark its hash part `pending` (so a concurrent `add` of it waits) and
    /// return `false`. Atomic with respect to `add` (see the crate docs).
    pub fn check_temp_root_or_pend(&self, path: &StorePath) -> bool {
        let hash = path.hash_part();
        let shard = self.registry.shard(hash).lock();
        if shard.contains_key(hash) {
            return true;
        }
        self.registry.gc.lock().pending = Some(hash.into());
        drop(shard);
        false
    }

    /// Clear `pending` and wake waiters (after each deletion and after each
    /// candidate's traversal).
    pub fn clear_pending(&self) {
        let mut gc = self.registry.gc.lock();
        if gc.pending.take().is_some() {
            self.registry.wakeup.notify_all();
        }
    }

    /// Register a root for the duration of this run without waiting (roots
    /// found in `temproots/*` at GC start).
    pub fn add_scoped(&self, path: &StorePath) {
        let hash = path.hash_part();
        self.registry.gc.lock().gc_scoped.push(hash.into());
        self.registry.incr(hash);
    }

    /// Snapshot of every session root, for the GC's root set.
    pub fn session_root_paths(&self) -> BTreeSet<StorePath> {
        let mut out = BTreeSet::new();
        for s in self.registry.sessions.lock().values() {
            out.extend(s.paths.lock().iter().cloned());
        }
        out
    }
}

impl Drop for GcEpoch {
    fn drop(&mut self) {
        let scoped = {
            let mut gc = self.registry.gc.lock();
            gc.pending = None;
            std::mem::take(&mut gc.gc_scoped)
        };
        for h in &scoped {
            self.registry.decr(h);
        }
        let mut gc = self.registry.gc.lock();
        gc.running = false;
        self.registry.wakeup.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    fn sp(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("{}-{n}", "0".repeat(31) + &n[..1])).expect("valid")
    }

    #[test]
    fn session_roots_released_on_drop() {
        let r = TempRootRegistry::new();
        let a = sp("a");
        let s1 = r.session("1");
        let s2 = r.session("2");
        s1.add(&a);
        s2.add(&a);
        assert!(r.is_temp_root(&a));
        drop(s1);
        assert!(r.is_temp_root(&a));
        let mut roots = Roots::new();
        r.session_roots(false, &mut roots);
        assert_eq!(roots[&a].iter().collect::<Vec<_>>(), vec!["{temp:2}"]);
        drop(s2);
        assert!(!r.is_temp_root(&a));
    }

    /// Concern 262: a root registered while a GC runs (a session's or a
    /// hold's) lasts until that run ends, as upstream's `gc-socket`
    /// roots; one registered before or after a run does not outlive its
    /// holder.
    #[test]
    fn roots_taken_during_a_run_last_until_its_end() {
        let r = TempRootRegistry::new();
        let (a, b, c) = (sp("a"), sp("b"), sp("c"));
        let gc = r.begin_gc();
        let s = r.session("x");
        s.add(&a);
        let h = r.hold(&b);
        assert!(!h.deleting());
        drop(s);
        drop(h);
        assert!(gc.check_temp_root_or_pend(&a));
        assert!(gc.check_temp_root_or_pend(&b));
        drop(gc);
        assert!(!r.is_temp_root(&a));
        assert!(!r.is_temp_root(&b));
        // Outside a run: released with the holder.
        let h = r.hold(&c);
        assert!(r.is_temp_root(&c));
        drop(h);
        assert!(!r.is_temp_root(&c));
    }

    #[test]
    fn check_sees_prior_add() {
        let r = TempRootRegistry::new();
        let s = r.session("x");
        let a = sp("a");
        let b = sp("b");
        s.add(&a);
        let gc = r.begin_gc();
        assert!(gc.check_temp_root_or_pend(&a));
        assert!(!gc.check_temp_root_or_pend(&b));
        gc.clear_pending();
    }

    #[test]
    fn add_waits_for_pending_deletion() {
        let r = TempRootRegistry::new();
        let a = sp("a");
        let gc = r.begin_gc();
        assert!(!gc.check_temp_root_or_pend(&a));
        let deleted = Arc::new(AtomicBool::new(false));
        let s = r.session("x");
        let t = {
            let deleted = deleted.clone();
            std::thread::spawn(move || {
                s.add(&a);
                // `add` returned, so the deletion must be over.
                assert!(deleted.load(Ordering::SeqCst));
                s
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        deleted.store(true, Ordering::SeqCst);
        gc.clear_pending();
        let s = t.join().expect("thread");
        // After the deletion the root is visible to the GC.
        assert!(gc.check_temp_root_or_pend(&sp("a")));
        drop(s);
    }

    #[test]
    fn gc_scoped_roots_end_with_epoch() {
        let r = TempRootRegistry::new();
        let a = sp("a");
        r.add_gc_scoped(&a);
        assert!(!r.is_temp_root(&a), "no-op without a GC");
        let gc = r.begin_gc();
        r.add_gc_scoped(&a);
        assert!(r.is_temp_root(&a));
        assert_eq!(gc.number(), 1);
        drop(gc);
        assert!(!r.is_temp_root(&a));
        assert!(!r.gc_running());
    }

    #[test]
    fn one_gc_at_a_time() {
        let r = TempRootRegistry::new();
        let gc = r.begin_gc();
        let r2 = r.clone();
        let t = std::thread::spawn(move || r2.begin_gc().number());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!t.is_finished());
        drop(gc);
        assert_eq!(t.join().expect("thread"), 2);
    }
}

//! Build uids (Decision 26, M7a WP1, `docs/m7-design.md` §2.2): the
//! [`UidBroker`] seam, [`SingleUid`] (every build is the daemon's uid) and
//! [`NewUidMap`] (each sandboxed build gets its own slot of the daemon
//! user's subordinate range).
//!
//! [`NewUidMap`] needs the **anchor** user namespace
//! ([`ekabuild_sandbox::userns`]): `0 → D` and `[B, B + N) → [B, B + N)`,
//! made once with the setuid `newuidmap`. It comes, in this order, from
//!
//! 1. systemd's fd store (an inherited `LISTEN_FDS` entry named
//!    [`ekabuild_sandbox::userns::FD_NAME`]), after a restart;
//! 2. the sibling unit's socket (`build-userns-socket`, Decision 36: the
//!    daemon keeps `NoNewPrivileges`, the sibling runs `newuidmap`);
//! 3. with `build-userns-spawn = true` (rootless and test daemons without
//!    `NoNewPrivileges`): for `--stdio` store servers, a holder left by an
//!    earlier one of this user (`build-userns-hold`,
//!    [`ekabuild_sandbox::userns::adopt_held`]); else `newuidmap` run by
//!    the daemon itself, which (again for `--stdio`) leaves such a holder
//!    for the next one (concern 200: each `--stdio` store server is a new
//!    daemon).
//!
//! Every candidate is checked: exactly the expected maps, root there,
//! `setgroups` allowed. When a process inside the namespace is known (the
//! holder, the sibling, the anchor child) by reading its `/proc` entries
//! ([`ekabuild_sandbox::userns::verify_in`]), otherwise by entering it
//! (`--userns-check`). The ranges are checked
//! against `/etc/subuid` and `/etc/subgid` as nswrapper does
//! (`nswrapper.cc:32-42`): they do not wrap, contain neither the daemon's
//! uid nor its gid, and are granted to the daemon user. A failure is fatal;
//! the daemon never falls back to `single` silently (C.15).
//!
//! **Slots.** `build-subuid-slots` (default `max-jobs + 8`, at most 65536)
//! one-id slots `B + s` in the range's first 65536 ids, then, when
//! `uid-range` is enabled, a 65536-id slot at each later multiple of 65536
//! that fits. The offsets do not depend on the settings, so daemons of one
//! user with different slot counts agree on them. A slot is held by a
//! [`UidLease`] until the helper has handed the build's files back and
//! exited.
//!
//! **Across processes** (concern 239). Every daemon of the user with the
//! same ranges (a socket-activated one, `--stdio` store servers of other
//! stores) shares the slots through [`SlotLocks`]: one lock file per slot,
//! `slot-<offset>`, held with `flock` for the build's lifetime (the helper
//! gets the lock with the anchor and keeps it until it exits), as upstream's
//! `auto-allocate-uids` holds `<state>/userpool2/slot-<n>`
//! (`nix:src/libstore/unix/user-lock.cc`). The kernel drops the lock of a
//! killed holder. The directory is per user, not per store:
//! [`lock_dir`].

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekabuild_sandbox::UID_RANGE_COUNT;
use ekabuild_sandbox::userns::{
    AnchorMaps, FD_NAME, Hold, IdRange, adopt_held, check_anchor, create_anchor_held, find_tool,
    receive_anchor_with_peer, verify_in,
};

/// The uid and gid a build runs as on the host (the first of
/// [`UidLease::count`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildUid {
    pub uid: u32,
    pub gid: u32,
}

/// One build's ids, held until dropped.
pub struct UidLease {
    pub id: BuildUid,
    /// How many consecutive ids from [`Self::id`]: 1, or
    /// [`UID_RANGE_COUNT`] for `uid-range`.
    pub count: u32,
    /// The anchor user namespace for the helper
    /// ([`ekabuild_sandbox::SandboxSpec::userns_fd`]); `None` with
    /// [`SingleUid`].
    pub userns: Option<Arc<OwnedFd>>,
    /// Hands trees left by this slot back to the daemon (when the helper
    /// could not); `None` with [`SingleUid`].
    pub reclaim: Option<Reclaim>,
    /// The slot's lock file, `flock`ed ([`SlotLocks`], concern 239): passed
    /// to the helper with the anchor, so the slot stays taken for other
    /// daemons of the user until the helper has exited too.
    pub slot_lock: Option<Arc<OwnedFd>>,
    release: Option<Box<dyn FnOnce() + Send + Sync>>,
}

/// Hands files owned by a range of build ids back to the daemon, through
/// the helper's `--userns-chown` in the anchor namespace (concern 182):
/// the daemon cannot delete slot-owned files in slot-owned directories.
#[derive(Debug, Clone)]
pub struct Reclaim {
    helper: PathBuf,
    anchor: Arc<OwnedFd>,
    ids: ReclaimIds,
}

#[derive(Debug, Clone)]
enum ReclaimIds {
    /// One lease's ids.
    Lease { uid: u32, gid: u32, count: u32 },
    /// Every id of the range that no other process holds a slot of
    /// ([`UidBroker::reclaim_any`]).
    Idle(Arc<Pool>),
}

impl Reclaim {
    /// `chown` every entry of the trees `paths` owned by the ids back to
    /// the daemon. Missing paths are skipped.
    pub fn run(&self, paths: &[&Path]) -> Result<(), String> {
        let reclaim = |uid, gid, count| {
            ekabuild_sandbox::userns::reclaim(&self.helper, &self.anchor, uid, gid, count, paths)
        };
        match &self.ids {
            ReclaimIds::Lease { uid, gid, count } => reclaim(*uid, *gid, *count),
            ReclaimIds::Idle(pool) => {
                // No slot is taken while the gate is held; slots another
                // process holds now are left alone (their builds may be
                // running), this process's own are not.
                let _gate = pool.locks.gate_exclusive()?;
                let ours = pool.slots.lock().used_offsets();
                let busy = pool.locks.held_elsewhere(&ours)?;
                for (start, len) in idle_runs(pool.count, &busy) {
                    reclaim(pool.uids.base + start, pool.gids.base + start, len)?;
                }
                Ok(())
            }
        }
    }

    /// `remove(path)`; if that fails, reclaim the tree and try once more.
    pub fn remove_with<E: std::fmt::Display>(
        this: Option<&Self>,
        path: &Path,
        remove: impl Fn(&Path) -> Result<(), E>,
    ) -> Result<(), String> {
        match remove(path) {
            Ok(()) => Ok(()),
            Err(first) => {
                let Some(r) = this else {
                    return Err(first.to_string());
                };
                r.run(&[path]).map_err(|e| format!("{first}; then {e}"))?;
                remove(path).map_err(|e| e.to_string())
            }
        }
    }
}

impl std::fmt::Debug for UidLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UidLease")
            .field("id", &self.id)
            .field("count", &self.count)
            .field("userns", &self.userns.is_some())
            .finish()
    }
}

impl UidLease {
    /// The daemon's own ids, with no namespace.
    pub fn daemon() -> Self {
        Self {
            id: BuildUid {
                uid: rustix::process::geteuid().as_raw(),
                gid: rustix::process::getegid().as_raw(),
            },
            count: 1,
            userns: None,
            reclaim: None,
            slot_lock: None,
            release: None,
        }
    }
}

impl Drop for UidLease {
    fn drop(&mut self) {
        // The lock first: a waiter of this process woken by the release
        // finds the slot free for every process (unless the helper still
        // holds it).
        drop(self.slot_lock.take());
        if let Some(r) = self.release.take() {
            r();
        }
    }
}

/// Where build uids come from (Decision 26). Later: `PrivHelper`.
pub trait UidBroker: Send + Sync + std::fmt::Debug + 'static {
    /// Ids for one sandboxed build (`uid_range`: 65536 of them); released
    /// when the lease is dropped.
    fn acquire(&self, uid_range: bool) -> Result<UidLease, String>;
    /// Ids for a build without the namespace sandbox. It runs as the
    /// daemon: nothing else could write the store.
    fn acquire_unsandboxed(&self) -> Result<UidLease, String> {
        Ok(UidLease::daemon())
    }
    /// `canonicalisePathMetaData`'s uid range for outputs: `None` accepts
    /// any owner (upstream without build users).
    fn uid_range(&self, lease: &UidLease) -> Option<(u32, u32)> {
        let _ = lease;
        None
    }
    /// Hands back files owned by **any** build slot (e.g. a chroot left by
    /// an earlier build of the same derivation whose helper was killed).
    fn reclaim_any(&self) -> Option<Reclaim> {
        None
    }
}

/// Every build runs as the daemon's own uid (upstream single-user mode).
#[derive(Debug, Clone, Copy, Default)]
pub struct SingleUid;

impl UidBroker for SingleUid {
    fn acquire(&self, uid_range: bool) -> Result<UidLease, String> {
        if uid_range {
            // Upstream: "feature 'uid-range' requires the setting
            // 'auto-allocate-uids' to be enabled" (`chroot.cc`).
            return Err(UID_RANGE_NEEDS_SUBUID.to_owned());
        }
        Ok(UidLease::daemon())
    }
}

/// Why `uid-range` is refused with [`SingleUid`].
pub const UID_RANGE_NEEDS_SUBUID: &str = "feature 'uid-range' requires the setting \
     'build-uid-broker' to be 'subuid' (one daemon uid cannot provide 65536 build ids)";

// ---------------------------------------------------------------------------
// /etc/subuid
// ---------------------------------------------------------------------------

/// The ranges `/etc/subuid` (or `/etc/subgid`) grants to the user `name`
/// with id `id` (lines `owner:base:count`, owner by name or number, as
/// shadow's `getsubids`). Malformed lines and comments are skipped.
pub fn granted_ranges(text: &str, name: &str, id: u32) -> Vec<IdRange> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut f = l.trim().splitn(3, ':');
            let owner = f.next()?;
            if owner != name && owner.parse::<u32>().ok() != Some(id) {
                return None;
            }
            let base = f.next()?.trim().parse().ok()?;
            let count = f.next()?.trim().parse().ok()?;
            Some(IdRange { base, count })
        })
        .collect()
}

/// nswrapper's startup checks for one range (`what` is `uid` or `gid`):
/// non-empty, no wrap, does not contain `own` (the daemon's id) or 0, and
/// lies within one granted range.
pub fn check_range(
    range: IdRange,
    granted: &[IdRange],
    own: u32,
    what: &str,
) -> Result<(), String> {
    if range.count == 0 {
        return Err(format!("the sub{what} range {range} is empty"));
    }
    let Some(end) = range.end().filter(|e| *e < u32::MAX) else {
        return Err(format!("the sub{what} range {range} wraps around"));
    };
    if range.contains(own) || range.base == 0 {
        return Err(format!(
            "the sub{what} range {range} contains the daemon's {what} {own} or 0"
        ));
    }
    let inside = granted
        .iter()
        .any(|g| g.base <= range.base && g.end().is_some_and(|ge| end <= ge));
    if !inside {
        return Err(format!(
            "the sub{what} range {range} is not granted to the daemon user in /etc/sub{what}"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Slots
// ---------------------------------------------------------------------------

/// Where the slots lie in the range: `narrow` one-id slots at offsets
/// `0..narrow`, then `wide` 65536-id slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotLayout {
    pub narrow: u32,
    pub wide: u32,
}

impl SlotLayout {
    /// `narrow` one-id slots at the start of a range of `count` ids, plus
    /// (if `wide`) a 65536-id slot at every later multiple of 65536 that
    /// fits. Fixed offsets (not "after the narrow slots"): another daemon
    /// of the user may use a different `narrow` on the same range
    /// (concern 239).
    pub fn new(count: u32, narrow: u32, wide: bool) -> Result<Self, String> {
        if narrow == 0 {
            return Err("build-subuid-slots must be at least 1".to_owned());
        }
        if narrow > UID_RANGE_COUNT {
            return Err(format!(
                "build-subuid-slots must be at most {UID_RANGE_COUNT}, not {narrow}"
            ));
        }
        if narrow > count {
            return Err(format!(
                "{narrow} build slots do not fit in a subordinate range of {count} ids"
            ));
        }
        let wide = if wide {
            (count / UID_RANGE_COUNT).saturating_sub(1)
        } else {
            0
        };
        Ok(Self { narrow, wide })
    }

    /// The offset of a slot from the range's base.
    pub fn offset(&self, slot: Slot) -> u32 {
        match slot {
            Slot::Narrow(i) => i,
            Slot::Wide(j) => (j + 1) * UID_RANGE_COUNT,
        }
    }
}

/// How many ids the slot at `offset` covers (the layout's fixed offsets:
/// one below 65536, 65536 from there).
fn slot_len(offset: u32) -> u32 {
    if offset < UID_RANGE_COUNT {
        1
    } else {
        UID_RANGE_COUNT
    }
}

/// The runs `(offset, count)` of `[0, count)` outside the slots at the
/// offsets `busy`.
fn idle_runs(count: u32, busy: &[u32]) -> Vec<(u32, u32)> {
    let mut busy: Vec<(u32, u32)> = busy.iter().map(|&o| (o, slot_len(o))).collect();
    busy.sort_unstable();
    let mut runs = Vec::new();
    let mut at = 0u32;
    for (o, len) in busy {
        if o > at {
            runs.push((at, o.min(count) - at));
        }
        at = at.max(o.saturating_add(len));
        if at >= count {
            break;
        }
    }
    if at < count {
        runs.push((at, count - at));
    }
    runs
}

/// One slot of a [`SlotLayout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Narrow(u32),
    Wide(u32),
}

/// Which slots are in use.
#[derive(Debug)]
pub struct Slots {
    layout: SlotLayout,
    narrow: Vec<bool>,
    wide: Vec<bool>,
}

impl Slots {
    pub fn new(layout: SlotLayout) -> Self {
        Self {
            layout,
            narrow: vec![false; layout.narrow as usize],
            wide: vec![false; layout.wide as usize],
        }
    }

    /// The lowest free slot of the kind, marked used.
    pub fn allocate(&mut self, wide: bool) -> Option<Slot> {
        let slot = self.free(wide).next()?;
        self.take(slot);
        Some(slot)
    }

    /// The free slots of the kind, lowest first.
    pub fn free(&self, wide: bool) -> impl Iterator<Item = Slot> + '_ {
        let v = if wide { &self.wide } else { &self.narrow };
        v.iter()
            .enumerate()
            .filter(|(_, u)| !**u)
            .filter_map(move |(i, _)| {
                let i = u32::try_from(i).ok()?;
                Some(if wide { Slot::Wide(i) } else { Slot::Narrow(i) })
            })
    }

    /// Mark `slot` used.
    pub fn take(&mut self, slot: Slot) {
        let (v, i) = match slot {
            Slot::Narrow(i) => (&mut self.narrow, i),
            Slot::Wide(i) => (&mut self.wide, i),
        };
        if let Some(u) = v.get_mut(i as usize) {
            *u = true;
        }
    }

    /// The offsets of the slots in use.
    pub fn used_offsets(&self) -> Vec<u32> {
        let narrow = self
            .narrow
            .iter()
            .enumerate()
            .map(|(i, u)| (Slot::Narrow(i as u32), u));
        let wide = self
            .wide
            .iter()
            .enumerate()
            .map(|(i, u)| (Slot::Wide(i as u32), u));
        narrow
            .chain(wide)
            .filter(|(_, u)| **u)
            .map(|(s, _)| self.layout.offset(s))
            .collect()
    }

    pub fn release(&mut self, slot: Slot) {
        let (v, i) = match slot {
            Slot::Narrow(i) => (&mut self.narrow, i),
            Slot::Wide(i) => (&mut self.wide, i),
        };
        if let Some(u) = v.get_mut(i as usize) {
            *u = false;
        }
    }

    pub fn in_use(&self) -> usize {
        self.narrow.iter().chain(&self.wide).filter(|u| **u).count()
    }

    pub fn layout(&self) -> SlotLayout {
        self.layout
    }
}

// ---------------------------------------------------------------------------
// The broker
// ---------------------------------------------------------------------------

/// [`NewUidMap`]'s configuration (the `build-*` settings).
#[derive(Debug, Clone)]
pub struct SubUidConfig {
    /// The `ekabuild-sandbox` helper.
    pub helper: PathBuf,
    /// `build-subuid-range`/`build-subgid-range`; `None`: the daemon user's
    /// first range in `/etc/subuid`/`/etc/subgid`.
    pub uids: Option<IdRange>,
    pub gids: Option<IdRange>,
    /// One-id slots (`build-subuid-slots`, default `max-jobs + 8`).
    pub slots: u32,
    /// Also 65536-id slots (`uid-range` in `system-features`).
    pub uid_range: bool,
    /// The sibling unit's socket (`build-userns-socket`).
    pub socket: Option<PathBuf>,
    /// May run `newuidmap` itself (`build-userns-spawn`).
    pub spawn: bool,
    /// With [`Self::spawn`]: how long a holder serves the anchor to later
    /// daemons of this user after its last one (`build-userns-hold`, in
    /// seconds; zero: no holder). The socket is
    /// [`ekabuild_sandbox::userns::hold_socket`]'s.
    pub hold: Duration,
    /// `/etc/subuid` and `/etc/subgid` (tests use others).
    pub subuid_file: PathBuf,
    pub subgid_file: PathBuf,
    /// The slot locks' directory for these ranges ([`SlotLocks`]); `None`:
    /// [`lock_dir`] (tests set it).
    pub lock_dir: Option<PathBuf>,
    /// The last resort of [`lock_dir`]: the ekabuild state dir (this
    /// store's daemons only).
    pub state_dir: Option<PathBuf>,
}

impl SubUidConfig {
    pub fn new(helper: PathBuf) -> Self {
        Self {
            helper,
            uids: None,
            gids: None,
            slots: 9,
            uid_range: false,
            socket: None,
            spawn: false,
            hold: Duration::ZERO,
            subuid_file: "/etc/subuid".into(),
            subgid_file: "/etc/subgid".into(),
            lock_dir: None,
            state_dir: None,
        }
    }
}

/// How long a build waits for a free uid slot before failing.
const SLOT_WAIT: Duration = Duration::from_secs(60);
/// How often a waiting build looks again: a slot another process frees
/// signals nothing here.
const SLOT_POLL: Duration = Duration::from_millis(100);

// ---------------------------------------------------------------------------
// Slot locks across processes (concern 239)
// ---------------------------------------------------------------------------

/// The lock files of one subordinate range's slots, shared by every daemon
/// of the user (concern 239; upstream's `userpool2`,
/// `nix:src/libstore/unix/user-lock.cc`): `slot-<offset>` is `flock`ed
/// exclusively by the holder of the slot at `offset` (an open file
/// description: the daemon's lease and the helper's copy of it). `gate` is
/// held shared for the moment a slot is taken, and exclusively by
/// [`UidBroker::reclaim_any`]'s hand-back, so that no slot is taken in its
/// middle. Lock files are never removed (as upstream's): removing one
/// could split the lock between two inodes.
#[derive(Debug)]
pub struct SlotLocks {
    dir: PathBuf,
    /// This process's gate fd, locked shared only under the slot table's
    /// mutex.
    gate: OwnedFd,
}

const GATE: &str = "gate";

fn open_lock(path: &Path) -> Result<OwnedFd, String> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("opening the build slot lock '{}': {e}", path.display()))
}

/// `flock(op)`, retried on `EINTR`; `Ok(false)` when it would block.
fn flock(fd: impl AsFd, op: rustix::fs::FlockOperation) -> std::io::Result<bool> {
    loop {
        match rustix::fs::flock(fd.as_fd(), op) {
            Ok(()) => return Ok(true),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Create `dir` (0700) and check that it is a directory of this user that
/// nobody else can write.
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    let me = rustix::process::geteuid().as_raw();
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("'{}': {e}", dir.display()))?;
    if !m.is_dir() || m.uid() != me || m.mode() & 0o022 != 0 {
        return Err(format!(
            "'{}' is not a directory of uid {me} that only it can write",
            dir.display()
        ));
    }
    Ok(())
}

impl SlotLocks {
    /// The locks in `dir` (created 0700; it must be this user's alone).
    pub fn open(dir: &Path) -> Result<Self, String> {
        private_dir(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
            gate: open_lock(&dir.join(GATE))?,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn slot_file(&self, offset: u32) -> PathBuf {
        self.dir.join(format!("slot-{offset}"))
    }

    /// The slot at `offset`, locked; `None` while another holder has it.
    pub fn try_lock(&self, offset: u32) -> Result<Option<OwnedFd>, String> {
        let path = self.slot_file(offset);
        let fd = open_lock(&path)?;
        match flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(true) => Ok(Some(fd)),
            Ok(false) => Ok(None),
            Err(e) => Err(format!("locking '{}': {e}", path.display())),
        }
    }

    /// Hold the gate shared (`Ok(false)`: a hand-back holds it).
    fn gate_shared(&self) -> Result<bool, String> {
        flock(
            &self.gate,
            rustix::fs::FlockOperation::NonBlockingLockShared,
        )
        .map_err(|e| format!("locking '{}': {e}", self.dir.join(GATE).display()))
    }

    fn gate_release(&self) {
        let _ = flock(&self.gate, rustix::fs::FlockOperation::Unlock);
    }

    /// The gate, held exclusively until the fd is dropped: waits for slots
    /// being taken right now, and keeps any more from being taken.
    fn gate_exclusive(&self) -> Result<OwnedFd, String> {
        let path = self.dir.join(GATE);
        let fd = open_lock(&path)?;
        flock(&fd, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| format!("locking '{}': {e}", path.display()))?;
        Ok(fd)
    }

    /// The offsets of the slots that another holder (another process, or
    /// another lease's fd of this one) has locked now, except `skip`.
    pub fn held_elsewhere(&self, skip: &[u32]) -> Result<Vec<u32>, String> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| format!("reading '{}': {e}", self.dir.display()))?;
        let mut held = Vec::new();
        for e in entries {
            let e = e.map_err(|e| format!("reading '{}': {e}", self.dir.display()))?;
            let Some(offset) = e
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("slot-"))
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            if skip.contains(&offset) {
                continue;
            }
            // Probing takes the lock for a moment; the caller holds the
            // gate, so nobody is trying to take a slot meanwhile.
            if self.try_lock(offset)?.is_none() {
                held.push(offset);
            }
        }
        Ok(held)
    }
}

/// The directory of the slot locks of the ranges `uids` and `gids` for this
/// user (concern 239): the same for every daemon of the user, whatever its
/// store, environment or session. The first usable of
///
/// 1. `<home>/.local/state/ekabuild/uid-slots/<ranges>`, `<home>` from
///    `/etc/passwd` (else `$HOME`): the NixOS module's `ekabuild` user has
///    its home in the ekabuild state dir, a mode C user their own;
/// 2. `$XDG_RUNTIME_DIR/ekabuild/uid-slots/<ranges>` (else
///    `/run/user/<uid>/…`), when private;
/// 3. `<state_dir>/uid-slots/<ranges>`: only this store's daemons (a
///    warning).
///
/// Upstream keeps `userpool2` in the state dir, as its daemon runs as root
/// on one store.
pub fn lock_dir(
    uids: IdRange,
    gids: IdRange,
    state_dir: Option<&Path>,
) -> Result<SlotLocks, String> {
    use std::os::unix::fs::MetadataExt;
    let ranges = format!("{}-{}-{}-{}", uids.base, uids.count, gids.base, gids.count);
    let me = rustix::process::geteuid().as_raw();
    let home = home_dir(me).or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let mut tried = Vec::new();
    if let Some(home) = home.filter(|h| h.is_absolute()) {
        // Only a home of this user: never create `.local` in someone
        // else's (`/var/empty`, `/`).
        let owned = std::fs::metadata(&home).is_ok_and(|m| m.is_dir() && m.uid() == me);
        if owned {
            let dir = home.join(".local/state/ekabuild/uid-slots");
            match private_dir(&dir).and_then(|()| SlotLocks::open(&dir.join(&ranges))) {
                Ok(l) => return Ok(l),
                Err(e) => tried.push(e),
            }
        } else {
            tried.push(format!("the home '{}' is not this user's", home.display()));
        }
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{me}")));
    let private = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.is_dir() && m.uid() == me && m.mode() & 0o077 == 0)
    };
    if runtime.is_absolute() && private(&runtime) {
        let dir = runtime.join("ekabuild/uid-slots");
        match private_dir(&dir).and_then(|()| SlotLocks::open(&dir.join(&ranges))) {
            Ok(l) => return Ok(l),
            Err(e) => tried.push(e),
        }
    }
    let Some(state) = state_dir else {
        return Err(format!(
            "no directory for the build slot locks ({})",
            tried.join("; ")
        ));
    };
    let dir = state.join("uid-slots");
    private_dir(&dir)
        .and_then(|()| SlotLocks::open(&dir.join(&ranges)))
        .inspect(|l| {
            tracing::warn!(
                "build slot locks in '{}' ({}): ekabuildd processes of this user on other \
                 stores do not see them and may run builds in the same uid",
                l.dir().display(),
                tried.join("; ")
            );
        })
}

/// The home of user `uid` in `/etc/passwd`, if any.
fn home_dir(uid: u32) -> Option<PathBuf> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 5 && f[2].parse::<u32>().ok() == Some(uid)).then(|| PathBuf::from(f[5]))
    })
}

/// Where the anchor came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorSource {
    /// systemd's fd store.
    Inherited,
    /// The sibling unit's socket.
    Sibling(PathBuf),
    /// `newuidmap` run by this process.
    Spawned,
    /// A holder left by an earlier daemon of this user (its socket).
    Held(PathBuf),
}

/// The slots of one [`NewUidMap`]: this process's table and the locks
/// shared with the user's other daemons.
#[derive(Debug)]
struct Pool {
    slots: parking_lot::Mutex<Slots>,
    /// Signalled when a slot of this process is released.
    freed: parking_lot::Condvar,
    locks: SlotLocks,
    uids: IdRange,
    gids: IdRange,
    /// Ids in both ranges.
    count: u32,
}

impl Pool {
    fn new(layout: SlotLayout, locks: SlotLocks, uids: IdRange, gids: IdRange) -> Self {
        Self {
            slots: parking_lot::Mutex::new(Slots::new(layout)),
            freed: parking_lot::Condvar::new(),
            locks,
            uids,
            gids,
            count: uids.count.min(gids.count),
        }
    }

    /// The lowest slot of the kind that is free here and in every other
    /// process, taken and locked; `None` if there is none now.
    fn take(&self, s: &mut Slots, wide: bool) -> Result<Option<(Slot, OwnedFd)>, String> {
        if !self.locks.gate_shared()? {
            return Ok(None);
        }
        let layout = s.layout();
        let got = (|| {
            for slot in s.free(wide).collect::<Vec<_>>() {
                if let Some(fd) = self.locks.try_lock(layout.offset(slot))? {
                    s.take(slot);
                    return Ok(Some((slot, fd)));
                }
            }
            Ok(None)
        })();
        self.locks.gate_release();
        got
    }
}

/// Per-build subuids through one anchor namespace (M7a).
pub struct NewUidMap {
    helper: PathBuf,
    anchor: Arc<OwnedFd>,
    uids: IdRange,
    gids: IdRange,
    daemon: BuildUid,
    pool: Arc<Pool>,
    /// How long [`UidBroker::acquire`] waits for a free slot: a finished
    /// build's slot is released only once its helper has exited, which can
    /// lag behind the job token that admits the next build, and another
    /// daemon of the user may hold slots too.
    wait: Duration,
    source: AnchorSource,
}

impl std::fmt::Debug for NewUidMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewUidMap")
            .field("uids", &self.uids)
            .field("gids", &self.gids)
            .field("layout", &self.layout())
            .field("locks", &self.pool.locks.dir())
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// The name of user `uid` in `/etc/passwd`, if any (for `/etc/subuid`
/// lines by name).
fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_owned())
    })
}

fn granted_in(file: &Path, name: &str, id: u32) -> Result<Vec<IdRange>, String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    Ok(granted_ranges(&text, name, id))
}

impl NewUidMap {
    /// Check the ranges, get the anchor (see the module docs) and lay out
    /// the slots. `inherited`: an fd from systemd's fd store.
    pub fn open(cfg: &SubUidConfig, inherited: Option<OwnedFd>) -> Result<Self, String> {
        let daemon = UidLease::daemon().id;
        let name = user_name(daemon.uid).unwrap_or_default();
        // Both files name the user (by name or uid); the gid range must
        // not contain the daemon's gid.
        let pick = |configured: Option<IdRange>, file: &Path, own: u32, what: &str| {
            let granted = granted_in(file, &name, daemon.uid)?;
            let range = match configured {
                Some(r) => r,
                None => *granted.first().ok_or_else(|| {
                    format!(
                        "build-uid-broker = subuid, but {} grants no range to {name} ({})",
                        file.display(),
                        daemon.uid
                    )
                })?,
            };
            check_range(range, &granted, own, what)?;
            Ok::<_, String>(range)
        };
        let uids = pick(cfg.uids, &cfg.subuid_file, daemon.uid, "uid")?;
        let gids = pick(cfg.gids, &cfg.subgid_file, daemon.gid, "gid")?;
        let layout = SlotLayout::new(uids.count.min(gids.count), cfg.slots, cfg.uid_range)?;
        let locks = match &cfg.lock_dir {
            Some(d) => SlotLocks::open(d)?,
            None => lock_dir(uids, gids, cfg.state_dir.as_deref())?,
        };
        let maps = AnchorMaps::new(daemon.uid, daemon.gid, uids, gids);
        let (anchor, source) = acquire_anchor(cfg, &maps, inherited)?;
        Ok(Self {
            helper: cfg.helper.clone(),
            anchor,
            uids,
            gids,
            daemon,
            pool: Arc::new(Pool::new(layout, locks, uids, gids)),
            wait: SLOT_WAIT,
            source,
        })
    }

    /// The anchor namespace fd.
    pub fn anchor(&self) -> &Arc<OwnedFd> {
        &self.anchor
    }

    pub fn source(&self) -> &AnchorSource {
        &self.source
    }

    pub fn ranges(&self) -> (IdRange, IdRange) {
        (self.uids, self.gids)
    }

    pub fn layout(&self) -> SlotLayout {
        self.pool.slots.lock().layout()
    }

    /// Slots this process uses now.
    pub fn in_use(&self) -> usize {
        self.pool.slots.lock().in_use()
    }

    /// The slot locks' directory.
    pub fn lock_dir(&self) -> &Path {
        self.pool.locks.dir()
    }

    /// Put the anchor into systemd's fd store (`FDNAME=ekabuild-userns`),
    /// so a restart finds it in `LISTEN_FDS` and needs neither the sibling
    /// nor `newuidmap`. `Ok(false)`: not under systemd.
    pub fn keep_in_fd_store(&self) -> Result<bool, String> {
        use std::os::fd::AsFd;
        ekabuild_sys::notify::notify_with_fds(
            &ekabuild_sys::notify::fd_store_message(FD_NAME),
            &[self.anchor.as_fd()],
        )
        .map_err(|e| format!("sending the build user namespace to systemd's fd store: {e}"))
    }
}

/// The anchor from the first source that yields one with `maps`.
fn acquire_anchor(
    cfg: &SubUidConfig,
    maps: &AnchorMaps,
    inherited: Option<OwnedFd>,
) -> Result<(Arc<OwnedFd>, AnchorSource), String> {
    let mut tried = Vec::new();
    let check = |fd: OwnedFd| {
        let fd = Arc::new(fd);
        check_anchor(&cfg.helper, &fd, maps).map(|()| fd)
    };
    if let Some(fd) = inherited {
        match check(fd) {
            Ok(fd) => return Ok((fd, AnchorSource::Inherited)),
            // E.g. the ranges changed since it was stored.
            Err(e) => tried.push(format!("the inherited '{FD_NAME}' fd: {e}")),
        }
    }
    if let Some(sock) = &cfg.socket {
        // The sibling serves from inside the namespace: read its maps;
        // one that does not (an older one) is entered instead.
        let got = receive_anchor_with_peer(sock, Duration::from_secs(30)).and_then(|(fd, pid)| {
            match verify_in(pid, &fd, maps) {
                Ok(()) => Ok(Arc::new(fd)),
                Err(_) => check(fd),
            }
        });
        match got {
            Ok(fd) => return Ok((fd, AnchorSource::Sibling(sock.clone()))),
            Err(e) => tried.push(format!("build-userns-socket '{}': {e}", sock.display())),
        }
    }
    if cfg.spawn {
        let hold = (!cfg.hold.is_zero())
            .then(|| ekabuild_sandbox::userns::hold_socket(maps))
            .flatten()
            .map(|socket| Hold {
                socket,
                idle: cfg.hold,
            });
        if let Some(h) = &hold {
            match adopt_held(&h.socket, maps) {
                Ok(fd) => return Ok((Arc::new(fd), AnchorSource::Held(h.socket.clone()))),
                // None yet, or one that idled out: make a new one.
                Err(e) => tracing::debug!("no build user namespace holder: {e}"),
            }
        }
        let tools = find_tool("newuidmap").zip(find_tool("newgidmap"));
        match tools {
            None => tried.push("build-userns-spawn: newuidmap/newgidmap not found".to_owned()),
            // Checked on the anchor child (`verify_in`).
            Some((u, g)) => match create_anchor_held(&cfg.helper, maps, &u, &g, hold.as_ref()) {
                Ok((fd, held)) => {
                    if let Some(e) = held {
                        tracing::info!("build user namespace: {e}");
                    }
                    return Ok((Arc::new(fd), AnchorSource::Spawned));
                }
                Err(e) => tried.push(format!("build-userns-spawn: {e}")),
            },
        }
    }
    if tried.is_empty() {
        tried.push(
            "no source configured: set build-userns-socket (the sibling unit) or \
             build-userns-spawn = true"
                .to_owned(),
        );
    }
    Err(format!(
        "build-uid-broker = subuid: no build user namespace ({})",
        tried.join("; ")
    ))
}

impl UidBroker for NewUidMap {
    fn acquire(&self, uid_range: bool) -> Result<UidLease, String> {
        let pool = &self.pool;
        let deadline = Instant::now() + self.wait;
        let (slot, lock, layout) = {
            let mut s = pool.slots.lock();
            let layout = s.layout();
            let kind_exists = if uid_range {
                layout.wide
            } else {
                layout.narrow
            } > 0;
            loop {
                if kind_exists && let Some((slot, lock)) = pool.take(&mut s, uid_range)? {
                    break (Some(slot), Some(lock), layout);
                }
                let now = Instant::now();
                if !kind_exists || now >= deadline {
                    break (None, None, layout);
                }
                // Woken by a release here; slots of other processes are
                // polled.
                pool.freed.wait_until(&mut s, deadline.min(now + SLOT_POLL));
            }
        };
        let (Some(slot), Some(lock)) = (slot, lock) else {
            return Err(if uid_range && layout.wide == 0 {
                "no 65536-id build slots: 'uid-range' needs it in system-features and a \
                 subordinate range of at least 131072 ids"
                    .to_owned()
            } else {
                "all build uid slots are in use (raise build-subuid-slots; other ekabuildd \
                 processes of this user share them)"
                    .to_owned()
            });
        };
        let off = layout.offset(slot);
        let count = if uid_range { UID_RANGE_COUNT } else { 1 };
        let pool = Arc::clone(&self.pool);
        Ok(UidLease {
            id: BuildUid {
                uid: self.uids.base + off,
                gid: self.gids.base + off,
            },
            count,
            userns: Some(Arc::clone(&self.anchor)),
            reclaim: Some(Reclaim {
                helper: self.helper.clone(),
                anchor: Arc::clone(&self.anchor),
                ids: ReclaimIds::Lease {
                    uid: self.uids.base + off,
                    gid: self.gids.base + off,
                    count,
                },
            }),
            slot_lock: Some(Arc::new(lock)),
            release: Some(Box::new(move || {
                pool.slots.lock().release(slot);
                pool.freed.notify_one();
            })),
        })
    }

    /// After the helper's hand-back every legitimate entry of an output is
    /// the daemon's; anything else (made by another id, or linked in) is
    /// rejected as upstream rejects owners outside the build user's range.
    fn uid_range(&self, _lease: &UidLease) -> Option<(u32, u32)> {
        Some((self.daemon.uid, self.daemon.uid))
    }

    /// Every id of the range except the slots other processes hold now
    /// (concern 239: their builds may be running); this process's own
    /// slots are included, as before.
    fn reclaim_any(&self) -> Option<Reclaim> {
        Some(Reclaim {
            helper: self.helper.clone(),
            anchor: Arc::clone(&self.anchor),
            ids: ReclaimIds::Idle(Arc::clone(&self.pool)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(base: u32, count: u32) -> IdRange {
        IdRange { base, count }
    }

    #[test]
    fn subid_files() {
        let text = "# comment\n\
                    jon:100000:65536\n\
                    alice:165536:65536\n\
                    1000:300000:10\n\
                    bad line\n\
                    jon:x:1\n\
                    ekabuild:1000000:8388608\n";
        assert_eq!(
            granted_ranges(text, "jon", 1000),
            vec![r(100_000, 65536), r(300_000, 10)]
        );
        assert_eq!(granted_ranges(text, "alice", 1001), vec![r(165_536, 65536)]);
        assert_eq!(
            granted_ranges(text, "ekabuild", 999),
            vec![r(1_000_000, 8_388_608)]
        );
        assert!(granted_ranges(text, "bob", 1002).is_empty());
    }

    #[test]
    fn range_checks() {
        let granted = [r(100_000, 65536)];
        assert!(check_range(r(100_000, 65536), &granted, 1000, "uid").is_ok());
        assert!(check_range(r(100_010, 100), &granted, 1000, "uid").is_ok());
        let err = |range, own| check_range(range, &granted, own, "uid").unwrap_err();
        assert!(err(r(100_000, 65537), 1000).contains("not granted"));
        assert!(err(r(99_999, 10), 1000).contains("not granted"));
        assert!(err(r(100_000, 0), 1000).contains("empty"));
        assert!(err(r(u32::MAX - 5, 10), 1000).contains("wraps"));
        assert!(err(r(u32::MAX - 10, 10), 1000).contains("wraps"));
        assert!(err(r(100_000, 100), 100_050).contains("contains the daemon's"));
        assert!(err(r(0, 100), 1000).contains("contains"));
        assert!(
            check_range(r(1000, 10), &[r(0, 1_000_000)], 1005, "gid")
                .unwrap_err()
                .contains("gid 1005")
        );
    }

    #[test]
    fn slot_layout() {
        let l = SlotLayout::new(65536, 16, false).unwrap();
        assert_eq!(
            l,
            SlotLayout {
                narrow: 16,
                wide: 0
            }
        );
        // A 2^23 range (the module's) with uid-range: wide slots at the
        // multiples of 65536, whatever the narrow count (concern 239).
        let l = SlotLayout::new(1 << 23, 16, true).unwrap();
        assert_eq!(l.wide, (1 << 23) / 65536 - 1);
        assert_eq!(l.offset(Slot::Narrow(3)), 3);
        assert_eq!(l.offset(Slot::Wide(0)), 65536);
        assert_eq!(l.offset(Slot::Wide(2)), 3 * 65536);
        let other = SlotLayout::new(1 << 23, 40, true).unwrap();
        assert_eq!(other.wide, l.wide);
        assert_eq!(other.offset(Slot::Wide(2)), l.offset(Slot::Wide(2)));
        // The last wide slot ends inside the range.
        assert_eq!(l.offset(Slot::Wide(l.wide - 1)) + 65536, 1 << 23);
        assert!(SlotLayout::new(10, 11, false).is_err());
        assert!(SlotLayout::new(10, 0, false).is_err());
        assert!(SlotLayout::new(1 << 23, 65537, false).is_err());
        assert_eq!(SlotLayout::new(65536, 16, true).unwrap().wide, 0);
        assert_eq!(SlotLayout::new(65536 + 16, 16, true).unwrap().wide, 0);
        assert_eq!(SlotLayout::new(2 * 65536, 16, true).unwrap().wide, 1);
    }

    #[test]
    fn slot_allocation() {
        let mut s = Slots::new(SlotLayout { narrow: 3, wide: 1 });
        assert_eq!(s.allocate(false), Some(Slot::Narrow(0)));
        assert_eq!(s.allocate(false), Some(Slot::Narrow(1)));
        assert_eq!(s.allocate(true), Some(Slot::Wide(0)));
        assert_eq!(s.allocate(true), None);
        assert_eq!(s.allocate(false), Some(Slot::Narrow(2)));
        assert_eq!(s.allocate(false), None);
        assert_eq!(s.in_use(), 4);
        s.release(Slot::Narrow(1));
        assert_eq!(s.allocate(false), Some(Slot::Narrow(1)));
        s.release(Slot::Wide(0));
        assert_eq!(s.allocate(true), Some(Slot::Wide(0)));
        // Releasing an unknown slot is harmless.
        s.release(Slot::Narrow(99));
    }

    #[test]
    fn leases_release_their_slot() {
        let dir = tempfile::tempdir().unwrap();
        let mut broker = test_broker(dir.path(), 1, false, TEST_WAIT);
        let a = broker.acquire(false).unwrap();
        assert_eq!(
            a.id,
            BuildUid {
                uid: 100_000,
                gid: 200_000
            }
        );
        assert_eq!(a.count, 1);
        assert!(a.userns.is_some());
        assert!(busy(&mut broker, false).contains("in use"));
        assert!(busy(&mut broker, true).contains("uid-range"));
        assert_eq!(broker.uid_range(&a), Some((1000, 1000)));
        drop(a);
        assert_eq!(broker.in_use(), 0);
        assert!(broker.acquire(false).is_ok());
    }

    /// How long the tests' brokers wait for a slot: a lock closed here can
    /// stay held for a moment by a child that another test thread forks
    /// (until it `exec`s), as in the daemon.
    const TEST_WAIT: Duration = Duration::from_secs(10);

    /// The error of an acquisition that must fail now.
    fn busy(b: &mut NewUidMap, wide: bool) -> String {
        let wait = std::mem::replace(&mut b.wait, Duration::ZERO);
        let e = b.acquire(wide).unwrap_err();
        b.wait = wait;
        e
    }

    /// `f` becomes true within [`TEST_WAIT`].
    fn eventually(f: impl Fn() -> bool) -> bool {
        let t0 = Instant::now();
        while !f() {
            if t0.elapsed() > TEST_WAIT {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// A broker on the slot locks in `dir` (its anchor is a plain file:
    /// only [`Reclaim::run`] would use it).
    fn test_broker(dir: &Path, narrow: u32, wide: bool, wait: Duration) -> NewUidMap {
        let uids = r(100_000, 4 * 65536);
        let gids = r(200_000, 4 * 65536);
        let layout = SlotLayout::new(uids.count, narrow, wide).unwrap();
        NewUidMap {
            helper: "/nonexistent".into(),
            anchor: Arc::new(OwnedFd::from(tempfile::tempfile().unwrap())),
            uids,
            gids,
            daemon: BuildUid {
                uid: 1000,
                gid: 100,
            },
            pool: Arc::new(Pool::new(layout, SlotLocks::open(dir).unwrap(), uids, gids)),
            wait,
            source: AnchorSource::Spawned,
        }
    }

    #[test]
    fn idle_runs_skip_held_slots() {
        let n = 4 * 65536;
        assert_eq!(idle_runs(n, &[]), vec![(0, n)]);
        assert_eq!(
            idle_runs(n, &[3, 0, 65536 * 2]),
            vec![(1, 2), (4, 65536 * 2 - 4), (65536 * 3, 65536)]
        );
        assert_eq!(idle_runs(n, &[65536 * 3]), vec![(0, 65536 * 3)]);
        assert_eq!(idle_runs(10, &[9]), vec![(0, 9)]);
        assert_eq!(idle_runs(10, &[0, 1]), vec![(2, 8)]);
    }

    /// The test binary, run as another process with `EKABUILD_SLOT_CHILD`
    /// set, running [`slot_child`].
    fn spawn_child(dir: &Path, mode: &str) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "uids::tests::slot_child", "--nocapture"])
            .args(["--test-threads", "1"])
            .env("EKABUILD_SLOT_CHILD", mode)
            .env("EKABUILD_SLOT_DIR", dir)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Not a test by itself: the other process of the tests below.
    /// `hammer:<narrow>:<marks>`: take and release slots (two at a time)
    /// for a while, creating `<marks>/<uid>` exclusively while holding
    /// one, so that two holders of one uid collide. `hold`: take the
    /// first narrow slot, say `held <uid>` and wait to be killed.
    #[test]
    fn slot_child() {
        let (Ok(mode), Ok(dir)) = (
            std::env::var("EKABUILD_SLOT_CHILD"),
            std::env::var("EKABUILD_SLOT_DIR"),
        ) else {
            return;
        };
        let dir = PathBuf::from(dir);
        if mode == "hold" {
            let b = test_broker(&dir, 2, false, TEST_WAIT);
            let lease = b.acquire(false).unwrap();
            println!("held {}", lease.id.uid);
            std::thread::sleep(Duration::from_secs(120));
            panic!("not killed");
        }
        let mut f = mode.splitn(3, ':');
        assert_eq!(f.next(), Some("hammer"));
        let narrow: u32 = f.next().unwrap().parse().unwrap();
        let marks = PathBuf::from(f.next().unwrap());
        let b = test_broker(&dir, narrow, true, Duration::from_secs(30));
        let t0 = Instant::now();
        let mut n = 0;
        while t0.elapsed() < Duration::from_millis(1500) {
            let leases: Vec<UidLease> = (0..2)
                .map(|i| b.acquire(i == 1 && n % 3 == 0).unwrap())
                .collect();
            let made: Vec<PathBuf> = leases
                .iter()
                .map(|l| {
                    let m = marks.join(l.id.uid.to_string());
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&m)
                        .unwrap_or_else(|e| panic!("uid {} taken twice: {e}", l.id.uid));
                    m
                })
                .collect();
            std::thread::sleep(Duration::from_millis(1));
            for m in made {
                std::fs::remove_file(m).unwrap();
            }
            drop(leases);
            n += 1;
        }
        println!("rounds {n}");
    }

    /// Concern 239: brokers in different processes (with different narrow
    /// slot counts) on one range never hand out a slot twice.
    #[test]
    fn slots_are_exclusive_across_processes() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let marks = dir.path().join("marks");
        std::fs::create_dir(&marks).unwrap();
        let kids: Vec<_> = [3, 4, 3]
            .iter()
            .map(|n| spawn_child(&locks, &format!("hammer:{n}:{}", marks.display())))
            .collect();
        for k in kids {
            let out = k.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{text}");
            assert!(text.contains("rounds "), "{text}");
        }
        assert_eq!(std::fs::read_dir(&marks).unwrap().count(), 0);
    }

    /// The kernel drops a killed holder's lock: the slot is free again, for
    /// taking and for [`UidBroker::reclaim_any`].
    #[test]
    fn a_killed_holders_slot_is_reusable() {
        use std::io::BufRead;
        let dir = tempfile::tempdir().unwrap();
        let mut kid = spawn_child(dir.path(), "hold");
        let mut line = String::new();
        let mut out = std::io::BufReader::new(kid.stdout.take().unwrap());
        // After libtest's "test … ... " on the same line.
        while !line.contains("held ") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the holder exited");
        }
        assert!(line.trim().ends_with("held 100000"), "{line}");
        let mut b = test_broker(dir.path(), 2, false, TEST_WAIT);
        let pool = Arc::clone(&b.pool);
        let locks = &pool.locks;
        assert_eq!(locks.held_elsewhere(&[]).unwrap(), vec![0]);
        // The other process holds slot 0: this one gets slot 1, then none.
        let a = b.acquire(false).unwrap();
        assert_eq!(a.id.uid, 100_001);
        assert!(busy(&mut b, false).contains("in use"));
        // Its own lease is not "elsewhere" when skipped.
        assert_eq!(locks.held_elsewhere(&[1]).unwrap(), vec![0]);
        kid.kill().unwrap();
        kid.wait().unwrap();
        assert!(eventually(|| locks
            .held_elsewhere(&[1])
            .unwrap()
            .is_empty()));
        let c = b.acquire(false).unwrap();
        assert_eq!(c.id.uid, 100_000);
        drop((a, c));
        assert!(eventually(|| locks.held_elsewhere(&[]).unwrap().is_empty()));
    }

    /// A slot whose lock another open file description still holds (the
    /// helper's copy) stays taken after the lease is gone here.
    #[test]
    fn a_passed_lock_keeps_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = test_broker(dir.path(), 1, false, TEST_WAIT);
        let a = b.acquire(false).unwrap();
        let copy = a.slot_lock.as_ref().unwrap().try_clone().unwrap();
        drop(a);
        assert_eq!(b.in_use(), 0);
        assert!(busy(&mut b, false).contains("in use"));
        drop(copy);
        b.acquire(false).unwrap();
    }

    #[test]
    fn lock_dir_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        assert!(
            SlotLocks::open(&open)
                .unwrap_err()
                .contains("only it can write")
        );
        let l = SlotLocks::open(&dir.path().join("a/b")).unwrap();
        let m = std::fs::metadata(l.dir()).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777,
            0o700
        );
    }

    #[test]
    fn unusable_config_is_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("subuid");
        std::fs::write(&empty, "").unwrap();
        let mut cfg = SubUidConfig::new("/nonexistent/helper".into());
        cfg.subuid_file = empty.clone();
        cfg.subgid_file = empty;
        let err = NewUidMap::open(&cfg, None).unwrap_err();
        assert!(err.contains("grants no range"), "{err}");
        let me = rustix::process::geteuid().as_raw();
        let granted = dir.path().join("granted");
        std::fs::write(&granted, format!("{me}:100000:65536\n")).unwrap();
        cfg.subuid_file = granted.clone();
        cfg.subgid_file = granted;
        let err = NewUidMap::open(&cfg, None).unwrap_err();
        assert!(err.contains("no source configured"), "{err}");
    }
}

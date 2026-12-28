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
//! **Slots.** `build-subuid-slots` (default `max-jobs + 8`) one-id slots
//! `B + s`, then, when `uid-range` is enabled, as many 65536-id slots as
//! the rest of the range holds. A slot is held by a [`UidLease`] until the
//! helper has handed the build's files back and exited.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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
    release: Option<Box<dyn FnOnce() + Send + Sync>>,
}

/// Hands files owned by a range of build ids back to the daemon, through
/// the helper's `--userns-chown` in the anchor namespace (concern 182):
/// the daemon cannot delete slot-owned files in slot-owned directories.
#[derive(Debug, Clone)]
pub struct Reclaim {
    helper: PathBuf,
    anchor: Arc<OwnedFd>,
    uid: u32,
    gid: u32,
    count: u32,
}

impl Reclaim {
    /// `chown` every entry of the trees `paths` owned by the range back to
    /// the daemon. Missing paths are skipped.
    pub fn run(&self, paths: &[&Path]) -> Result<(), String> {
        ekabuild_sandbox::userns::reclaim(
            &self.helper,
            &self.anchor,
            self.uid,
            self.gid,
            self.count,
            paths,
        )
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
            release: None,
        }
    }
}

impl Drop for UidLease {
    fn drop(&mut self) {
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
    /// `narrow` one-id slots in a range of `count` ids, plus (if `wide`)
    /// every 65536-id slot that fits after them.
    pub fn new(count: u32, narrow: u32, wide: bool) -> Result<Self, String> {
        if narrow == 0 {
            return Err("build-subuid-slots must be at least 1".to_owned());
        }
        if narrow > count {
            return Err(format!(
                "{narrow} build slots do not fit in a subordinate range of {count} ids"
            ));
        }
        let wide = if wide {
            (count - narrow) / UID_RANGE_COUNT
        } else {
            0
        };
        Ok(Self { narrow, wide })
    }

    /// The offset of a slot from the range's base.
    pub fn offset(&self, slot: Slot) -> u32 {
        match slot {
            Slot::Narrow(i) => i,
            Slot::Wide(j) => self.narrow + j * UID_RANGE_COUNT,
        }
    }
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
        let v = if wide {
            &mut self.wide
        } else {
            &mut self.narrow
        };
        let i = v.iter().position(|u| !u)?;
        v[i] = true;
        let i = u32::try_from(i).ok()?;
        Some(if wide { Slot::Wide(i) } else { Slot::Narrow(i) })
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
        }
    }
}

/// How long a build waits for a free uid slot before failing.
const SLOT_WAIT: Duration = Duration::from_secs(60);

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

/// Per-build subuids through one anchor namespace (M7a).
pub struct NewUidMap {
    helper: PathBuf,
    anchor: Arc<OwnedFd>,
    uids: IdRange,
    gids: IdRange,
    daemon: BuildUid,
    slots: Arc<parking_lot::Mutex<Slots>>,
    /// Signalled when a slot is released.
    freed: Arc<parking_lot::Condvar>,
    /// How long [`UidBroker::acquire`] waits for a free slot: a finished
    /// build's slot is released only once its helper has exited, which can
    /// lag behind the job token that admits the next build.
    wait: Duration,
    source: AnchorSource,
}

impl std::fmt::Debug for NewUidMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewUidMap")
            .field("uids", &self.uids)
            .field("gids", &self.gids)
            .field("layout", &self.slots.lock().layout())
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
        let maps = AnchorMaps::new(daemon.uid, daemon.gid, uids, gids);
        let (anchor, source) = acquire_anchor(cfg, &maps, inherited)?;
        Ok(Self {
            helper: cfg.helper.clone(),
            anchor,
            uids,
            gids,
            daemon,
            slots: Arc::new(parking_lot::Mutex::new(Slots::new(layout))),
            freed: Arc::new(parking_lot::Condvar::new()),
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
        self.slots.lock().layout()
    }

    /// Slots in use now.
    pub fn in_use(&self) -> usize {
        self.slots.lock().in_use()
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
        let (slot, layout) = {
            let deadline = std::time::Instant::now() + self.wait;
            let mut s = self.slots.lock();
            loop {
                let layout = s.layout();
                let kind_exists = if uid_range {
                    layout.wide
                } else {
                    layout.narrow
                } > 0;
                match s.allocate(uid_range) {
                    Some(slot) => break (Some(slot), layout),
                    None if kind_exists && !self.freed.wait_until(&mut s, deadline).timed_out() => {
                    }
                    None => break (None, layout),
                }
            }
        };
        let Some(slot) = slot else {
            return Err(if uid_range && layout.wide == 0 {
                "no 65536-id build slots: 'uid-range' needs it in system-features and a \
                 subordinate range of more than build-subuid-slots + 65536 ids"
                    .to_owned()
            } else {
                "all build uid slots are in use (raise build-subuid-slots)".to_owned()
            });
        };
        let off = layout.offset(slot);
        let slots = Arc::clone(&self.slots);
        let freed = Arc::clone(&self.freed);
        Ok(UidLease {
            id: BuildUid {
                uid: self.uids.base + off,
                gid: self.gids.base + off,
            },
            count: if uid_range { UID_RANGE_COUNT } else { 1 },
            userns: Some(Arc::clone(&self.anchor)),
            reclaim: Some(Reclaim {
                helper: self.helper.clone(),
                anchor: Arc::clone(&self.anchor),
                uid: self.uids.base + off,
                gid: self.gids.base + off,
                count: if uid_range { UID_RANGE_COUNT } else { 1 },
            }),
            release: Some(Box::new(move || {
                slots.lock().release(slot);
                freed.notify_one();
            })),
        })
    }

    /// After the helper's hand-back every legitimate entry of an output is
    /// the daemon's; anything else (made by another id, or linked in) is
    /// rejected as upstream rejects owners outside the build user's range.
    fn uid_range(&self, _lease: &UidLease) -> Option<(u32, u32)> {
        Some((self.daemon.uid, self.daemon.uid))
    }

    fn reclaim_any(&self) -> Option<Reclaim> {
        Some(Reclaim {
            helper: self.helper.clone(),
            anchor: Arc::clone(&self.anchor),
            uid: self.uids.base,
            gid: self.gids.base,
            count: self.uids.count.min(self.gids.count),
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
        // A 2^23 range (the module's) with uid-range.
        let l = SlotLayout::new(1 << 23, 16, true).unwrap();
        assert_eq!(l.wide, ((1 << 23) - 16) / 65536);
        assert_eq!(l.offset(Slot::Narrow(3)), 3);
        assert_eq!(l.offset(Slot::Wide(0)), 16);
        assert_eq!(l.offset(Slot::Wide(2)), 16 + 2 * 65536);
        // The last wide slot ends inside the range.
        assert!(l.offset(Slot::Wide(l.wide - 1)) + 65536 <= 1 << 23);
        assert!(SlotLayout::new(10, 11, false).is_err());
        assert!(SlotLayout::new(10, 0, false).is_err());
        assert_eq!(SlotLayout::new(65536, 16, true).unwrap().wide, 0);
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
        let slots = Arc::new(parking_lot::Mutex::new(Slots::new(SlotLayout {
            narrow: 1,
            wide: 0,
        })));
        let broker = NewUidMap {
            helper: "/nonexistent".into(),
            anchor: Arc::new(OwnedFd::from(tempfile::tempfile().unwrap())),
            uids: r(100_000, 65536),
            gids: r(200_000, 65536),
            daemon: BuildUid {
                uid: 1000,
                gid: 100,
            },
            slots,
            freed: Arc::new(parking_lot::Condvar::new()),
            wait: Duration::ZERO,
            source: AnchorSource::Spawned,
        };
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
        assert!(broker.acquire(false).unwrap_err().contains("in use"));
        assert!(broker.acquire(true).unwrap_err().contains("uid-range"));
        assert_eq!(broker.uid_range(&a), Some((1000, 1000)));
        drop(a);
        assert_eq!(broker.in_use(), 0);
        assert!(broker.acquire(false).is_ok());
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

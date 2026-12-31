//! Matching local files against `/proc/locks` (concern 360).
//!
//! `/proc/locks` names a locked file by `inode->i_sb->s_dev` and `i_ino`
//! (`fs/locks.c:lock_get_status`). `stat(2)` does not always report that
//! device: btrfs returns a per-subvolume anonymous device in `st_dev`
//! (`btrfs_getattr`), so a file in a subvolume (every file under a `subvol=`
//! mount, as on a typical btrfs `/nix`) stats as e.g. `0:58` while its locks
//! print `00:38`. Matching `st_dev` against `/proc/locks` then never
//! succeeds and every holder is invisible.
//!
//! The superblock device of a mount is field 3 of `/proc/self/mountinfo`
//! (`fs/proc_namespace.c:show_mountinfo`, the same `sb->s_dev`). So a file's
//! lock identity is the mountinfo device of its mount, found by mount id
//! (`statx` `STATX_MNT_ID`, Linux 5.8; before that `mnt_id:` in
//! `/proc/self/fdinfo`, Linux 3.15), plus its inode number. On ext4, xfs,
//! tmpfs and overlayfs that device equals `st_dev`; on btrfs it does not.
//!
//! When the mount cannot be resolved, [`LocalFileId::matches`] falls back to
//! the inode number alone. That can only over-attribute (a lock on another
//! file system's inode with the same number), never miss a holder, which is
//! the safe direction for every caller: a foreign `big-lock` or `gc.lock`
//! holder makes [`decide`](crate::decide) refuse or wait, and a temp-roots
//! file wrongly seen as locked only keeps its roots alive.

use std::collections::HashMap;
use std::fmt;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, StatxFlags};

use crate::FileId;

/// Mount id to superblock device, from `/proc/self/mountinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountTable {
    devs: HashMap<u64, (u32, u32)>,
}

impl MountTable {
    /// Parses mountinfo text (`proc(5)`):
    /// `36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw`,
    /// where field 1 is the mount id and field 3 the decimal `major:minor`
    /// of the superblock. Lines that do not parse are skipped.
    pub fn parse(text: &str) -> Self {
        let devs = text
            .lines()
            .filter_map(|line| {
                let mut it = line.split_ascii_whitespace();
                let id = it.next()?.parse().ok()?;
                let _parent = it.next()?;
                let (major, minor) = it.next()?.split_once(':')?;
                Some((id, (major.parse().ok()?, minor.parse().ok()?)))
            })
            .collect();
        Self { devs }
    }

    /// Reads `/proc/self/mountinfo`.
    pub fn read() -> std::io::Result<Self> {
        std::fs::read_to_string("/proc/self/mountinfo").map(|t| Self::parse(&t))
    }

    /// The superblock device of mount `mnt_id`.
    pub fn device(&self, mnt_id: u64) -> Option<(u32, u32)> {
        self.devs.get(&mnt_id).copied()
    }
}

/// A local file's identity: what `stat` reports, and the device
/// `/proc/locks` prints for it when that could be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalFileId {
    /// `st_dev` and `st_ino`: exact identity, for "is this still the same
    /// file" checks (btrfs subvolumes share a superblock but not inode
    /// numbers, so the superblock device would be less precise here).
    pub stat: FileId,
    /// The superblock device and inode, as `/proc/locks` prints them
    /// (`None`: the mount could not be resolved).
    pub locks: Option<FileId>,
}

impl LocalFileId {
    /// Whether a `/proc/locks` entry's file is this file.
    ///
    /// The `stat` device is accepted as well: it equals the superblock
    /// device except on file systems with per-subvolume anonymous devices,
    /// and those are allocated from the same pool as other superblocks'
    /// anonymous devices (`get_anon_bdev`), so no other file system prints
    /// it. Unresolved: inode number alone (see the module docs).
    pub fn matches(&self, printed: &FileId) -> bool {
        if printed.ino != self.stat.ino {
            return false;
        }
        match self.locks {
            Some(l) => *printed == l || *printed == self.stat,
            None => true,
        }
    }

    /// From a `stat` identity and a mount table; `mnt_id` is the file's
    /// mount (`None`: unknown).
    pub fn new(stat: FileId, mnt_id: Option<u64>, mounts: &MountTable) -> Self {
        let locks = mnt_id
            .and_then(|id| mounts.device(id))
            .map(|(major, minor)| FileId {
                major,
                minor,
                ino: stat.ino,
            });
        Self { stat, locks }
    }
}

impl fmt::Display for LocalFileId {
    /// As `/proc/locks` prints it, when known.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.locks {
            Some(l) => write!(f, "{l}"),
            None => write!(f, "{} (stat)", self.stat),
        }
    }
}

/// What [`Resolver`] learns about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    /// Identity.
    pub id: LocalFileId,
    /// File type.
    pub file_type: FileType,
    /// Size in bytes.
    pub size: u64,
}

/// Resolves [`LocalFileId`]s, reading mountinfo once (and again when a mount
/// id is missing from it, e.g. a mount made since).
#[derive(Debug, Default)]
pub struct Resolver {
    mounts: Option<MountTable>,
    fresh: bool,
}

impl Resolver {
    /// A resolver that reads mountinfo on first use.
    pub fn new() -> Self {
        Self::default()
    }

    /// A resolver over a fixed mount table (tests).
    pub fn with_mounts(mounts: MountTable) -> Self {
        Self {
            mounts: Some(mounts),
            fresh: true,
        }
    }

    fn mounts_for(&mut self, mnt_id: Option<u64>) -> MountTable {
        let missing = |m: &Option<MountTable>| {
            m.as_ref()
                .is_none_or(|m| mnt_id.is_some_and(|id| m.device(id).is_none()))
        };
        if !self.fresh && missing(&self.mounts) {
            self.mounts = MountTable::read().ok();
            self.fresh = true;
        }
        self.mounts.clone().unwrap_or_default()
    }

    fn finish(&mut self, st: Stat, mnt_id: Option<u64>) -> FileInfo {
        let mounts = self.mounts_for(mnt_id);
        FileInfo {
            id: LocalFileId::new(st.id, mnt_id, &mounts),
            file_type: st.file_type,
            size: st.size,
        }
    }

    /// `stat` (or `lstat` when `!follow`) of `path`.
    pub fn path(&mut self, path: &Path, follow: bool) -> rustix::io::Result<FileInfo> {
        let flags = if follow {
            AtFlags::empty()
        } else {
            AtFlags::SYMLINK_NOFOLLOW
        };
        let (st, mnt_id) = match rustix::fs::statx(rustix::fs::CWD, path, flags, mask()) {
            Ok(sx) => {
                let st = Stat::from_statx(&sx);
                match statx_mnt_id(&sx) {
                    Some(id) => (st, Some(id)),
                    None => (st, path_mnt_id_fdinfo(path, follow)),
                }
            }
            Err(rustix::io::Errno::NOSYS) => {
                let st = if follow {
                    rustix::fs::stat(path)?
                } else {
                    rustix::fs::lstat(path)?
                };
                (Stat::from_stat(&st), path_mnt_id_fdinfo(path, follow))
            }
            Err(e) => return Err(e),
        };
        Ok(self.finish(st, mnt_id))
    }

    /// `fstat` of `fd`.
    pub fn fd(&mut self, fd: BorrowedFd<'_>) -> rustix::io::Result<FileInfo> {
        let (st, mnt_id) = match rustix::fs::statx(fd, "", AtFlags::EMPTY_PATH, mask()) {
            Ok(sx) => {
                let st = Stat::from_statx(&sx);
                (st, statx_mnt_id(&sx).or_else(|| fd_mnt_id_fdinfo(fd)))
            }
            Err(rustix::io::Errno::NOSYS) => {
                let st = rustix::fs::fstat(fd)?;
                (Stat::from_stat(&st), fd_mnt_id_fdinfo(fd))
            }
            Err(e) => return Err(e),
        };
        Ok(self.finish(st, mnt_id))
    }
}

fn mask() -> StatxFlags {
    StatxFlags::TYPE | StatxFlags::INO | StatxFlags::SIZE | StatxFlags::MNT_ID
}

fn statx_mnt_id(sx: &rustix::fs::Statx) -> Option<u64> {
    (sx.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(sx.stx_mnt_id)
}

struct Stat {
    id: FileId,
    file_type: FileType,
    size: u64,
}

impl Stat {
    fn from_statx(sx: &rustix::fs::Statx) -> Self {
        Self {
            id: FileId {
                major: sx.stx_dev_major,
                minor: sx.stx_dev_minor,
                ino: sx.stx_ino,
            },
            file_type: FileType::from_raw_mode(u32::from(sx.stx_mode)),
            size: sx.stx_size,
        }
    }

    fn from_stat(st: &rustix::fs::Stat) -> Self {
        Self {
            id: FileId::from_stat(st),
            file_type: FileType::from_raw_mode(st.st_mode),
            size: u64::try_from(st.st_size).unwrap_or(0),
        }
    }
}

/// `mnt_id:` from `/proc/self/fdinfo/<fd>` (Linux 3.15).
fn fd_mnt_id_fdinfo(fd: BorrowedFd<'_>) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    parse_fdinfo_mnt_id(&text)
}

fn parse_fdinfo_mnt_id(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The mount id of `path` via an `O_PATH` open (no lock, no read) and fdinfo.
fn path_mnt_id_fdinfo(path: &Path, follow: bool) -> Option<u64> {
    let mut flags = OFlags::PATH | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    let fd = rustix::fs::open(path, flags, Mode::empty()).ok()?;
    fd_mnt_id_fdinfo(fd.as_fd())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::read_proc_locks;
    use rustix::fs::FlockOperation;

    // Shaped like a host with ext4 `/` and btrfs subvolume mounts: stat on
    // `/cache` files reports 0:58 (the subvolume's anonymous device) while
    // mountinfo and /proc/locks report the superblock's 0:56.
    const MOUNTINFO: &str = "\
60 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
66 60 0:25 / /run rw,nosuid,nodev shared:2 - tmpfs tmpfs rw,size=132035980k,mode=755
89 60 0:31 /@nix /nix rw,noatime shared:5 - btrfs /dev/sda rw,subvolid=256,subvol=/@nix
388 60 0:56 /@cache /cache rw,noatime shared:327 - btrfs /dev/sdb rw,subvolid=256,subvol=/@cache
400 60 0:80 / /merged rw - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
garbage
401 60 x:1 / /bad rw - ext4 /dev/x rw
";

    #[test]
    fn parse_mountinfo() {
        let t = MountTable::parse(MOUNTINFO);
        assert_eq!(t.device(60), Some((253, 1)));
        assert_eq!(t.device(89), Some((0, 31)));
        assert_eq!(t.device(388), Some((0, 56)));
        assert_eq!(t.device(400), Some((0, 80)));
        assert_eq!(t.device(401), None);
        assert_eq!(t.device(1), None);
    }

    #[test]
    fn parse_fdinfo() {
        let text = "pos:\t0\nflags:\t02100000\nmnt_id:\t388\nino:\t38607943\n";
        assert_eq!(parse_fdinfo_mnt_id(text), Some(388));
        assert_eq!(parse_fdinfo_mnt_id("pos:\t0\n"), None);
    }

    #[test]
    fn btrfs_subvolume_matches_superblock_device() {
        let t = MountTable::parse(MOUNTINFO);
        let stat = FileId {
            major: 0,
            minor: 58,
            ino: 38_607_943,
        };
        let id = LocalFileId::new(stat, Some(388), &t);
        // What /proc/locks prints: 00:38:38607943.
        let printed = crate::procfs::parse_proc_locks(
            "1: FLOCK  ADVISORY  WRITE 4242 00:38:38607943 0 EOF\n",
        )[0]
        .file;
        assert!(id.matches(&printed));
        assert_eq!(id.to_string(), "00:38:38607943");
        // Same inode number on another file system: not ours.
        assert!(!id.matches(&FileId {
            major: 0,
            minor: 31,
            ino: 38_607_943
        }));
        // Same device, other inode.
        assert!(!id.matches(&FileId {
            major: 0,
            minor: 56,
            ino: 1
        }));
        // The stat device is accepted too (equal to it on other file systems).
        assert!(id.matches(&stat));
    }

    #[test]
    fn ext4_stat_and_superblock_agree() {
        let t = MountTable::parse(MOUNTINFO);
        let stat = FileId {
            major: 253,
            minor: 1,
            ino: 2_884_254,
        };
        let id = LocalFileId::new(stat, Some(60), &t);
        assert_eq!(id.locks, Some(stat));
        assert!(id.matches(&stat));
        assert!(!id.matches(&FileId {
            major: 0,
            minor: 56,
            ino: 2_884_254
        }));
    }

    #[test]
    fn unresolved_mount_falls_back_to_inode() {
        let t = MountTable::parse(MOUNTINFO);
        let stat = FileId {
            major: 0,
            minor: 58,
            ino: 7,
        };
        for id in [
            LocalFileId::new(stat, None, &t),
            LocalFileId::new(stat, Some(9999), &t),
        ] {
            assert_eq!(id.locks, None);
            assert!(id.matches(&FileId {
                major: 0,
                minor: 56,
                ino: 7
            }));
            assert!(!id.matches(&FileId {
                major: 0,
                minor: 56,
                ino: 8
            }));
        }
    }

    /// End to end on whatever file system `TMPDIR` is (btrfs, ext4, tmpfs):
    /// our own lock is found, by path and by fd, with the resolved device.
    #[test]
    fn own_lock_is_matched_on_this_file_system() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lock");
        let f = std::fs::File::create(&path).unwrap();
        rustix::fs::flock(&f, FlockOperation::LockExclusive).unwrap();
        let mut r = Resolver::new();
        let by_path = r.path(&path, true).unwrap();
        let by_fd = r.fd(f.as_fd()).unwrap();
        assert_eq!(by_path, by_fd);
        assert_eq!(by_path.file_type, FileType::RegularFile);
        assert!(by_path.id.locks.is_some(), "mount not resolved");
        let locks = read_proc_locks().unwrap();
        let mine: Vec<_> = locks
            .iter()
            .filter(|l| l.pid == Some(std::process::id()) && by_path.id.matches(&l.file))
            .collect();
        assert!(!mine.is_empty(), "{} not in /proc/locks", by_path.id);
        // Exact match on the resolved device, not just the stat fallback.
        assert!(mine.iter().any(|l| Some(l.file) == by_path.id.locks));
    }
}

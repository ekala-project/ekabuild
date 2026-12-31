//! Pack files: the append-only writer, the verifying reader and the
//! recovery scanner.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekacas::Digest;
use parking_lot::{Mutex, MutexGuard, RwLock};

use super::format::{
    EncodedRecord, PACK_HEADER_LEN, RECORD_MAGIC, RecordError, decode_payload, entry_of,
    header_len, pack_header, parse_header, parse_pack_header, parse_record,
};
use super::{ObjectEntry, ObjectError, ObjectIndex, ObjectKind, ObjectLocation};

/// A pack is rotated before a record would take it past this size (256
/// MiB). A single record larger than this gets a pack of its own.
pub const PACK_TARGET_SIZE: u64 = 256 << 20;

/// The file name of pack `id`: `pack-<id, 10 digits>.ekp`.
pub fn pack_file_name(id: u32) -> String {
    format!("pack-{id:010}.ekp")
}

fn parse_pack_file_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("pack-")?.strip_suffix(".ekp")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn io_err(op: &'static str, path: &Path) -> impl FnOnce(io::Error) -> ObjectError {
    let path = path.to_path_buf();
    move |source| ObjectError::Io { op, path, source }
}

/// The packs in `dir`, sorted by id. Other files are ignored.
pub fn list_packs(dir: &Path) -> Result<Vec<(u32, PathBuf)>, ObjectError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_err("reading pack directory", dir))? {
        let entry = entry.map_err(io_err("reading pack directory", dir))?;
        if let Some(id) = entry.file_name().to_str().and_then(parse_pack_file_name) {
            out.push((id, entry.path()));
        }
    }
    out.sort_unstable_by_key(|(id, _)| *id);
    Ok(out)
}

#[derive(Debug)]
struct Active {
    id: u32,
    path: PathBuf,
    file: Arc<File>,
    len: u64,
    /// Length known durable (fdatasynced).
    synced_len: u64,
}

/// The single writer's state. Callers hold its lock across their dedup check
/// and [`append`](Self::append).
#[derive(Debug)]
pub(crate) struct Writer {
    dir: PathBuf,
    target_size: u64,
    active: Option<Active>,
    next_id: u32,
    /// Packs abandoned after a write error that still hold pending records.
    unsynced: Vec<(PathBuf, Arc<File>)>,
    /// A pack was created since the directory was last fsynced.
    dir_dirty: bool,
    /// Packs created so far (to tell whether `dir_dirty` is still covered
    /// by a directory fsync that started earlier).
    created: u64,
    /// Set after a failed fsync; nothing written since can be trusted to be
    /// durable, so every later write and sync fails.
    failed: Option<String>,
    /// Power-loss test hook ([`StoreOptions::sync_log`](super::StoreOptions)).
    sync_log: Option<PathBuf>,
}

/// The durable-extent note of pack `id` in `log_dir`.
pub fn pack_sync_note(log_dir: &Path, id: u32) -> PathBuf {
    log_dir.join(format!("pack-{id:010}.durable"))
}

/// Notes (before syncing) that pack `id` may be durable up to `len`.
fn note_sync(log: Option<&Path>, id: u32, len: u64) {
    if let Some(dir) = log {
        // Only weakens the simulation if it fails.
        let _ = ekabuild_db::sync_note::write_note(&pack_sync_note(dir, id), len);
    }
}

impl Writer {
    fn check_failed(&self) -> Result<(), ObjectError> {
        match &self.failed {
            Some(msg) => Err(ObjectError::WriterFailed(msg.clone())),
            None => Ok(()),
        }
    }

    fn fail(&mut self, e: ObjectError) -> ObjectError {
        self.failed = Some(e.to_string());
        e
    }

    /// The active pack's id and length, if one is open.
    pub(crate) fn active_extent(&self) -> Option<(u32, u64)> {
        self.active.as_ref().map(|a| (a.id, a.len))
    }

    /// Stops appending to the active pack if it is still `(id, len)`: the
    /// next write opens a fresh pack. Its bytes past the synced length can
    /// only be orphans (the caller checked that it holds no pending
    /// object), so it needs no sync.
    pub(crate) fn retire_active(&mut self, id: u32, len: u64) -> bool {
        if self.active_extent() == Some((id, len)) {
            self.active = None;
            true
        } else {
            false
        }
    }

    /// The id the next new pack will get (at least).
    pub(crate) fn next_id(&self) -> u32 {
        self.next_id
    }

    /// Creates a fresh pack file (`O_EXCL`) with its header, without making
    /// it the active pack. The caller syncs it and the directory.
    pub(crate) fn allocate_pack(&mut self) -> Result<(u32, PathBuf, File), ObjectError> {
        self.check_failed()?;
        let (id, path, file) = self.open_new_pack()?;
        file.write_all_at(&pack_header(id), 0)
            .map_err(io_err("writing pack header", &path))?;
        Ok((id, path, file))
    }

    fn open_new_pack(&mut self) -> Result<(u32, PathBuf, File), ObjectError> {
        let (id, path, file) = loop {
            let id = self.next_id;
            let path = self.dir.join(pack_file_name(id));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => break (id, path, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    self.next_id = id.checked_add(1).ok_or_else(|| ObjectError::Io {
                        op: "allocating pack id",
                        path: path.clone(),
                        source: io::Error::other("pack ids exhausted"),
                    })?;
                }
                Err(e) => return Err(io_err("creating pack", &path)(e)),
            }
        };
        self.next_id = id.saturating_add(1);
        Ok((id, path, file))
    }

    fn create_pack(&mut self) -> Result<&mut Active, ObjectError> {
        let (id, path, file) = self.open_new_pack()?;
        self.dir_dirty = true;
        self.created += 1;
        file.write_all_at(&pack_header(id), 0)
            .map_err(io_err("writing pack header", &path))?;
        Ok(self.active.insert(Active {
            id,
            path,
            file: Arc::new(file),
            len: PACK_HEADER_LEN,
            synced_len: 0,
        }))
    }

    /// Appends `rec` and returns its location. The record is not durable
    /// until [`Packs::sync`].
    pub(crate) fn append(&mut self, rec: &EncodedRecord) -> Result<ObjectLocation, ObjectError> {
        self.check_failed()?;
        let rec_len = rec.bytes.len() as u64;
        if let Some(a) = &self.active
            && a.len > PACK_HEADER_LEN
            && a.len.saturating_add(rec_len) > self.target_size
        {
            if a.len > a.synced_len {
                note_sync(self.sync_log.as_deref(), a.id, a.len);
                let r = a.file.sync_data().map_err(io_err("syncing pack", &a.path));
                if let Err(e) = r {
                    return Err(self.fail(e));
                }
            }
            self.active = None;
        }
        let a = match self.active.as_mut() {
            Some(a) => a,
            None => self.create_pack()?,
        };
        let offset = a.len;
        match a.file.write_all_at(&rec.bytes, offset) {
            Ok(()) => {
                a.len += rec_len;
                Ok(super::format::location_of(rec, a.id, offset))
            }
            Err(e) => {
                // The tail of this pack is now unknown; never append to it
                // again, but it still holds pending records that need a sync.
                let err = io_err("appending to pack", &a.path)(e);
                if let Some(a) = self.active.take() {
                    self.unsynced.push((a.path, a.file));
                }
                Err(err)
            }
        }
    }

    /// The active pack's id and the length of it known to be durable
    /// (fdatasynced, with the directory entry synced).
    pub(crate) fn synced_extent(&self) -> Option<(u32, u64)> {
        let a = self.active.as_ref()?;
        (!self.dir_dirty && a.synced_len > 0).then_some((a.id, a.synced_len))
    }
}

/// The pack directory: one writer, many readers.
#[derive(Debug)]
pub(crate) struct Packs {
    dir: PathBuf,
    writer: Mutex<Writer>,
    /// Serialises [`Packs::sync`] callers (so concurrent commits coalesce
    /// behind one fdatasync) without blocking appends.
    sync_lock: Mutex<()>,
    readers: RwLock<HashMap<u32, Arc<File>>>,
    sync_log: Option<PathBuf>,
}

impl Packs {
    /// Opens (creating if needed) the pack directory. No pack is created
    /// until the first write, and it is always a fresh one.
    pub(crate) fn open(
        dir: &Path,
        target_size: u64,
        sync_log: Option<PathBuf>,
    ) -> Result<Self, ObjectError> {
        if let Some(d) = &sync_log {
            fs::create_dir_all(d).map_err(io_err("creating sync log directory", d))?;
        }
        fs::create_dir_all(dir).map_err(io_err("creating pack directory", dir))?;
        let next_id = list_packs(dir)?
            .last()
            .map_or(0, |(id, _)| id.saturating_add(1));
        Ok(Self {
            dir: dir.to_path_buf(),
            writer: Mutex::new(Writer {
                dir: dir.to_path_buf(),
                target_size,
                active: None,
                next_id,
                unsynced: Vec::new(),
                dir_dirty: false,
                created: 0,
                failed: None,
                sync_log: sync_log.clone(),
            }),
            sync_log,
            sync_lock: Mutex::new(()),
            readers: RwLock::new(HashMap::new()),
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock()
    }

    /// Makes every record appended before the call durable: fdatasync of
    /// the active (and any abandoned) pack, then an fsync of the pack
    /// directory if a pack was created since the last sync.
    /// The writer lock is held only to snapshot what needs syncing and to
    /// record the result, so other threads keep appending meanwhile, and
    /// a caller that queued behind another's sync often finds its records
    /// already covered.
    pub(crate) fn sync(&self) -> Result<(), ObjectError> {
        let _serial = self.sync_lock.lock();
        let (unsynced, active, dir_dirty, created) = {
            let mut w = self.writer.lock();
            w.check_failed()?;
            let active = w
                .active
                .as_ref()
                .filter(|a| a.len > a.synced_len)
                .map(|a| (a.id, a.path.clone(), Arc::clone(&a.file), a.len));
            (
                std::mem::take(&mut w.unsynced),
                active,
                w.dir_dirty,
                w.created,
            )
        };
        let log = self.sync_log.as_deref();
        if log.is_some() {
            for (path, file) in &unsynced {
                if let (Some(id), Ok(m)) = (
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .and_then(parse_pack_file_name),
                    file.metadata(),
                ) {
                    note_sync(log, id, m.len());
                }
            }
            if let Some((id, _, _, len)) = &active {
                note_sync(log, *id, *len);
            }
        }
        let mut res = Ok(());
        for (path, file) in &unsynced {
            if let Err(e) = file.sync_data() {
                res = Err(io_err("syncing pack", path)(e));
                break;
            }
        }
        if res.is_ok()
            && let Some((_, path, file, _)) = &active
            && let Err(e) = file.sync_data()
        {
            res = Err(io_err("syncing pack", path)(e));
        }
        if res.is_ok()
            && dir_dirty
            && let Err(e) = File::open(&self.dir).and_then(|d| d.sync_all())
        {
            res = Err(io_err("syncing pack directory", &self.dir)(e));
        }
        let mut w = self.writer.lock();
        match res {
            Ok(()) => {
                if let Some((id, _, _, len)) = active
                    && let Some(a) = w.active.as_mut()
                    && a.id == id
                {
                    a.synced_len = a.synced_len.max(len);
                }
                if dir_dirty && w.created == created {
                    w.dir_dirty = false;
                }
                Ok(())
            }
            Err(e) => {
                // Keep the abandoned packs for a later attempt's error path.
                w.unsynced.extend(unsynced);
                Err(w.fail(e))
            }
        }
    }

    /// fdatasyncs **every** pack in the directory, then the directory
    /// itself. [`sync`](Self::sync) only covers what this process appended;
    /// after a crash the packs a dead process appended to may still hold
    /// unsynced tails in the page cache, which index rows of its deferred
    /// adds point into (concern 240). Clean files cost one cheap
    /// `fdatasync` each.
    pub(crate) fn sync_all(&self) -> Result<(), ObjectError> {
        let _serial = self.sync_lock.lock();
        self.writer.lock().check_failed()?;
        for (id, path) in list_packs(&self.dir)? {
            let file = match File::open(&path) {
                Ok(f) => f,
                // Removed meanwhile (compaction): nothing to sync.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err("opening pack", &path)(e)),
            };
            let len = file
                .metadata()
                .map_err(io_err("stat of pack", &path))?
                .len();
            self.sync_pack_file(id, &path, &file, len)?;
        }
        self.sync_dir()
    }

    /// The power-loss test hook directory, if set.
    pub(crate) fn sync_log(&self) -> Option<&Path> {
        self.sync_log.as_deref()
    }

    /// fdatasyncs a pack written outside the writer (compaction), noting
    /// its durable extent first for the power-loss hook.
    pub(crate) fn sync_pack_file(
        &self,
        id: u32,
        path: &Path,
        file: &File,
        len: u64,
    ) -> Result<(), ObjectError> {
        note_sync(self.sync_log(), id, len);
        file.sync_data().map_err(io_err("syncing pack", path))
    }

    /// fsyncs the pack directory (after creating or removing packs).
    pub(crate) fn sync_dir(&self) -> Result<(), ObjectError> {
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(io_err("syncing pack directory", &self.dir))
    }

    /// Unlinks pack `id` and forgets its cached reader. Call only once no
    /// index row points into it and no reader can hold a location in it.
    /// A pack that is already gone is not an error.
    pub(crate) fn remove_pack(&self, id: u32) -> Result<(), ObjectError> {
        let path = self.dir.join(pack_file_name(id));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err("removing pack", &path)(e)),
        }
        self.readers.write().remove(&id);
        if let Some(log) = self.sync_log() {
            // A later pack may reuse the id; its note must start afresh.
            let _ = fs::remove_file(pack_sync_note(log, id));
        }
        Ok(())
    }

    /// Reads the whole record at `loc` (header and data), verified like
    /// [`read`](Self::read): the bytes can be copied into another pack as
    /// they are.
    pub(crate) fn read_record(
        &self,
        kind: ObjectKind,
        digest: Digest,
        loc: &ObjectLocation,
    ) -> Result<Vec<u8>, ObjectError> {
        let corrupt = |reason| ObjectError::Corrupt {
            kind,
            digest,
            pack: loc.pack,
            offset: loc.offset,
            reason,
        };
        let path = || self.dir.join(pack_file_name(loc.pack));
        let file = match self.reader(loc.pack) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(corrupt(RecordError::PackMissing));
            }
            Err(e) => return Err(io_err("opening pack", &path())(e)),
        };
        let mut buf = vec![0u8; header_len(kind) + loc.stored_len as usize];
        match file.read_exact_at(&mut buf, loc.offset) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(corrupt(RecordError::Truncated));
            }
            Err(e) => return Err(io_err("reading pack", &path())(e)),
        }
        // The header must be the indexed object's before the payload is
        // decompressed (concern 281).
        let h = parse_header(&buf).map_err(corrupt)?;
        if h.kind != kind
            || h.digest != digest
            || h.codec != loc.codec
            || h.raw_len != loc.raw_len
            || h.stored_len != loc.stored_len
        {
            return Err(corrupt(RecordError::HeaderMismatch));
        }
        let (_, n) = parse_record(&buf).map_err(corrupt)?;
        if n != buf.len() {
            return Err(corrupt(RecordError::HeaderMismatch));
        }
        // These bytes leave the store (pushes, peers, `serve`): a zstd blob
        // index written before the ratio rule (concern 281) is re-encoded
        // as the writers now do, so that readers elsewhere accept it.
        if ekacas::pack::parse_header(&buf).is_err() {
            let raw = decode_payload(&h, &buf[header_len(kind)..]).map_err(corrupt)?;
            return Ok(super::store::prepare_record(kind, digest, &raw)?.bytes);
        }
        Ok(buf)
    }

    fn reader(&self, pack: u32) -> io::Result<Arc<File>> {
        if let Some(f) = self.readers.read().get(&pack) {
            return Ok(Arc::clone(f));
        }
        let f = Arc::new(File::open(self.dir.join(pack_file_name(pack)))?);
        Ok(Arc::clone(self.readers.write().entry(pack).or_insert(f)))
    }

    /// Reads and verifies the record of `(kind, digest)` at `loc`, returning
    /// its raw bytes.
    pub(crate) fn read(
        &self,
        kind: ObjectKind,
        digest: Digest,
        loc: &ObjectLocation,
    ) -> Result<Vec<u8>, ObjectError> {
        let corrupt = |reason| ObjectError::Corrupt {
            kind,
            digest,
            pack: loc.pack,
            offset: loc.offset,
            reason,
        };
        let path = || self.dir.join(pack_file_name(loc.pack));
        let file = match self.reader(loc.pack) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(corrupt(RecordError::PackMissing));
            }
            Err(e) => return Err(io_err("opening pack", &path())(e)),
        };
        let hlen = header_len(kind);
        let mut buf = vec![0u8; hlen + loc.stored_len as usize];
        match file.read_exact_at(&mut buf, loc.offset) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(corrupt(RecordError::Truncated));
            }
            Err(e) => return Err(io_err("reading pack", &path())(e)),
        }
        let h = parse_header(&buf).map_err(corrupt)?;
        if h.kind != kind
            || h.digest != digest
            || h.codec != loc.codec
            || h.raw_len != loc.raw_len
            || h.stored_len != loc.stored_len
        {
            return Err(corrupt(RecordError::HeaderMismatch));
        }
        decode_payload(&h, &buf[hlen..]).map_err(corrupt)
    }
}

/// A region of a pack that the scanner skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanIssue {
    /// Offset of the first byte that did not parse as a verified record.
    pub offset: u64,
    /// Bytes skipped (to the next verified record, or to end of file).
    pub len: u64,
    /// Why the record at `offset` was rejected.
    pub reason: RecordError,
}

/// The result of [`scan_pack`].
#[derive(Debug, Clone)]
pub struct PackScan {
    /// Pack id (from the file name).
    pub pack: u32,
    /// Every verified record, in pack order.
    pub entries: Vec<ObjectEntry>,
    /// Pack file length.
    pub file_len: u64,
    /// The pack header is missing or wrong (records are still scanned).
    pub bad_header: bool,
    /// Corrupt regions followed by at least one verified record.
    pub corrupt: Vec<ScanIssue>,
    /// Trailing bytes after the last verified record (a torn tail).
    pub torn_tail: Option<ScanIssue>,
}

/// Scans pack `pack` at `path`, verifying every record.
///
/// The whole pack is read into memory (at most a little over
/// [`PACK_TARGET_SIZE`] for packs this writer produced).
pub fn scan_pack(pack: u32, path: &Path) -> Result<PackScan, ObjectError> {
    let buf = fs::read(path).map_err(io_err("reading pack", path))?;
    let bad_header = parse_pack_header(&buf) != Some(pack);
    let len = buf.len();
    let mut entries = Vec::new();
    let mut corrupt = Vec::new();
    let mut torn_tail = None;
    let mut pos = (PACK_HEADER_LEN as usize).min(len);
    while pos < len {
        match parse_record(&buf[pos..]) {
            Ok((h, n)) => {
                entries.push(entry_of(&h, pack, pos as u64));
                pos += n;
            }
            Err(reason) => match find_next_record(&buf, pos + 1) {
                Some(next) => {
                    corrupt.push(ScanIssue {
                        offset: pos as u64,
                        len: (next - pos) as u64,
                        reason,
                    });
                    pos = next;
                }
                None => {
                    torn_tail = Some(ScanIssue {
                        offset: pos as u64,
                        len: (len - pos) as u64,
                        reason,
                    });
                    break;
                }
            },
        }
    }
    Ok(PackScan {
        pack,
        entries,
        file_len: len as u64,
        bad_header,
        corrupt,
        torn_tail,
    })
}

/// The offset of the first record magic at or after `from` that starts a
/// fully verified record.
fn find_next_record(buf: &[u8], from: usize) -> Option<usize> {
    let mut pos = from;
    while pos + RECORD_MAGIC.len() <= buf.len() {
        let rel = buf[pos..]
            .windows(RECORD_MAGIC.len())
            .position(|w| w == RECORD_MAGIC)?;
        let at = pos + rel;
        if parse_record(&buf[at..]).is_ok() {
            return Some(at);
        }
        pos = at + 1;
    }
    None
}

/// The result of [`rebuild_index`].
#[derive(Debug, Clone, Default)]
pub struct RebuildReport {
    /// Packs scanned.
    pub packs: usize,
    /// Verified records found (duplicates included).
    pub records: usize,
    /// Packs with a bad header.
    pub bad_headers: Vec<u32>,
    /// Corrupt regions skipped in the middle of packs.
    pub corrupt: Vec<(u32, ScanIssue)>,
    /// Torn tails ignored.
    pub torn_tails: Vec<(u32, ScanIssue)>,
}

/// Rebuilds `index` from every pack in `packs_dir`: inserts each verified
/// record (first occurrence of a key wins, in pack order), one batch per
/// pack. Torn tails and corrupt regions are reported, not indexed.
pub fn rebuild_index(
    packs_dir: &Path,
    index: &dyn ObjectIndex,
) -> Result<RebuildReport, ObjectError> {
    let mut report = RebuildReport::default();
    for (id, path) in list_packs(packs_dir)? {
        let scan = scan_pack(id, &path)?;
        index.insert_batch(&scan.entries)?;
        report.packs += 1;
        report.records += scan.entries.len();
        if scan.bad_header {
            report.bad_headers.push(id);
        }
        report
            .corrupt
            .extend(scan.corrupt.into_iter().map(|i| (id, i)));
        report.torn_tails.extend(scan.torn_tail.map(|i| (id, i)));
    }
    Ok(report)
}

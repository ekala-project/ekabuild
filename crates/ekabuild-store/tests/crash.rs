//! Crash safety of the object layer under SIGKILL.
//!
//! A child process (this test binary, re-executed) ingests files in a loop
//! and commits them following the ordering contract: `prepare_commit` (pack
//! fdatasync), then append the rows to a journal file and fsync it (standing
//! in for the database transaction), then insert them into its in-memory
//! index. The parent kills it with SIGKILL at pseudo-random times, then:
//!
//! 1. simulates power loss by truncating the newest pack to a random length
//!    no shorter than the store's last reported synced length, recorded in
//!    the journal (unsynced bytes may vanish; synced ones may not);
//! 2. loads the journal as the index and proves every indexed object reads
//!    back verified, and every indexed file reads back whole;
//! 3. rebuilds an index from the packs and checks it covers the journal.
//!
//! The child also appends verbatim records (`ingest_records`, M4) between
//! files.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekabuild_store::objects::{
    Codec, MemoryIndex, ObjectEntry, ObjectIndex, ObjectKind, ObjectLocation, ObjectStore,
    RawRecord, StoreOptions, list_packs, rebuild_index,
};
use ekacas::{BlobDigest, Digest};

const CHILD_ENV: &str = "EKABUILD_STORE_CRASH_CHILD";
const SEED_ENV: &str = "EKABUILD_STORE_CRASH_SEED";
const ITERATIONS: u64 = 24;
const ENTRY_LEN: usize = 1 + 32 + 4 + 8 + 1 + 4 + 4;

/// splitmix64: a tiny deterministic PRNG.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&seed.to_le_bytes());
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(b"crash test");
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    // Make half of each file compressible.
    for b in &mut out[len / 2..] {
        *b &= 0x07;
    }
    out
}

fn encode_entry(e: &ObjectEntry, out: &mut Vec<u8>) {
    out.push(e.kind as u8);
    out.extend_from_slice(e.digest.as_bytes());
    out.extend_from_slice(&e.location.pack.to_le_bytes());
    out.extend_from_slice(&e.location.offset.to_le_bytes());
    out.push(e.location.codec as u8);
    out.extend_from_slice(&e.location.raw_len.to_le_bytes());
    out.extend_from_slice(&e.location.stored_len.to_le_bytes());
}

fn decode_entry(b: &[u8]) -> ObjectEntry {
    ObjectEntry {
        kind: ObjectKind::from_u8(b[0]).unwrap(),
        digest: Digest::try_from(&b[1..33]).unwrap(),
        location: ObjectLocation {
            pack: u32::from_le_bytes(b[33..37].try_into().unwrap()),
            offset: u64::from_le_bytes(b[37..45].try_into().unwrap()),
            codec: Codec::from_u8(b[45]).unwrap(),
            raw_len: u32::from_le_bytes(b[46..50].try_into().unwrap()),
            stored_len: u32::from_le_bytes(b[50..54].try_into().unwrap()),
        },
    }
}

/// Journal batch: `u32le pack | u64le synced_len | u32le n | n entries |
/// BLAKE3(all before)`. `(pack, synced_len)` is the store's own report of
/// what is durable when the batch is committed.
fn encode_batch(extent: Option<(u32, u64)>, entries: &[ObjectEntry]) -> Vec<u8> {
    let (pack, synced) = extent.unwrap_or((u32::MAX, 0));
    let mut out = pack.to_le_bytes().to_vec();
    out.extend_from_slice(&synced.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        encode_entry(e, &mut out);
    }
    let h = blake3::hash(&out);
    out.extend_from_slice(h.as_bytes());
    out
}

/// The committed state: entries, the last recorded synced extent, and the
/// valid journal length.
struct Journal {
    entries: Vec<ObjectEntry>,
    extent: Option<(u32, u64)>,
    valid_len: u64,
}

/// Loads every complete batch.
fn load_journal(path: &Path) -> Journal {
    let buf = fs::read(path).unwrap_or_default();
    let mut pos = 0;
    let mut j = Journal {
        entries: Vec::new(),
        extent: None,
        valid_len: 0,
    };
    while let Some(head) = buf.get(pos..pos + 16) {
        let pack = u32::from_le_bytes(head[..4].try_into().unwrap());
        let synced = u64::from_le_bytes(head[4..12].try_into().unwrap());
        let n = u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize;
        let end = pos + 16 + n * ENTRY_LEN;
        let Some(sum) = buf.get(end..end + 32) else {
            break;
        };
        if blake3::hash(&buf[pos..end]).as_bytes() != sum {
            break;
        }
        j.entries
            .extend(buf[pos + 16..end].chunks(ENTRY_LEN).map(decode_entry));
        j.extent = (pack != u32::MAX).then_some((pack, synced));
        pos = end + 32;
    }
    j.valid_len = pos as u64;
    j
}

fn options() -> StoreOptions {
    StoreOptions::default().with_pack_target_size(2 << 20)
}

/// The child: ingest and commit until killed (or a safety deadline).
fn child_main(dir: &Path, seed: u64) {
    let journal = dir.join("journal");
    let Journal {
        entries,
        valid_len: valid,
        ..
    } = load_journal(&journal);
    let mut jf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&journal)
        .unwrap();
    // Drop a torn batch so new batches are reachable.
    jf.set_len(valid).unwrap();
    let index = Arc::new(MemoryIndex::new());
    index.insert_batch(&entries).unwrap();
    let store = ObjectStore::open_with(&dir.join("cas"), index.clone(), options()).unwrap();

    let mut rng = Rng(seed);
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        for _ in 0..=rng.below(6) {
            // Sizes around the threshold, and content seeds from a small
            // pool so files and chunks repeat across runs.
            let len = match rng.below(4) {
                0 => rng.below(70_000),
                1 => rng.below(400_000),
                _ => rng.below(8_000),
            } as usize;
            let data = content(len, rng.below(500));
            store.put_file(&data[..], len as u64).unwrap();
        }
        // M4: records fetched from a cache, appended verbatim.
        if rng.below(3) == 0 {
            let recs: Vec<Vec<u8>> = (0..=rng.below(3))
                .map(|_| {
                    let data = content(rng.below(60_000) as usize, 1000 + rng.below(200));
                    ekacas::pack::prepare_record(ObjectKind::Chunk, Digest::of(&data), &data)
                        .unwrap()
                        .bytes
                })
                .collect();
            let raw: Vec<RawRecord<'_>> = recs.iter().map(|r| RawRecord(r)).collect();
            store.ingest_records(&raw).unwrap();
        }
        let entries = store.prepare_commit().unwrap();
        if entries.is_empty() {
            continue;
        }
        let extent = store.synced_extent();
        jf.write_all(&encode_batch(extent, &entries)).unwrap();
        jf.sync_data().unwrap();
        index.insert_batch(&entries).unwrap();
        store.mark_committed(&entries);
    }
}

#[test]
fn crash_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return; // Only runs when spawned by `crash_loop`.
    };
    let seed = std::env::var(SEED_ENV).unwrap().parse().unwrap();
    child_main(Path::new(&dir), seed);
}

/// Simulates power loss: cut the newest pack at a random length not below
/// what the store last reported as synced. A pack with nothing synced may
/// vanish entirely (its directory entry was never synced either). Earlier
/// packs were synced on rotation. The cut ignores where committed records
/// end, so committing before syncing would make this test fail.
fn lose_unsynced_tail(packs: &Path, extent: Option<(u32, u64)>, rng: &mut Rng) {
    let Some((id, path)) = list_packs(packs).unwrap().pop() else {
        return;
    };
    let len = fs::metadata(&path).unwrap().len();
    let durable = match extent {
        Some((p, synced)) if p == id => synced.min(len),
        _ => {
            if rng.below(4) == 0 {
                fs::remove_file(&path).unwrap();
                return;
            }
            0
        }
    };
    let cut = durable + rng.below(len - durable + 1);
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(cut)
        .unwrap();
}

fn verify(dir: &Path) -> (usize, usize, usize) {
    let entries = load_journal(&dir.join("journal")).entries;
    let index = Arc::new(MemoryIndex::new());
    index.insert_batch(&entries).unwrap();
    let store = ObjectStore::open(&dir.join("cas"), index.clone()).unwrap();

    // Every indexed object reads back verified.
    let mut files = 0;
    for e in &entries {
        store
            .get(e.digest, e.kind)
            .unwrap_or_else(|err| panic!("indexed {} unreadable: {err}", e.kind));
        if e.kind == ObjectKind::BlobIndex
            || (e.kind == ObjectKind::Chunk && e.location.raw_len < 70_000)
        {
            // Chunked files fully, and (possibly) small files.
            let d = BlobDigest::new(e.digest);
            let data = store.read_file(d).unwrap().read_all().unwrap();
            assert_eq!(BlobDigest::of(&data), d);
            files += 1;
        }
    }

    // The packs alone recover at least every committed row.
    let rebuilt = MemoryIndex::new();
    let report = rebuild_index(store.packs_dir(), &rebuilt).unwrap();
    assert!(report.corrupt.is_empty(), "{:?}", report.corrupt);
    // Only a pack with nothing committed may have lost its header.
    for id in &report.bad_headers {
        assert!(entries.iter().all(|e| e.location.pack != *id));
    }
    for e in &entries {
        assert!(rebuilt.contains(&e.key()).unwrap(), "rebuild lost {e:?}");
    }
    let rebuilt_store = ObjectStore::open(&dir.join("cas"), Arc::new(rebuilt)).unwrap();
    for e in &entries {
        rebuilt_store.get(e.digest, e.kind).unwrap();
    }
    (entries.len(), files, report.torn_tails.len())
}

#[test]
fn crash_loop() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let dir: PathBuf = tmp.path().to_path_buf();
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0x5eed);
    let mut last = 0;
    let mut grew = 0;
    let mut torn_seen = 0;
    for iter in 0..ITERATIONS {
        let mut child = Command::new(&exe)
            .args(["crash_child", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, &dir)
            .env(SEED_ENV, (iter + 1).to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map(ekabuild_store::testutil::KillOnDrop)
            .unwrap();
        std::thread::sleep(Duration::from_millis(30 + rng.below(250)));
        // `kill` sends SIGKILL on Unix.
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success(), "child exited early: {status:?}");

        let extent = load_journal(&dir.join("journal")).extent;
        lose_unsynced_tail(&dir.join("cas").join("packs"), extent, &mut rng);
        let (n, files, torn) = verify(&dir);
        torn_seen += usize::from(torn > 0);
        assert!(n >= last);
        if n > last {
            grew += 1;
        }
        last = n;
        eprintln!(
            "crash iteration {iter}: {n} indexed objects, {files} files verified, \
             {torn} torn tails ignored"
        );
    }
    // The child made progress in most runs.
    assert!(
        grew >= ITERATIONS / 2,
        "only {grew} runs committed anything"
    );
    // Kills and simulated power loss really left torn records behind.
    assert!(torn_seen > 0);
    // Sanity: the journal is a real file we can still open.
    File::open(dir.join("journal")).unwrap();
}

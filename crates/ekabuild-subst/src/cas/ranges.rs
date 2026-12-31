//! Range planning and record verification (`docs/m4-design.md` §2.4,
//! §5.2 step 3).
//!
//! Needed records of one pack are sorted by offset and **coalesced**: a
//! record at most `max_gap` bytes after the current run joins it, as long
//! as the run stays within `max_run` bytes (8 MiB). Each run is one
//! single-range GET; the gap bytes are wasted but save a round trip.

use bytes::Bytes;
use ekacas::pack::{self, ObjectKind, header_len};

use crate::sink::{ObjectKey, VerifiedRecord};

/// One record to fetch: its offset and length in the pack, and an index
/// into the caller's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub offset: u64,
    pub len: u64,
    pub idx: usize,
}

/// A byte range `start..end` of a pack covering `items`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub start: u64,
    pub end: u64,
    pub items: Vec<Item>,
}

impl Run {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

/// Coalesce `items` (any order) into runs. A run never exceeds `max_run`
/// bytes unless a single record does (it then gets a run of its own).
pub fn coalesce(mut items: Vec<Item>, max_gap: u64, max_run: u64) -> Vec<Run> {
    items.sort_by_key(|i| (i.offset, i.len));
    let mut runs: Vec<Run> = Vec::new();
    for it in items {
        let end = it.offset.saturating_add(it.len);
        if let Some(r) = runs.last_mut()
            && it.offset <= r.end.saturating_add(max_gap)
            && end.max(r.end) - r.start <= max_run
        {
            r.end = r.end.max(end);
            r.items.push(it);
            continue;
        }
        runs.push(Run {
            start: it.offset,
            end,
            items: vec![it],
        });
    }
    runs
}

/// The largest record a location may claim for `kind`: header plus the
/// largest payload (a chunk is at most 64 KiB raw, and stored no larger;
/// other kinds are bounded by `max_run`).
pub fn max_record_len(kind: ObjectKind, max_run: u64) -> u64 {
    match kind {
        ObjectKind::Chunk => header_len(kind) as u64 + u64::from(ekacas::chunking::CHUNK_MAX),
        _ => max_run,
    }
}

/// Verify the record `bytes` fetched for `key`: it parses strictly, spans
/// exactly `bytes`, has the requested kind and digest (and `raw_len`, if
/// the authenticated tree says how long the object is), and its payload
/// decompresses within `raw_len` to content whose BLAKE3 is the digest
/// (the blob-index `check`, for blob indexes).
///
/// The header (kind, digest, `raw_len` within its kind's cap, length) is
/// checked before the payload is decompressed, so an unasked-for or
/// oversized record costs no decompression (concern 281).
pub fn verify_record(
    key: ObjectKey,
    raw_len: Option<u32>,
    bytes: Bytes,
) -> Result<VerifiedRecord, String> {
    let h = pack::parse_header(&bytes).map_err(|e| e.to_string())?;
    if (h.kind, h.digest) != key {
        return Err(format!(
            "record is {} {}, not the requested {} {}",
            h.kind, h.digest, key.0, key.1
        ));
    }
    if let Some(l) = raw_len
        && h.raw_len != l
    {
        return Err(format!("object is {} bytes, the tree says {l}", h.raw_len));
    }
    if h.record_len() < bytes.len() as u64 {
        return Err(format!(
            "record is {} bytes, the location says {}",
            h.record_len(),
            bytes.len()
        ));
    }
    let (h, _, _raw) = pack::parse_record_raw(&bytes).map_err(|e| e.to_string())?;
    Ok(VerifiedRecord::new(h, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekacas::Digest;

    fn it(offset: u64, len: u64, idx: usize) -> Item {
        Item { offset, len, idx }
    }

    #[test]
    fn coalescing() {
        // Adjacent, within the gap, beyond the gap.
        let runs = coalesce(
            vec![
                it(200, 50, 2),
                it(16, 100, 0),
                it(116, 50, 1),
                it(1000, 10, 3),
            ],
            100,
            1 << 20,
        );
        assert_eq!(runs.len(), 2);
        assert_eq!((runs[0].start, runs[0].end), (16, 250));
        assert_eq!(
            runs[0].items.iter().map(|i| i.idx).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!((runs[1].start, runs[1].end), (1000, 1010));
        // The run cap splits.
        let runs = coalesce(vec![it(16, 60, 0), it(76, 60, 1), it(136, 60, 2)], 0, 120);
        assert_eq!(runs.len(), 2);
        assert_eq!((runs[0].start, runs[0].end, runs[1].start), (16, 136, 136));
        // A record larger than the cap gets its own run.
        let runs = coalesce(vec![it(16, 500, 0), it(516, 10, 1)], 0, 100);
        assert_eq!(runs.len(), 2);
        // Overlapping (lying) locations stay in one run.
        let runs = coalesce(vec![it(16, 100, 0), it(50, 100, 1)], 0, 1000);
        assert_eq!((runs.len(), runs[0].end), (1, 150));
    }

    #[test]
    fn verification() {
        let raw = vec![7u8; 3000];
        let d = Digest::of(&raw);
        let rec = pack::prepare_record(ObjectKind::Chunk, d, &raw).unwrap();
        let bytes = Bytes::from(rec.bytes.clone());
        let ok = verify_record((ObjectKind::Chunk, d), Some(3000), bytes.clone()).unwrap();
        assert_eq!(ok.key(), (ObjectKind::Chunk, d));
        // Wrong kind, wrong digest, wrong length, trailing bytes, corrupt.
        assert!(verify_record((ObjectKind::Directory, d), None, bytes.clone()).is_err());
        assert!(verify_record((ObjectKind::Chunk, Digest::of(b"x")), None, bytes.clone()).is_err());
        assert!(verify_record((ObjectKind::Chunk, d), Some(2999), bytes.clone()).is_err());
        let mut long = rec.bytes.clone();
        long.push(0);
        assert!(verify_record((ObjectKind::Chunk, d), None, Bytes::from(long)).is_err());
        let mut bad = rec.bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_record((ObjectKind::Chunk, d), None, Bytes::from(bad)).is_err());
    }

    /// The header is checked before the payload is touched (concern 281):
    /// an unasked-for object or an oversized one is refused on its header,
    /// whatever its (here undecodable) payload.
    #[test]
    fn header_is_checked_before_decompressing() {
        let d = Digest::of(b"dir");
        let junk = vec![0u8; 100];
        let rec = |raw_len| {
            let r = pack::encode_record(
                ObjectKind::Directory,
                d,
                pack::Codec::Zstd,
                raw_len,
                &junk,
                None,
            )
            .unwrap();
            Bytes::from(r.bytes)
        };
        let other = (ObjectKind::Directory, Digest::of(b"other"));
        let e = verify_record(other, None, rec(1 << 20)).err().unwrap();
        assert!(e.contains("not the requested"), "{e}");
        let e = verify_record((ObjectKind::Directory, d), Some(5), rec(1 << 20))
            .err()
            .unwrap();
        assert!(e.contains("the tree says 5"), "{e}");
        let e = verify_record((ObjectKind::Directory, d), None, rec(256 << 20))
            .err()
            .unwrap();
        assert!(e.contains("more than the 67108864 allowed"), "{e}");
    }
}

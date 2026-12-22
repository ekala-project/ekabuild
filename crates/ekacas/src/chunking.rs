//! Content-defined chunking of file blobs.
//!
//! Large blobs are split with FastCDC v2020 (`fastcdc::v2020::FastCDC`, crate
//! version pinned `=3.2.1`, default normalisation level 1, gear seed 0) at
//! min/avg/max = 4/16/64 KiB. Each chunk is addressed by
//! [`ChunkDigest`](crate::ChunkDigest) = BLAKE3 of its bytes. The blob's
//! own [`BlobDigest`](crate::BlobDigest) is always BLAKE3 of the whole
//! contents, whether or not the blob is chunked.
//!
//! **The parameters and the cut-point algorithm are part of the storage
//! format.** Changing either one moves cut points and breaks dedup between
//! old and new data. The golden test in this module pins the exact cut points
//! on fixed input.
//!
//! Why 16 KiB rather than casita/snix's 256 KiB: on measured nixpkgs channel
//! bumps, whole-file dedup saves almost nothing over plain NARs, while 16 KiB
//! CDC saves about 30% (daily bump) up to 2.1x (weekly glibc rebuild). It
//! also dedups 2–5 points better than 64 KiB, at about 2x the records
//! (`research/experiments/dedup-results.md`, `research/cas/design-space.md`
//! §3).

use fastcdc::v2020::FastCDC;

/// Minimum chunk length (4 KiB).
pub const CHUNK_MIN: u32 = 4 * 1024;
/// Target average chunk length (16 KiB).
pub const CHUNK_AVG: u32 = 16 * 1024;
/// Maximum chunk length (64 KiB).
pub const CHUNK_MAX: u32 = 64 * 1024;

/// Blobs of at most this many bytes are stored as one chunk, without CDC.
///
/// The value is 64 KiB, the same as [`CHUNK_MAX`], because:
///
/// - Every blob that is not chunked fits in one maximum-size chunk, so a store
///   never holds a stored piece larger than `CHUNK_MAX`.
/// - 63–79% of store files are under 16 KiB (design-space §3). Splitting files
///   that small into 4–16 KiB pieces would add index records and per-chunk
///   overhead (for example, weaker zstd on smaller inputs) for little dedup:
///   a small file that changes usually changes as a whole.
/// - For an unchunked blob, the blob digest is also its only chunk digest, so
///   small files need no chunk list at all.
pub const CHUNK_THRESHOLD: u64 = CHUNK_MAX as u64;

/// One chunk of a blob: a byte range of the contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkRange {
    /// Start offset in the blob.
    pub offset: u64,
    /// Length in bytes, at most [`CHUNK_MAX`].
    pub length: u32,
}

impl ChunkRange {
    /// The range as `start..end`, for slicing.
    ///
    /// Returns `None` if the range does not fit in `usize`. That cannot
    /// happen for ranges this module produced from an in-memory slice.
    pub fn as_range(&self) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(self.offset).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        Some(start..end)
    }
}

/// Whether a blob of `len` bytes is chunked with CDC, which happens only
/// above [`CHUNK_THRESHOLD`].
pub const fn is_chunked(len: u64) -> bool {
    len > CHUNK_THRESHOLD
}

/// The chunk boundaries of `data`, in order, covering it exactly.
///
/// - The empty blob has no chunks.
/// - A blob of at most [`CHUNK_THRESHOLD`] bytes is one chunk.
/// - Larger blobs are cut by FastCDC v2020 with the frozen parameters.
pub fn chunk_boundaries(data: &[u8]) -> Vec<ChunkRange> {
    if data.is_empty() {
        return Vec::new();
    }
    if !is_chunked(data.len() as u64) {
        // len <= CHUNK_THRESHOLD = u32 range, so this cannot truncate.
        return vec![ChunkRange {
            offset: 0,
            length: data.len() as u32,
        }];
    }
    FastCDC::new(data, CHUNK_MIN, CHUNK_AVG, CHUNK_MAX)
        .map(|c| ChunkRange {
            offset: c.offset as u64,
            // FastCDC never yields a chunk longer than CHUNK_MAX.
            length: c.length as u32,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1 MiB of deterministic pseudo-random bytes: the BLAKE3 XOF of a fixed
    /// message under a fixed key.
    fn golden_input() -> Vec<u8> {
        let mut h = blake3::Hasher::new_keyed(&[0x42; 32]);
        h.update(b"ekacas chunking golden v1");
        let mut out = vec![0u8; 1 << 20];
        h.finalize_xof().fill(&mut out);
        out
    }

    fn assert_covers(data: &[u8], chunks: &[ChunkRange]) {
        let mut pos = 0u64;
        for c in chunks {
            assert_eq!(c.offset, pos);
            assert!(c.length > 0 && c.length <= CHUNK_MAX);
            pos += u64::from(c.length);
        }
        assert_eq!(pos, data.len() as u64);
    }

    #[test]
    fn small_blobs_are_one_chunk() {
        assert!(chunk_boundaries(&[]).is_empty());
        for len in [1usize, 4095, 4096, 65535, 65536] {
            let data = vec![7u8; len];
            assert_eq!(
                chunk_boundaries(&data),
                vec![ChunkRange {
                    offset: 0,
                    length: len as u32
                }]
            );
        }
        assert!(!is_chunked(CHUNK_THRESHOLD));
        assert!(is_chunked(CHUNK_THRESHOLD + 1));
    }

    #[test]
    fn just_above_threshold_is_cdc() {
        let data = &golden_input()[..65537];
        let chunks = chunk_boundaries(data);
        assert_covers(data, &chunks);
        assert!(chunks.len() > 1);
    }

    #[test]
    fn constant_data_cuts_at_max() {
        let data = vec![0u8; 200_000];
        let chunks = chunk_boundaries(&data);
        assert_covers(&data, &chunks);
        assert!(
            chunks[..chunks.len() - 1]
                .iter()
                .all(|c| c.length == CHUNK_MAX)
        );
    }

    /// Expected `(offset, length)` cut points of [`golden_input`].
    #[rustfmt::skip]
    const GOLDEN_CUTS: [(u64, u32); 49] = [
        (0, 31157),
        (31157, 31374),
        (62531, 16419),
        (78950, 21883),
        (100833, 30713),
        (131546, 25507),
        (157053, 22752),
        (179805, 21338),
        (201143, 36933),
        (238076, 20202),
        (258278, 22180),
        (280458, 10415),
        (290873, 24980),
        (315853, 17278),
        (333131, 17064),
        (350195, 24964),
        (375159, 25070),
        (400229, 5569),
        (405798, 20492),
        (426290, 30792),
        (457082, 23485),
        (480567, 32549),
        (513116, 18682),
        (531798, 46939),
        (578737, 26568),
        (605305, 23932),
        (629237, 29546),
        (658783, 13439),
        (672222, 17707),
        (689929, 22776),
        (712705, 26666),
        (739371, 32315),
        (771686, 6267),
        (777953, 21276),
        (799229, 32222),
        (831451, 12015),
        (843466, 4401),
        (847867, 11703),
        (859570, 10456),
        (870026, 10762),
        (880788, 25513),
        (906301, 27893),
        (934194, 16571),
        (950765, 20148),
        (970913, 23289),
        (994202, 17517),
        (1011719, 9510),
        (1021229, 19487),
        (1040716, 7860),
    ];

    /// Golden cut points: guards the frozen parameters and the pinned fastcdc
    /// implementation. If this fails after a dependency change, the storage
    /// format has changed. Do not update the expected values; pin the old
    /// algorithm instead.
    #[test]
    fn golden_cut_points() {
        let data = golden_input();
        // Pins the input generator, so a failure below is about chunking.
        assert_eq!(
            blake3::hash(&data).to_hex().as_str(),
            "dd08f636e4bf611ba8df2b08ce218e161f94c2470df89503afe29ee9fb46bff4"
        );
        let got: Vec<(u64, u32)> = chunk_boundaries(&data)
            .iter()
            .map(|c| (c.offset, c.length))
            .collect();
        let expected: &[(u64, u32)] = &GOLDEN_CUTS;
        assert_eq!(got, expected);
        assert_covers(&data, &chunk_boundaries(&data));
    }

    #[test]
    fn edit_only_moves_local_cut_points() {
        // Inserting bytes near the start shifts later chunks but should leave
        // most of them identical, which is the point of CDC.
        let data = golden_input();
        let mut edited = data.clone();
        edited.splice(1000..1000, *b"inserted");
        let digests = |d: &[u8]| -> std::collections::HashSet<crate::ChunkDigest> {
            chunk_boundaries(d)
                .iter()
                .map(|c| crate::ChunkDigest::of(&d[c.as_range().unwrap()]))
                .collect()
        };
        let a = digests(&data);
        let b = digests(&edited);
        let shared = a.intersection(&b).count();
        assert!(shared + 3 >= a.len(), "shared {shared} of {}", a.len());
    }
}

//! Pack file and pack record formats. The format itself lives in
//! [`ekacas::pack`] (shared with published packs and ekapkgs-serve,
//! Decision 30 D2); this module re-exports it and adds the conversions to
//! index rows. Bytes on disk are unchanged (see the [module docs](super)).

pub use ekacas::pack::{
    CHECK_LEN, PACK_HEADER_LEN, PACK_MAGIC, RECORD_HEADER_LEN, RECORD_MAGIC, RecordError,
};
pub(crate) use ekacas::pack::{
    EncodedRecord, RecordHeader, decode_payload, header_len, pack_header, parse_pack_header,
    parse_record_raw,
};
// The store's own packs may hold zstd blob indexes written before the
// blob-index ratio rule (concern 281): read them without it. Records from
// elsewhere go through the strict [`parse_record_raw`] or
// [`ekacas::pack::parse_header`].
pub(crate) use ekacas::pack::{parse_header_own as parse_header, parse_record_own as parse_record};

use super::{ObjectEntry, ObjectLocation};

/// Where `rec` lands when appended to pack `pack` at `offset`.
pub(crate) fn location_of(rec: &EncodedRecord, pack: u32, offset: u64) -> ObjectLocation {
    ObjectLocation {
        pack,
        offset,
        codec: rec.codec,
        raw_len: rec.raw_len,
        stored_len: rec.stored_len,
    }
}

/// The index entry for a record parsed at `offset` of pack `pack`.
pub(crate) fn entry_of(h: &RecordHeader, pack: u32, offset: u64) -> ObjectEntry {
    ObjectEntry {
        kind: h.kind,
        digest: h.digest,
        location: ObjectLocation {
            pack,
            offset,
            codec: h.codec,
            raw_len: h.raw_len,
            stored_len: h.stored_len,
        },
    }
}

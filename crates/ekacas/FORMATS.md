# ekacas formats

This file defines, byte by byte, every format `ekacas` reads and writes:
the object model (frozen in M1) and the **ekacas cache v1** substitution
formats (M4, `docs/m4-design.md` §2, Decision 30). The formats are licensed
like the crate (MIT OR Apache-2.0), and so are the golden vectors in
`testdata/cache-v1/`.

**Freezing.** Every format here is versioned (a magic, a name such as
`directory.v1`, or a path prefix such as `cas/v1/`) and frozen. A change
needs a new version, not new golden values. Golden tests:
`tests/golden.rs`, `tests/blob_golden.rs` (objects), `tests/golden_cache.rs`
(cache v1, including the M4b delta object and the M7c `ekm.v2` manifest). Property tests: `tests/properties.rs`,
`tests/cache_properties.rs`.

**Canonical encodings.** Every encoding has exactly one byte string per
value, and every decoder rejects anything else: unknown versions, flags,
kinds or tags; unsorted or duplicate entries; out-of-range values; trailing
bytes. The only exception is the zstd-compressed bytes themselves: any
conforming zstd encoder may produce them, so canonicality is defined over
the decompressed content (and, for pack records, over everything except the
zstd frame's internals).

## 0. Conventions

- Integers are unsigned little-endian: `u8`, `u32le`, `u64le`. There are no
  varints and no alignment or padding.
- `[32]` is 32 raw bytes: a BLAKE3 digest, or for `nar_hash` a SHA-256.
- `str` (cache formats) is `u32le len` followed by `len` bytes, with
  `len ≤ 4096`. Strings are UTF-8 unless stated otherwise.
- `count` is a `u32le` number of entries. A decoder rejects a count larger
  than *(remaining bytes) / (minimum entry size)* before allocating.
- Digest text forms: lowercase hex (64 characters) in the cache formats;
  `blake3-<unpadded base64url>` is the crate's display form.
- **zstd frame** (cache formats): exactly one zstd frame with the content
  size in the frame header, no dictionary; encoders use level 3 and no
  checksum. A decoder reads the declared content size, checks it against the
  cap *before* allocating, requires the frame to span the whole input (no
  second frame, skippable frame or trailing byte), and decompresses with a
  capacity of exactly the declared size.

## 1. Objects (frozen in M1)

All identities are plain unkeyed BLAKE3 (Decision 19). Objects are keyed by
`(kind, digest)`:

| Kind | Byte | Content | Key |
|---|---|---|---|
| chunk | 1 | raw file bytes, 0 to 65536 bytes | `BLAKE3(content)` |
| directory | 2 | `directory.v1`, at most 64 MiB | `BLAKE3(encoding)` |
| blob-index | 3 | `blob.v1` | the **blob** digest, `BLAKE3(whole file)` |

Kind 4 (`delta`, §7) is not an object of this model: it exists only in
published delta packs, and the local store never holds one.

A file of at most 65536 bytes (`CHUNK_THRESHOLD`) is one chunk and its blob
digest is its chunk digest; a larger file is FastCDC v2020 chunks
(`fastcdc =3.2.1`, min/avg/max 4096/16384/65536, normalisation level 1) plus
a blob index.

### 1.1 `directory.v1`

Byte-identical to casita's `casita.directory.v1`.

```text
u64le entry_count
entry_count × (strictly ascending by raw name bytes):
  u8    tag              0 directory, 1 file, 2 symlink
  u64le name_len
  name                   1..255 bytes, no NUL or '/', not "." or ".."
  tag 0: [32] digest | u64le size        (size = the child's recursive entry count)
  tag 1: [32] digest | u64le size | u8 executable (0 | 1)
  tag 2: u64le target_len | target       (1..4095 bytes, no NUL)
```

A directory's recursive count (`size`) is the sum over its entries of 1,
plus the child's own `size` for subdirectories.

The encoding is at most **64 MiB** (67,108,864 bytes, `MAX_DIRECTORY_LEN`;
rule added 2026-12-30, concern 281). An entry is at most 305 bytes (a file
with a 255-byte name; 304 for a directory) or 4367 (a symlink with a
4095-byte target), but nothing bounds their number, so the cap is fixed
rather than derived: it holds at least 220,000 entries with maximal names,
about 800,000 at 30-byte names, and 15,000 maximal symlinks. A writer
refuses a larger directory (the path cannot be ingested, a divergence from
Nix, which has no such limit) and every reader rejects one, as a record
(§2.2) and in a manifest (§3). Directories are not bounded by a ratio as
blob indexes are (§2.2): a symlink farm's targets are repetitive and
compress well, so a ratio rule would store common directories raw.

### 1.2 `blob.v1`

```text
u64le total_size                         > 65536
u64le chunk_count
chunk_count × (content order):
  [32]  chunk digest
  u32le chunk_len                        1..65536; ≥ 4096 except the last
```

Length is exactly `16 + 36 × chunk_count`, and the lengths sum to
`total_size`. There is no cap on `chunk_count` below the record's `u32`
`raw_len` (a file's size is not bounded, as in Nix); a zstd blob-index
record is instead bounded by its compression ratio (§2.2). Correctness (that the chunks really make up the blob) is
proven only by re-hashing the concatenation against the blob digest.

## 2. Packs: `EKBPACK1` / `EKOB` (local and wire, Decision 30 D2)

The local object store and published caches use the same bytes. A local
pack is `<cas>/packs/pack-<id:010>.ekp`; a published pack has `pack_id = 0`
and is named by the BLAKE3 of its whole bytes (§6).

### 2.1 Pack header (16 bytes)

```text
off len
0   8   magic "EKBPACK1"
8   4   u32le pack_id                    (0 for published packs)
12  4   zero
```

### 2.2 Record

Records follow the header back to back:

```text
off len
0   4   magic "EKOB"
4   1   kind                 1 chunk, 2 directory, 3 blob-index (4 delta: §7)
5   32  digest               the object key
37  1   codec                0 raw, 1 zstd
38  4   u32le raw_len        decompressed length
42  4   u32le stored_len     length of data
46  32  check                blob-index records only: BLAKE3(raw data)
46|78   stored_len  data
```

Header length: 46 bytes, or 78 for blob-index records.

Rules (all checked by `pack::parse_header` / `pack::decode_payload`):

- codec 0 (raw): `stored_len == raw_len`, and data is the object.
- codec 1 (zstd): `stored_len < raw_len` (an encoder stores raw unless zstd
  is strictly smaller and, for a blob index, within the ratio below; and
  always raw when empty); data is one zstd frame
  (§0) declaring exactly `raw_len` bytes, decompressed into a buffer of
  exactly `raw_len` bytes (a frame producing more fails there).
- `raw_len` is at most the cap of its kind (`pack::max_raw_len`): chunk
  65536; directory 67,108,864 (64 MiB, §1.1); blob-index `u32::MAX`; a
  delta record (kind 4) is raw and at most `MAX_DELTA_LEN` (64 MiB, §7.2).
- A **zstd blob-index** record has `raw_len ≤ 2 × stored_len + 4096`
  (`pack::zstd_ratio_ok`). A `blob.v1` is 36-byte entries whose first 32
  bytes are a BLAKE3 digest, which does not compress: measured at level 3
  (level 19), real indexes shrink by 0.6–1.6 % (1.7–2.5 %): libLLVM
  (220 MB, 10,214 chunks) 1.015 (1.025), a firmware blob 1.016, the
  mysql, rustc-src, dotnet-sdk and VSCodium tarballs (213–567 MB)
  1.006–1.013 (1.017–1.018); a file half random, half zeros 1.31 (1.33).
  Only an index of repeated chunks (runs of one byte value; a 1 GiB file of
  zeros: 5129) compresses more, and a writer stores such an index **raw**
  (codec 0, `stored_len == raw_len`), which this rule does not touch, so
  it refuses no object; it only loses the compression of an index that is
  about 0.05 % of its file. The 4096 bytes of slack keep small indexes free
  to compress.
- These bounds were added on 2026-12-30/31 (concern 281): before, a record
  of a few KiB could declare up to 4 GiB of zstd RLE blocks and a reader
  decompressed all of it before the hash check failed; now a bomb inflates
  at most 64 MiB (directory) or 2× its size plus 4 KiB (blob index). A
  reader checks them on the header, before allocating or decompressing.
  A store reading **its own** packs (`pack::parse_header_own`) skips only
  the ratio rule, so zstd blob indexes it wrote before the rule stay
  readable; it re-encodes such a record before it leaves the store.
- A reader that asked for one object (a cache range, a wire record
  stream, the local index) compares the header's kind and digest (and
  `raw_len`, when it knows it) with the key it asked for before
  decompressing (`pack::parse_record_for`).
- chunk and directory: `BLAKE3(raw) == digest`.
- blob-index: `BLAKE3(raw) == check`, and `raw` decodes as a strict
  `blob.v1`.
- A published pack (and a push upload) must be **exactly** the header
  followed by verified records: no torn tail, no gaps
  (`pack::PackRecords`). A published *delta pack* is the same with only
  delta records (§7), which `pack::PackRecords` and every local-store
  reader reject as an unknown kind. The local recovery scanner additionally tolerates
  torn tails and resynchronises after corrupt records; that is IO policy,
  not format.

A record is self-verifying, so push and fetch copy records verbatim, without
recompression.

## 3. Path manifest: `ekm.v1` (Decision 30 D3)

File: `cas/v1/m/<hashpart>.ekm`, one zstd frame (§0) of at most 64 MiB
declaring at most 512 MiB of content.

### 3.1 Content

```text
-- header --
[4]    magic "EKM1"
u32le  flags                    bit 0: delta section present; other bits must be 0
-- statement (what Sig and CASSig cover) --
str    store_path               full path
[32]   nar_hash                 SHA-256 of the NAR
u64le  nar_size                 > 0
count  n; n × str reference     full paths, strictly ascending by bytes
str    deriver                  "" = none
str    ca                       "" = none
node   root
-- signatures --
count  n; n × str sig           stock Sig, over the "1;" fingerprint
count  n; n × str cas_sig       CASSig, over the "ekacas-1;" fingerprint
-- tree (authenticated through root) --
count  n; n × (u32le len, directory.v1 bytes)
count  n; n × ([32] blob digest, u32le len, blob.v1 bytes)
-- layout (unauthenticated hints) --
count  n; n × str pack_url
count  n; n × (u8 kind, [32] digest, u32le pack, u64le offset, u32le record_len)
-- only if flags bit 0 --
count  n; n × ([32] target blob, [32] base blob, u32le pack, u64le offset, u32le record_len)
```

`node` (the same tag values as `directory.v1`):

```text
u8 0  directory: [32] digest | u64le size         (recursive entry count)
u8 1  file:      [32] digest | u64le size | u8 executable (0 | 1)
u8 2  symlink:   str target                       (1..4095 bytes, no NUL; any bytes)
```

### 3.2 Rules

Statement:
- `store_path` is `<store dir>/<32 nix32 chars>-<name>`, with an absolute
  store directory other than `/` (no empty, `.` or `..` components) and a
  name valid under upstream `checkName` (1..211 of `[A-Za-z0-9+-._?=]`, not
  `.`/`..` or starting `.-`/`..-`). At most 4096 bytes.
- References and the deriver are store paths in the **same** store
  directory. References are strictly ascending (so unique); the store path
  itself may be one. The deriver ends in `.drv`.
- `ca` is printable ASCII without spaces (not interpreted).
- `nar_size > 0`.

Signatures:
- Each is `<key name>:<base64>` in its canonical text: padded standard
  Base64, exactly as re-rendered after parsing (upstream's lenient forms,
  such as missing padding, are rejected here).
- Each list is strictly ascending by (key name bytes, raw signature bytes),
  the order of upstream's `std::set<Signature>`.

Tree:
- Directories are every directory reachable from `root`, each **once**, in
  walk order: a depth-first pre-order walk from the root, entries in name
  order, a directory emitted at its first visit. So the root directory (if
  any) is first. A non-directory root has none.
- Each directory's `size` in its parent (or in `root`) equals its own
  recursive count.
- No node is at depth ≥ 64 (the root is at depth 0), as NAR.
- Blob indexes are exactly those of the distinct file blobs of the tree
  larger than 65536 bytes, strictly ascending by blob digest, each with
  `total_size` equal to the file size. One blob digest never appears with
  two sizes.
- The sum of all file sizes, counting each occurrence, is ≤ `nar_size`.

Layout:
- Pack URLs are relative to the cache root: `/`-separated non-empty
  segments of `[A-Za-z0-9._~-]`, none `.` or `..`, at most 4096 bytes.
  Strictly ascending by bytes, and each is referenced by at least one
  location or delta.
- Locations are strictly ascending by `(kind, digest)`; `kind` is 1–3;
  `pack` indexes the URL table; `offset ≥ 16`; `record_len` is at least the
  record header length of `kind` (46 or 78); `offset + record_len` does not
  overflow. Locations need not cover the tree (a pushed manifest has an
  empty layout), and may name objects outside it.
- Deltas (M4b) are strictly ascending by `(target, base)`, with
  `target ≠ base`, `offset ≥ 16`, `record_len ≥ 46`. Flag bit 0 is set if
  and only if there is at least one delta. Each names a delta record
  (§7) from blob `base` to blob `target`; a target may have several
  deltas (from different bases), and need not be a file of the tree.

Nothing may follow the last section.

## 4. `CASRoot`, the fingerprint and `CASSig`

```text
CASRoot:      dir:<hex>:<count> | file:<hex>:<size>:<0|1> | symlink:<hex of target bytes>
fingerprint:  ekacas-1;<store_path>;sha256:<nix32 nar_hash>;<nar_size>;<refs>;<CASRoot>
CASSig:       <key name>:<base64 ed25519(fingerprint)>
```

- `<hex>` is 64 lowercase hex characters; numbers are decimal without sign
  or leading zeros; `<refs>` are the full reference paths, ascending,
  joined with `,` (empty when none). The parser (`parse_cas_root`) accepts
  only this form.
- nix32 is Nix's base-32 (`0123456789abcdfghijklmnpqrsvwxyz`, least
  significant 5-bit group last), as in stock fingerprints.
- The stock fingerprint is
  `1;<store_path>;sha256:<nix32 nar_hash>;<nar_size>;<refs>`
  (`nix:src/libstore/path-info.cc`).
- Keys are upstream's Ed25519 keys (`<name>:<base64 seed‖public>` secret,
  `<name>:<base64 public>` public), the same `trusted-public-keys` as `Sig`.
- narinfo fields: `CASRoot: <CASRoot>`, `CASManifest: cas/v1/m/<hashpart>.ekm`,
  `CASSig: <CASSig>` (repeatable). Stock Nix ignores unknown keys.

## 5. Closure listing: `EKC1`

File: `cas/v1/r/<hashpart>.ekc`, one zstd frame (§0), compressed and
decompressed sizes each ≤ 16 MiB. Content:

```text
"EKC1\n"
n × (<base name> "\n")
```

Base names are `<32 nix32 chars>-<name>` (as §3.2), strictly ascending by
bytes. An empty listing is `"EKC1\n"`. A listing is an unsigned hint.

## 6. Static layout (`cas/v1`)

| Path | Content |
|---|---|
| `nix-cache-info` | stock, plus a line `CASLayout: v1` |
| `<hashpart>.narinfo` | stock, plus `CASRoot`/`CASManifest`/`CASSig` |
| `cas/v1/config.json` | the exact bytes below |
| `cas/v1/m/<hashpart>.ekm` | manifest (§3); `Cache-Control: max-age=300` |
| `cas/v1/m2/<hashpart>.ekm` | complete `ekm.v2` manifest (§8), when published; same caching |
| `cas/v1/m2/<hashpart>-<base hashpart>.ekm` | `ekm.v2` manifest relative to base path `<base hashpart>` (§8) |
| `cas/v1/p/<blake3 hex of the pack>.ekbp` | published pack (§2); `Cache-Control: max-age=31536000, immutable` |
| `cas/v1/r/<hashpart>.ekc` | closure listing (§5) |

`<hashpart>` is the 32-character nix32 hash part; pack names are lowercase
hex. `config.json` is exactly (one line, with a trailing newline):

```json
{"format":"ekacas-cache-v1","digest":"blake3","directory":"directory.v1","blob_index":"blob.v1","pack":"EKBPACK1","chunker":{"algo":"fastcdc-v2020","min":4096,"avg":16384,"max":65536,"threshold":65536}}
```

A cache that publishes `ekm.v2` for **every** path adds the line
`CASManifests: v1 v2` to `nix-cache-info` (absent: `v1` only), and
narinfos it writes gain `CASManifestV2: cas/v1/m2/<hashpart>.ekm` beside
`CASManifest` (which keeps naming the `ekm.v1` file).

Publication order: packs, manifest, NAR, narinfo, listing. Packs are served
with single-range `Range` support (`206` with an exact `Content-Range`, no
`Content-Encoding`); a client accepts a `200` full body only for packs of at
most 8 MiB and requests runs of at most 8 MiB.

## 7. Delta objects: `delta.v1` (kind 4, M4b)

Defined by M4b (`docs/m4-design.md` §7, Decision 30); the manifest's delta
section (§3) has been part of `ekm.v1` since M4a. A delta turns a **base**
blob into a **target** blob: a zstd frame compressed with the whole base as
a raw-content prefix (`ZSTD_CCtx_refPrefix`), which is exactly what
`zstd --patch-from=<base>` writes and `zstd -d --patch-from=<base>` reads.

### 7.1 Object

```text
[32]   base blob digest        BLAKE3 of the whole base file
[32]   target blob digest      BLAKE3 of the whole target file; ≠ base
u64le  base_size               1 ..= 536870912 (512 MiB)
u64le  target_size             1 ..= 536870912
zstd frame                     to the end
```

- The object is at most 64 MiB (`MAX_DELTA_LEN`).
- The frame is exactly one regular zstd frame spanning the rest (no
  skippable frame, no trailing byte), declares `target_size` as its content
  size, has no dictionary id, and a window of at most 2^31 bytes. These are
  checked on the frame header before anything is allocated.
- The frame's bytes are not canonical (any encoder, level or parameters);
  publishers use level 19 with long-distance matching and a window
  covering base and target (`ekacas::delta::window_log`).
- Applying a delta decodes the frame in one shot into exactly
  `target_size` bytes with the base as prefix; the output is the target
  only if its BLAKE3 equals the target digest. A decoder therefore needs
  `base_size + target_size` bytes plus the object, and nothing else.

Compared with the sketch in `docs/m4-design.md` §7 (`[32] base | [32]
target | frame`), the two sizes were added so that a client can bound the
memory of an application, and check the base it holds, before decoding.

### 7.2 Record

A delta is stored as an `EKOB` record (§2.2) of kind 4, codec 0 (raw:
the object is already compressed), `raw_len = stored_len` = the object's
length, and digest = BLAKE3 of the object. There is no `check` field
(header length 46). `ekacas::delta::parse_record` checks all of this and
the object rules; `pack::parse_header` rejects kind 4.

A manifest's delta entry gives `(target, base)` and the record's
location, not its digest: a client accepts the record if it parses, names
the same base and target, and its output verifies. Deltas never affect
trust; a bad one costs at most its `record_len`, after which the client
fetches the target's chunks.

Golden vector: `testdata/cache-v1/rebuild.ekd` (a delta of a 100 kB
hash-only rebuild; header exact, frame decode-only).


## 8. Path manifest: `ekm.v2` (M7c, Decision 36)

Frozen beside `ekm.v1` (which is unchanged and stays published for one
transition window, `docs/m7-design.md` §4). Same statement, signatures and
sub-encodings as §3; it differs in two ways: locations carry no digest,
and a manifest may be relative to a **base path** whose objects the client
holds. Files: `cas/v1/m2/<hashpart>.ekm` (no base) and
`cas/v1/m2/<hashpart>-<base hashpart>.ekm` (base); one zstd frame (§0)
with the caps of §3.

### 8.1 Content

```text
-- header --
[4]    magic "EKM2"
u32le  flags                    bit 0: base present; bit 1: delta section present;
                                other bits must be 0
-- statement, signatures: exactly as ekm.v1 (§3.1) --
str    store_path; [32] nar_hash; u64le nar_size; count refs; str deriver; str ca; node root
count  n; n × str sig
count  n; n × str cas_sig
-- only if flags bit 0 --
str    base_path                full store path
-- tree (inline part) --
count  n; n × (u32le len, directory.v1 bytes)       strictly ascending by digest
count  n; n × ([32] blob digest, u32le len, blob.v1 bytes)   strictly ascending by digest
-- layout (unauthenticated hints) --
count  n; n × str pack_url      as ekm.v1
bitmap ⌈c / 8⌉ bytes            c = length of the chunk list (below)
k × (u32le pack, u64le offset, u32le record_len)    k = set bits, in chunk-list order
-- only if flags bit 1 --
count  n; n × ([32] target blob, [32] base blob, u32le pack, u64le offset, u32le record_len)
```

**Chunk list.** The distinct digests of: the root, if it is a file of at
most 65536 bytes; every file entry of at most 65536 bytes of the inline
directories; every chunk of the inline blob indexes. Sorted ascending by
digest bytes. Bit *i* of the bitmap is bit `i mod 8` (least significant
first) of byte `⌊i / 8⌋`; when set, chunk *i* has a location (a chunk
record, kind 1) and the next location entry is its. Bits past *c* must be
0. Only chunks have locations: directories and blob indexes are inline.

### 8.2 Rules

As §3.2 for the statement, signatures, pack URLs and the delta section
(entries strictly ascending by `(target, base)`, `target ≠ base`, flag bit 1
set iff the section is non-empty), and the location fields (`offset ≥ 16`,
`record_len ≥ 46`, no overflow, every pack URL used by a location or a
delta). Nothing may follow the last section. Then:

**Without a base** (flag bit 0 clear) the inline tree is complete: the
directories are exactly those reachable from the root (each once; the
order is by digest, not walk order), the blob indexes exactly those of
§3.2, sizes consistent, depth < 64, and file sizes ≤ `nar_size`.

**With a base** (flag bit 0 set):
- `base_path` is a store path in the manifest's store directory, other
  than `store_path`.
- Every inline directory is reachable from the root through inline
  directories, with each directory's `size` equal to its node's (a
  directory not in the base has no ancestor in the base, so a publisher's
  inline directories always satisfy this). If the root is not an inline
  directory, there are none.
- Every inline blob index is that of a file larger than 65536 bytes of
  the root or an inline directory, with that file's size; one blob digest
  never appears with two sizes there.

A publisher derives a based manifest from the path's complete tree and
the base's (`ManifestV2::based`), and includes exactly:
- the directories of the tree not in the base's tree;
- the deltas of the complete manifest whose base blob is a file of the
  base and whose target is not, and every delta of a target (not a file
  of the base) that has no delta from the base (the client may hold
  another of its bases);
- the blob indexes of the tree's chunked files that are neither files of
  the base nor targets of deltas from the base;
- a location for each chunk of the chunk list that is not a chunk of the
  base (when the cache has one).

The rest of the tree is the base's. A client uses a based manifest only
for a base path that is valid in its store (so its objects are in its
CAS); a target of a delta whose blob index is elided is produced by
applying that delta (its blob index is computed by chunking the output,
which must have the target's digest). Anything missing (an object of the
base, a failed delta) makes the client fall back to the complete
manifest, as for `ekm.v1` failures.

Converted back (`ManifestV2::into_manifest`), a manifest without a base is
the `ekm.v1` manifest of the same path minus the locations of directories
and blob indexes; one with a base gives a *partial* tree, which is never
encoded as `ekm.v1`.

Golden vectors: `testdata/cache-v1/sample.ekm2.content` (the §3 sample, no
base) and `testdata/cache-v1/based.ekm2.content` (a rebuild of the sample
relative to it, with a delta whose target's blob index is elided).

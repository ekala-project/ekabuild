//! The blocking half of a NAR download: decompress, hash, check, and feed
//! a [`NarIngest`] under the commit protocol of [`crate::sink`].

use std::io::{self, Read};

use bytes::{Buf, Bytes};
use ekabuild_core::{ContentAddress, ContentAddressMethod, Hash, HashAlgo, HashFormat};
use tokio::sync::mpsc;

use crate::compression::Compression;
use crate::error::{Stream, SubstError};
use crate::hashing::AnyHasher;
use crate::sink::{NarIngest, TAIL_HOLDBACK, VerifiedNar};

/// What the downloaded stream must match.
#[derive(Debug, Clone)]
pub(crate) struct Expected {
    /// The store path, for messages.
    pub path: String,
    pub compression: Compression,
    pub file_hash: Option<Hash>,
    /// 0 means unknown.
    pub file_size: u64,
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub ca: Option<ContentAddress>,
}

/// A [`Read`] over the chunks a download task sends. A transport error
/// item ends the stream with an error; the sender's own result says why.
pub(crate) struct ChannelReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    cur: Bytes,
}

impl ChannelReader {
    pub(crate) fn new(rx: mpsc::Receiver<io::Result<Bytes>>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.blocking_recv() {
                None => return Ok(0),
                Some(Err(e)) => return Err(e),
                Some(Ok(b)) => self.cur = b,
            }
        }
        let n = buf.len().min(self.cur.len());
        buf[..n].copy_from_slice(&self.cur[..n]);
        self.cur.advance(n);
        Ok(n)
    }
}

/// Hashes and counts the raw (downloaded) bytes, remembering read errors
/// so they can be told apart from decoder errors.
struct RawCounter<R> {
    inner: R,
    hasher: AnyHasher,
    count: u64,
    /// Upper bound (`FileSize`), if known.
    limit: Option<u64>,
    failed: Option<io::Error>,
}

impl<R: Read> Read for RawCounter<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.read(buf) {
            Ok(n) => {
                self.hasher.update(&buf[..n]);
                self.count += n as u64;
                if let Some(l) = self.limit
                    && self.count > l
                {
                    let e = io::Error::other("download exceeds FileSize");
                    self.failed = Some(io::Error::other("download exceeds FileSize"));
                    return Err(e);
                }
                Ok(n)
            }
            Err(e) => {
                self.failed = Some(io::Error::new(e.kind(), e.to_string()));
                Err(e)
            }
        }
    }
}

/// Streaming check of a `flat`/`text` content address: the NAR must be a
/// single regular file, whose contents are hashed.
struct FlatCheck {
    header: Vec<u8>,
    /// Content bytes still expected, once the header is parsed.
    remaining: Option<u64>,
    hasher: AnyHasher,
    bad: bool,
}

/// Parse `nix-archive-1 ( type regular [executable ""] contents <len>`,
/// returning the header length and the contents length; `Ok(None)` means
/// more bytes are needed.
fn parse_flat_header(b: &[u8]) -> Result<Option<(usize, u64)>, ()> {
    const PLAIN: &[&[u8]] = &[b"nix-archive-1", b"(", b"type", b"regular", b"contents"];
    const EXEC: &[&[u8]] = &[
        b"nix-archive-1",
        b"(",
        b"type",
        b"regular",
        b"executable",
        b"",
        b"contents",
    ];
    let read_u64 = |pos: usize| -> Option<u64> {
        Some(u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().ok()?))
    };
    let mut pos = 0;
    let mut tokens: Vec<&[u8]> = Vec::new();
    loop {
        let Some(len) = read_u64(pos) else {
            return Ok(None);
        };
        if len > 16 {
            return Err(());
        }
        let len = len as usize;
        let Some(tok) = b.get(pos + 8..pos + 8 + len) else {
            return Ok(None);
        };
        pos += 8 + len.div_ceil(8) * 8;
        tokens.push(tok);
        if tokens == PLAIN || tokens == EXEC {
            return Ok(read_u64(pos).map(|clen| (pos + 8, clen)));
        }
        if !PLAIN.starts_with(&tokens) && !EXEC.starts_with(&tokens) {
            return Err(());
        }
    }
}

impl FlatCheck {
    /// Longest possible header (the executable form is 128 bytes).
    const MAX_HEADER: usize = 256;

    fn new(algo: HashAlgo) -> Self {
        Self {
            header: Vec::new(),
            remaining: None,
            hasher: AnyHasher::new(algo),
            bad: false,
        }
    }

    fn update(&mut self, data: &[u8]) {
        if self.bad {
            return;
        }
        if self.remaining.is_some() {
            self.feed(data);
            return;
        }
        let take = data.len().min(Self::MAX_HEADER - self.header.len());
        self.header.extend_from_slice(&data[..take]);
        match parse_flat_header(&self.header) {
            Err(()) => self.bad = true,
            Ok(None) => self.bad = self.header.len() >= Self::MAX_HEADER,
            Ok(Some((hlen, clen))) => {
                self.remaining = Some(clen);
                let rest = self.header.split_off(hlen);
                self.header = Vec::new();
                self.feed(&rest);
                self.feed(&data[take..]);
            }
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if let Some(r) = &mut self.remaining {
            let n = (*r).min(data.len() as u64) as usize;
            self.hasher.update(&data[..n]);
            *r -= n as u64;
        }
    }

    fn finish(self) -> Option<Hash> {
        (!self.bad && self.remaining == Some(0)).then(|| self.hasher.finish())
    }
}

/// How the content address is checked.
enum CaCheck {
    None,
    /// `nar`: a hash over the whole NAR.
    Nar(AnyHasher),
    /// `flat` / `text`: a hash over the single file's contents.
    Flat(FlatCheck),
    /// `git`: left to the sink.
    Unchecked,
}

/// Holds back the last [`TAIL_HOLDBACK`] bytes until verification.
struct TailHolder<'a> {
    ingest: &'a mut dyn NarIngest,
    tail: Vec<u8>,
}

impl TailHolder<'_> {
    fn push(&mut self, data: &[u8]) -> Result<(), SubstError> {
        let total = self.tail.len() + data.len();
        if total <= TAIL_HOLDBACK {
            self.tail.extend_from_slice(data);
            return Ok(());
        }
        let release = total - TAIL_HOLDBACK;
        if release >= self.tail.len() {
            let from_data = release - self.tail.len();
            if !self.tail.is_empty() {
                self.ingest.write(&self.tail).map_err(SubstError::Sink)?;
            }
            self.ingest
                .write(&data[..from_data])
                .map_err(SubstError::Sink)?;
            self.tail.clear();
            self.tail.extend_from_slice(&data[from_data..]);
        } else {
            self.ingest
                .write(&self.tail[..release])
                .map_err(SubstError::Sink)?;
            self.tail.drain(..release);
            self.tail.extend_from_slice(data);
        }
        Ok(())
    }
}

fn hash_mismatch(stream: Stream, path: &str, expected: &Hash, got: Hash) -> Result<(), SubstError> {
    if *expected == got {
        return Ok(());
    }
    Err(SubstError::HashMismatch {
        stream,
        path: path.to_owned(),
        expected: expected.clone(),
        got,
    })
}

fn size_mismatch(stream: Stream, path: &str, expected: u64, got: u64) -> Result<(), SubstError> {
    if expected == got {
        return Ok(());
    }
    Err(SubstError::SizeMismatch {
        stream,
        path: path.to_owned(),
        expected,
        got,
    })
}

/// Decode `raw`, verify it against `exp`, and feed `ingest`; commits on
/// success, aborts on failure.
#[cfg(test)]
pub(crate) fn run<R: Read + Send>(
    raw: R,
    exp: &Expected,
    ingest: Box<dyn NarIngest>,
) -> Result<VerifiedNar, SubstError> {
    let (v, ingest) = run_verified(raw, exp, ingest)?;
    ingest.commit(&v).map_err(SubstError::Sink)?;
    Ok(v)
}

/// [`run`] up to the commit: on success, every byte (the held-back tail
/// too) is written and the caller commits (or aborts) the returned
/// ingest; on failure it is aborted.
pub(crate) fn run_verified<R: Read + Send>(
    raw: R,
    exp: &Expected,
    mut ingest: Box<dyn NarIngest>,
) -> Result<(VerifiedNar, Box<dyn NarIngest>), SubstError> {
    let mut tail = Vec::new();
    match verify(raw, exp, &mut *ingest, &mut tail) {
        Ok(v) => {
            if let Err(e) = ingest.write(&tail) {
                let err = SubstError::Sink(e);
                ingest.abort(&err);
                return Err(err);
            }
            Ok((v, ingest))
        }
        Err(e) => {
            ingest.abort(&e);
            Err(e)
        }
    }
}

fn verify<R: Read + Send>(
    raw: R,
    exp: &Expected,
    ingest: &mut dyn NarIngest,
    tail_out: &mut Vec<u8>,
) -> Result<VerifiedNar, SubstError> {
    let file_algo = exp.file_hash.as_ref().map_or(HashAlgo::Sha256, Hash::algo);
    let mut counter = RawCounter {
        inner: raw,
        hasher: AnyHasher::new(file_algo),
        count: 0,
        limit: (exp.file_size > 0).then_some(exp.file_size),
        failed: None,
    };
    let mut ca = match &exp.ca {
        None => CaCheck::None,
        Some(ca) => match ca.method {
            ContentAddressMethod::NixArchive => CaCheck::Nar(AnyHasher::new(ca.hash.algo())),
            ContentAddressMethod::Flat | ContentAddressMethod::Text => {
                CaCheck::Flat(FlatCheck::new(ca.hash.algo()))
            }
            ContentAddressMethod::Git => CaCheck::Unchecked,
        },
    };
    let mut nar_hasher = AnyHasher::new(exp.nar_hash.algo());
    let mut nar_size = 0u64;
    let mut holder = TailHolder {
        ingest,
        tail: Vec::with_capacity(TAIL_HOLDBACK * 2),
    };

    {
        let mut dec = exp.compression.decoder(&mut counter)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = match dec.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(dec);
                    return Err(raw_or_decode_error(exp, &counter.failed, e));
                }
            };
            let data = &buf[..n];
            nar_size += n as u64;
            if nar_size > exp.nar_size {
                return Err(SubstError::SizeMismatch {
                    stream: Stream::Nar,
                    path: exp.path.clone(),
                    expected: exp.nar_size,
                    got: nar_size,
                });
            }
            nar_hasher.update(data);
            match &mut ca {
                CaCheck::Nar(h) => h.update(data),
                CaCheck::Flat(f) => f.update(data),
                CaCheck::None | CaCheck::Unchecked => {}
            }
            holder.push(data)?;
        }
    }
    // Whatever follows the compressed stream is part of the file too.
    if let Err(e) = io::copy(&mut counter, &mut io::sink()) {
        return Err(raw_or_decode_error(exp, &counter.failed, e));
    }

    let file_hash = counter.hasher.finish();
    if exp.file_size > 0 {
        size_mismatch(Stream::File, &exp.path, exp.file_size, counter.count)?;
    }
    if let Some(h) = &exp.file_hash {
        hash_mismatch(Stream::File, &exp.path, h, file_hash.clone())?;
    }
    size_mismatch(Stream::Nar, &exp.path, exp.nar_size, nar_size)?;
    let nar_hash = nar_hasher.finish();
    hash_mismatch(Stream::Nar, &exp.path, &exp.nar_hash, nar_hash.clone())?;

    let ca_verified = match (ca, &exp.ca) {
        (CaCheck::Nar(h), Some(want)) => check_ca(exp, want, Some(h.finish()))?,
        (CaCheck::Flat(f), Some(want)) => check_ca(exp, want, f.finish())?,
        _ => false,
    };

    *tail_out = std::mem::take(&mut holder.tail);
    Ok(VerifiedNar {
        nar_hash,
        nar_size,
        file_hash,
        file_size: counter.count,
        ca_verified,
    })
}

fn check_ca(exp: &Expected, want: &ContentAddress, got: Option<Hash>) -> Result<bool, SubstError> {
    match got {
        Some(g) if g == want.hash => Ok(true),
        other => Err(SubstError::CaMismatch {
            path: exp.path.clone(),
            expected: want.hash.to_string_as(HashFormat::Nix32, true),
            got: other.map_or_else(
                || "(not a single regular file)".to_owned(),
                |h| h.to_string_as(HashFormat::Nix32, true),
            ),
        }),
    }
}

fn raw_or_decode_error(exp: &Expected, raw_failed: &Option<io::Error>, e: io::Error) -> SubstError {
    if raw_failed.is_some() {
        SubstError::Incomplete(exp.path.clone())
    } else {
        SubstError::Decompress {
            path: exp.path.clone(),
            reason: e.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(tok: &[u8]) -> Vec<u8> {
        let mut v = (tok.len() as u64).to_le_bytes().to_vec();
        v.extend_from_slice(tok);
        v.resize(8 + tok.len().div_ceil(8) * 8, 0);
        v
    }

    fn flat_nar(contents: &[u8], exec: bool) -> Vec<u8> {
        let mut v = Vec::new();
        for t in [&b"nix-archive-1"[..], b"(", b"type", b"regular"] {
            v.extend(s(t));
        }
        if exec {
            v.extend(s(b"executable"));
            v.extend(s(b""));
        }
        v.extend(s(b"contents"));
        v.extend(s(contents));
        v.extend(s(b")"));
        v
    }

    #[test]
    fn flat_check_any_split() {
        let contents = b"hello world, this is a file".repeat(20);
        for exec in [false, true] {
            let nar = flat_nar(&contents, exec);
            for split in [1, 3, 7, 64, 100, 1000] {
                let mut f = FlatCheck::new(HashAlgo::Sha256);
                for c in nar.chunks(split) {
                    f.update(c);
                }
                assert_eq!(
                    f.finish(),
                    Some(Hash::compute(HashAlgo::Sha256, &contents)),
                    "split {split} exec {exec}"
                );
            }
        }
        // A directory NAR is not flat.
        let mut dir = Vec::new();
        for t in [&b"nix-archive-1"[..], b"(", b"type", b"directory", b")"] {
            dir.extend(s(t));
        }
        let mut f = FlatCheck::new(HashAlgo::Sha256);
        f.update(&dir);
        assert_eq!(f.finish(), None);
    }

    struct Collect(std::sync::Arc<parking_lot::Mutex<(Vec<u8>, bool, bool)>>);
    impl NarIngest for Collect {
        fn write(&mut self, d: &[u8]) -> Result<(), crate::error::SinkError> {
            self.0.lock().0.extend_from_slice(d);
            Ok(())
        }
        fn commit(self: Box<Self>, _: &VerifiedNar) -> Result<(), crate::error::SinkError> {
            self.0.lock().1 = true;
            Ok(())
        }
        fn abort(self: Box<Self>, _: &SubstError) {
            self.0.lock().2 = true;
        }
    }

    #[test]
    fn tail_is_held_back_on_mismatch() {
        let nar = flat_nar(&b"x".repeat(1000), false);
        let state = std::sync::Arc::new(parking_lot::Mutex::new((Vec::new(), false, false)));
        let exp = Expected {
            path: "p".into(),
            compression: Compression::None,
            file_hash: None,
            file_size: 0,
            nar_hash: Hash::compute(HashAlgo::Sha256, b"wrong"),
            nar_size: nar.len() as u64,
            ca: None,
        };
        let r = run(&nar[..], &exp, Box::new(Collect(state.clone())));
        assert!(matches!(
            r,
            Err(SubstError::HashMismatch {
                stream: Stream::Nar,
                ..
            })
        ));
        let st = state.lock();
        assert_eq!(st.0.len(), nar.len() - TAIL_HOLDBACK);
        assert!(!st.1 && st.2);
        drop(st);

        let state = std::sync::Arc::new(parking_lot::Mutex::new((Vec::new(), false, false)));
        let exp = Expected {
            nar_hash: Hash::compute(HashAlgo::Sha256, &nar),
            ..exp
        };
        let v = run(&nar[..], &exp, Box::new(Collect(state.clone()))).unwrap();
        assert_eq!(v.nar_size, nar.len() as u64);
        assert!(!v.ca_verified);
        let st = state.lock();
        assert_eq!(st.0, nar);
        assert!(st.1 && !st.2);
    }
}

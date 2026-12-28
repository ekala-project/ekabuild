//! The [`WireEncode`] / [`WireDecode`] traits, their context, and the
//! generic container encodings.
//!
//! Containers follow `nix:src/libstore/include/nix/store/length-prefixed-protocol-helper.hh`:
//! vectors, sets and maps are a `u64` count followed by the elements (map:
//! key then value); sets and maps are written in sorted order; tuples are
//! their fields concatenated.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use ekabuild_core::StoreDir;

use crate::error::{Result, WireError};
use crate::primitives::{
    DEFAULT_MAX_STRING_LEN, read_bool, read_len, read_string, read_u64, write_bool, write_string,
    write_u64,
};
use crate::version::{ServeVersion, WorkerVersion};

/// Which protocol, at which negotiated version, a value is encoded for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    /// `CommonProto`: the version-independent encodings shared by both
    /// protocols (`nix:src/libstore/common-protocol.cc`).
    Common,
    /// `WorkerProto` (`nix:src/libstore/worker-protocol.cc`).
    Worker(WorkerVersion),
    /// `ServeProto` (`nix:src/libstore/serve-protocol.cc`).
    Serve(ServeVersion),
}

/// Everything an encoder or decoder needs besides the bytes: the protocol
/// and version, the store directory used to render store paths, and
/// allocation limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireContext {
    pub protocol: Protocol,
    pub store_dir: StoreDir,
    /// Cap on any single string read (default [`DEFAULT_MAX_STRING_LEN`]).
    pub max_string_len: u64,
}

impl WireContext {
    /// A context for `protocol` with the default store dir `/nix/store`.
    pub fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            store_dir: StoreDir::default(),
            max_string_len: DEFAULT_MAX_STRING_LEN,
        }
    }

    pub fn common() -> Self {
        Self::new(Protocol::Common)
    }

    pub fn worker(version: WorkerVersion) -> Self {
        Self::new(Protocol::Worker(version))
    }

    pub fn serve(version: ServeVersion) -> Self {
        Self::new(Protocol::Serve(version))
    }

    pub fn with_store_dir(mut self, store_dir: StoreDir) -> Self {
        self.store_dir = store_dir;
        self
    }

    /// The worker version, if this is the worker protocol.
    pub fn worker_version(&self) -> Option<&WorkerVersion> {
        match &self.protocol {
            Protocol::Worker(v) => Some(v),
            _ => None,
        }
    }

    /// The serve version, if this is the serve protocol.
    pub fn serve_version(&self) -> Option<ServeVersion> {
        match &self.protocol {
            Protocol::Serve(v) => Some(*v),
            _ => None,
        }
    }

    /// Longest canonical store path string (`maxCanonicalStorePathLen`):
    /// store dir, `/`, 32-character hash, `-`, 211-character name.
    pub fn max_store_path_len(&self) -> u64 {
        (self.store_dir.as_str().len() + 1 + ekabuild_core::store_path::HASH_LEN + 1) as u64
            + ekabuild_core::store_path::MAX_NAME_LEN as u64
    }

    /// Read a string limited by [`WireContext::max_string_len`].
    pub fn read_string<R: Read + ?Sized>(&self, r: &mut R) -> Result<String> {
        read_string(r, self.max_string_len)
    }

    /// Read a human-readable text (lossy UTF-8, see
    /// [`crate::primitives::read_text`]) limited by
    /// [`WireContext::max_string_len`].
    pub fn read_text<R: Read + ?Sized>(&self, r: &mut R) -> Result<String> {
        crate::primitives::read_text(r, self.max_string_len)
    }

    /// Encode `value` into a fresh buffer.
    pub fn encode_to_vec<T: WireEncode + ?Sized>(&self, value: &T) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        value.encode(self, &mut out)?;
        Ok(out)
    }

    /// Decode a `T` that must consume all of `bytes`.
    pub fn decode_exact<T: WireDecode>(&self, bytes: &[u8]) -> Result<T> {
        let mut r = bytes;
        let v = T::decode(self, &mut r)?;
        if !r.is_empty() {
            return Err(WireError::TrailingBytes(r.len()));
        }
        Ok(v)
    }

    pub(crate) fn unsupported(&self, what: &str) -> WireError {
        let proto = match &self.protocol {
            Protocol::Common => "the common protocol".to_owned(),
            Protocol::Worker(v) => format!("worker protocol {v}"),
            Protocol::Serve(v) => format!("serve protocol {v}"),
        };
        WireError::NotSupported(format!("{what} cannot be serialised with {proto}"))
    }
}

/// A type with a wire encoding.
pub trait WireEncode {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()>;
}

/// A type with a wire decoding.
pub trait WireDecode: Sized {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self>;
}

/// Types with an encoding for `Option<Self>`. Upstream has no uniform
/// optional encoding: store paths and content addresses use `""` for none,
/// others use a tag.
pub trait WireOptional: Sized {
    fn encode_opt<W: Write + ?Sized>(
        value: Option<&Self>,
        ctx: &WireContext,
        w: &mut W,
    ) -> Result<()>;
    fn decode_opt<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Option<Self>>;
}

impl<T: WireOptional> WireEncode for Option<T> {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        T::encode_opt(self.as_ref(), ctx, w)
    }
}

impl<T: WireOptional> WireDecode for Option<T> {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        T::decode_opt(ctx, r)
    }
}

impl<T: WireEncode + ?Sized> WireEncode for &T {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        (**self).encode(ctx, w)
    }
}

impl WireEncode for u64 {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_u64(w, *self)
    }
}

impl WireDecode for u64 {
    fn decode<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Self> {
        read_u64(r)
    }
}

impl WireEncode for bool {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_bool(w, *self)
    }
}

impl WireDecode for bool {
    fn decode<R: Read + ?Sized>(_: &WireContext, r: &mut R) -> Result<Self> {
        read_bool(r)
    }
}

/// `std::string` (`common-protocol.cc`). Strings must be UTF-8 to decode
/// into [`String`]; use [`crate::primitives::read_bytes`] for raw bytes.
impl WireEncode for str {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, self)
    }
}

impl WireEncode for String {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        self.as_str().encode(ctx, w)
    }
}

impl WireDecode for String {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        ctx.read_string(r)
    }
}

fn write_seq<'a, T, W, I>(ctx: &WireContext, w: &mut W, items: I) -> Result<()>
where
    T: WireEncode + 'a,
    W: Write + ?Sized,
    I: ExactSizeIterator<Item = &'a T>,
{
    write_u64(w, items.len() as u64)?;
    for item in items {
        item.encode(ctx, w)?;
    }
    Ok(())
}

impl<T: WireEncode> WireEncode for Vec<T> {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        write_seq(ctx, w, self.iter())
    }
}

impl<T: WireDecode> WireDecode for Vec<T> {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let n = read_len(r)?;
        // No pre-allocation from the untrusted count.
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(T::decode(ctx, r)?);
        }
        Ok(out)
    }
}

impl<T: WireEncode> WireEncode for BTreeSet<T> {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        write_seq(ctx, w, self.iter())
    }
}

/// Readers accept any order; duplicates are merged (`std::set::insert`).
impl<T: WireDecode + Ord> WireDecode for BTreeSet<T> {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let n = read_len(r)?;
        let mut out = BTreeSet::new();
        for _ in 0..n {
            out.insert(T::decode(ctx, r)?);
        }
        Ok(out)
    }
}

impl<K: WireEncode, V: WireEncode> WireEncode for BTreeMap<K, V> {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        write_u64(w, self.len() as u64)?;
        for (k, v) in self {
            k.encode(ctx, w)?;
            v.encode(ctx, w)?;
        }
        Ok(())
    }
}

/// Later duplicates overwrite earlier ones (`insert_or_assign`).
impl<K: WireDecode + Ord, V: WireDecode> WireDecode for BTreeMap<K, V> {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let n = read_len(r)?;
        let mut out = BTreeMap::new();
        for _ in 0..n {
            let k = K::decode(ctx, r)?;
            let v = V::decode(ctx, r)?;
            out.insert(k, v);
        }
        Ok(out)
    }
}

macro_rules! tuple_impls {
    ($($name:ident)+) => {
        impl<$($name: WireEncode),+> WireEncode for ($($name,)+) {
            #[allow(non_snake_case)]
            fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
                let ($($name,)+) = self;
                $($name.encode(ctx, w)?;)+
                Ok(())
            }
        }
        impl<$($name: WireDecode),+> WireDecode for ($($name,)+) {
            fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
                Ok(($($name::decode(ctx, r)?,)+))
            }
        }
    };
}

tuple_impls!(A);
tuple_impls!(A B);
tuple_impls!(A B C);
tuple_impls!(A B C D);
tuple_impls!(A B C D E);
tuple_impls!(A B C D E F);

//! Per-object zstd: re-exported from [`ekacas::pack`], which keeps the
//! thread-local contexts.

pub use ekacas::pack::ZSTD_LEVEL;
pub(crate) use ekacas::pack::compress_object as compress;

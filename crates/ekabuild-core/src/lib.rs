//! Core Nix types shared by every ekabuild crate.
//!
//! The behaviour here mirrors upstream Nix (2.37) exactly where it is
//! observable on the wire or on disk:
//!
//! - [`nix32`]: Nix's base-32 encoding (reversed bit order, no `e o t u`).
//! - [`hash`]: hash algorithms and every textual hash form Nix accepts.
//! - [`store_path`]: store path base names, names and store directories.
//! - [`content_address`]: content-address methods and their renderings.
//! - [`signature`]: `<key-name>:<base64>` signatures.
//! - [`derivation`]: derivations (`.drv`): ATerm/JSON, masked hashing,
//!   output paths, placeholders, options, resolution.
//! - [`derived_path`]: derived paths and outputs specs.
//! - [`json`]: nlohmann's `json::dump()`, including its Grisu2 floats.
//! - [`realisation`]: build-trace entries (`DrvOutput` → output path).
//! - [`build_result`]: build results and timings.
//! - [`path_info`]: store object metadata (`ValidPathInfo`).

pub mod build_result;
pub mod content_address;
pub mod derivation;
pub mod derived_path;
pub mod hash;
pub mod json;
pub mod nix32;
pub mod path_info;
pub mod realisation;
pub mod signature;
pub mod store_path;

pub use build_result::{
    BuildFailure, BuildFailureStatus, BuildOutcome, BuildResult, BuildStatus, BuildSuccess,
    BuildSuccessStatus, BuildTimings, KeyedBuildResult,
};
pub use content_address::{ContentAddress, ContentAddressMethod};
pub use derived_path::{DerivedPath, OutputsSpec, SingleDerivedPath, StorePathWithOutputs};
pub use hash::{Hash, HashAlgo, HashFormat};
pub use path_info::{UnkeyedValidPathInfo, ValidPathInfo};
pub use realisation::{DrvOutput, Realisation, UnkeyedRealisation};
pub use signature::Signature;
pub use store_path::{StoreDir, StorePath};

//! Row types of the ekabuild metadata DB.

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::{DrvOutput, Realisation, StorePath, ValidPathInfo};

/// Where a registered path's content lives (`paths.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathState {
    /// Content is (or will be) in the CAS only; not visible as valid to Nix
    /// clients. Imported paths start here, without a root node.
    CasOnly = 0,
    /// Content is in the CAS and materialised under the store dir.
    Materialised = 1,
    /// Registration in progress (e.g. materialisation not yet finished).
    Pending = 2,
}

impl PathState {
    pub fn as_i64(self) -> i64 {
        self as i64
    }

    pub fn from_i64(v: i64) -> Option<Self> {
        match v {
            0 => Some(Self::CasOnly),
            1 => Some(Self::Materialised),
            2 => Some(Self::Pending),
            _ => None,
        }
    }
}

/// The CAS root node of a path's content: the node that `directory.v1`
/// would use for the top-level entry of the NAR.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RootNode {
    /// A regular file: blob digest (BLAKE3) and size.
    File {
        digest: [u8; 32],
        size: u64,
        executable: bool,
    },
    /// A directory: digest of its `directory.v1` object and its size field.
    Directory { digest: [u8; 32], size: u64 },
    /// A symlink with its raw target bytes.
    Symlink { target: Vec<u8> },
}

impl RootNode {
    pub(crate) const KIND_FILE: i64 = 0;
    pub(crate) const KIND_DIRECTORY: i64 = 1;
    pub(crate) const KIND_SYMLINK: i64 = 2;
}

/// A path to register (`registerValidPaths` input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPath {
    /// Metadata including references. `registration_time == 0` means "now".
    pub info: ValidPathInfo,
    /// State for a newly inserted row; an existing row keeps its state.
    pub state: PathState,
    /// Root node; `None` leaves an existing row's root node untouched.
    pub root: Option<RootNode>,
    /// For a `.drv`: statically known output paths (`DerivationOutputs`).
    pub drv_outputs: BTreeMap<String, StorePath>,
}

impl NewPath {
    pub fn new(info: ValidPathInfo, state: PathState) -> Self {
        Self {
            info,
            state,
            root: None,
            drv_outputs: BTreeMap::new(),
        }
    }
}

/// A registered path as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRecord {
    /// `paths.id`; stable for the life of the row.
    pub id: i64,
    pub info: ValidPathInfo,
    pub state: PathState,
    pub root: Option<RootNode>,
}

/// A realisation with the realisations it depends on (`RealisationsRefs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealisationRecord {
    pub realisation: Realisation,
    pub dependencies: BTreeSet<DrvOutput>,
}

/// Whether a batch must be on stable storage when its ticket resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    /// The commit (and every earlier one) is fsynced before the ticket
    /// resolves: the group commit runs with `synchronous=FULL`, which in WAL
    /// mode syncs the WAL on commit.
    Durable,
    /// `synchronous=NORMAL`: consistent after a crash, but the last commits
    /// may be lost on power failure (Nix's own default).
    #[default]
    Relaxed,
}

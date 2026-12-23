//! Derived paths: store paths, or outputs of derivations to build.
//!
//! Mirrors upstream `nix:src/libstore/derived-path.cc`,
//! `nix:src/libstore/outputs-spec.cc` and
//! `nix:src/libstore/path-with-outputs.cc`.

use std::collections::BTreeSet;

use crate::store_path::{StoreDir, StorePath, StorePathError, check_name};

/// Error parsing a derived path or outputs spec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DerivedPathError {
    #[error(transparent)]
    StorePath(#[from] StorePathError),
    #[error("invalid output name: {0}")]
    BadOutputName(StorePathError),
    #[error("derived path is nested more than {MAX_NESTING} levels deep")]
    TooDeep,
}

/// Maximum nesting of dynamic-derivation outputs (`drv!a!b!…`) accepted when
/// parsing. Upstream has no limit; this bounds recursion on untrusted input.
pub const MAX_NESTING: usize = 64;

/// Which outputs of a derivation are wanted (`OutputsSpec`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OutputsSpec {
    /// `*`: every output.
    All,
    /// A non-empty set of output names.
    Names(BTreeSet<String>),
}

impl OutputsSpec {
    /// Convenience constructor for [`OutputsSpec::Names`].
    pub fn names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Names(names.into_iter().map(Into::into).collect())
    }

    /// Whether output `name` is wanted (`OutputsSpec::contains`).
    pub fn contains(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Names(names) => names.contains(name),
        }
    }

    /// `OutputsSpec::parse`: `*`, or comma-separated names each of which
    /// must be a valid store path name.
    pub fn parse(s: &str) -> Result<Self, DerivedPathError> {
        if s == "*" {
            return Ok(Self::All);
        }
        let names: BTreeSet<String> = s.split(',').map(str::to_owned).collect();
        for n in &names {
            check_name(n).map_err(DerivedPathError::BadOutputName)?;
        }
        Ok(Self::Names(names))
    }
}

impl std::fmt::Display for OutputsSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::All => f.write_str("*"),
            Self::Names(names) => {
                for (i, n) in names.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(n)?;
                }
                Ok(())
            }
        }
    }
}

/// A single store path, possibly the output of a (possibly dynamic)
/// derivation (`SingleDerivedPath`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SingleDerivedPath {
    Opaque(StorePath),
    Built {
        drv_path: Box<SingleDerivedPath>,
        output: String,
    },
}

impl SingleDerivedPath {
    fn render(&self, store_dir: &StoreDir, sep: char) -> String {
        match self {
            Self::Opaque(p) => store_dir.display(p),
            Self::Built { drv_path, output } => {
                format!("{}{sep}{output}", drv_path.render(store_dir, sep))
            }
        }
    }

    /// Equivalent to upstream's recursive `rfind` split, but iterative and
    /// depth-limited.
    fn parse_with(store_dir: &StoreDir, s: &str, sep: char) -> Result<Self, DerivedPathError> {
        let mut parts = s.split(sep);
        let first = parts.next().unwrap_or(s);
        let mut p = Self::Opaque(store_dir.parse_path(first)?);
        for (depth, output) in parts.enumerate() {
            if depth >= MAX_NESTING {
                return Err(DerivedPathError::TooDeep);
            }
            p = Self::Built {
                drv_path: Box::new(p),
                output: output.to_owned(),
            };
        }
        Ok(p)
    }

    /// `to_string`: `drv^out`.
    pub fn render_with(&self, store_dir: &StoreDir) -> String {
        self.render(store_dir, '^')
    }

    /// `to_string_legacy`: `drv!out`.
    pub fn render_legacy(&self, store_dir: &StoreDir) -> String {
        self.render(store_dir, '!')
    }

    /// `SingleDerivedPath::parse` (`^` separator).
    pub fn parse(store_dir: &StoreDir, s: &str) -> Result<Self, DerivedPathError> {
        Self::parse_with(store_dir, s, '^')
    }

    /// `SingleDerivedPath::parseLegacy` (`!` separator).
    pub fn parse_legacy(store_dir: &StoreDir, s: &str) -> Result<Self, DerivedPathError> {
        Self::parse_with(store_dir, s, '!')
    }
}

/// A store path to realise (`DerivedPath`): either an existing path, or some
/// outputs of a derivation to build.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DerivedPath {
    Opaque(StorePath),
    Built {
        drv_path: SingleDerivedPath,
        outputs: OutputsSpec,
    },
}

impl DerivedPath {
    /// Shorthand for building outputs of a constant `.drv` path.
    pub fn built(drv_path: StorePath, outputs: OutputsSpec) -> Self {
        Self::Built {
            drv_path: SingleDerivedPath::Opaque(drv_path),
            outputs,
        }
    }

    fn parse_with(store_dir: &StoreDir, s: &str, sep: char) -> Result<Self, DerivedPathError> {
        match s.rfind(sep) {
            None => Ok(Self::Opaque(store_dir.parse_path(s)?)),
            Some(n) => Ok(Self::Built {
                drv_path: SingleDerivedPath::parse_with(store_dir, &s[..n], sep)?,
                outputs: OutputsSpec::parse(&s[n + 1..])?,
            }),
        }
    }

    /// `DerivedPath::parse` (`drv^outs`).
    pub fn parse(store_dir: &StoreDir, s: &str) -> Result<Self, DerivedPathError> {
        Self::parse_with(store_dir, s, '^')
    }

    /// `DerivedPath::parseLegacy` (`drv!outs`), the worker protocol form
    /// since 1.30. Nested (dynamic-derivation) forms are accepted; gating
    /// them on the `dynamic-derivations` feature is the caller's job.
    pub fn parse_legacy(store_dir: &StoreDir, s: &str) -> Result<Self, DerivedPathError> {
        Self::parse_with(store_dir, s, '!')
    }

    /// `to_string`: `drv^outs`.
    pub fn render_with(&self, store_dir: &StoreDir) -> String {
        match self {
            Self::Opaque(p) => store_dir.display(p),
            Self::Built { drv_path, outputs } => {
                format!("{}^{outputs}", drv_path.render_with(store_dir))
            }
        }
    }

    /// `to_string_legacy`: `drv!outs`.
    pub fn render_legacy(&self, store_dir: &StoreDir) -> String {
        match self {
            Self::Opaque(p) => store_dir.display(p),
            Self::Built { drv_path, outputs } => {
                format!("{}!{outputs}", drv_path.render_legacy(store_dir))
            }
        }
    }
}

/// A store path with a (possibly empty) set of outputs: the pre-1.30 wire
/// form of a [`DerivedPath`] (`StorePathWithOutputs`, upstream
/// `nix:src/libstore/path-with-outputs.cc`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StorePathWithOutputs {
    pub path: StorePath,
    pub outputs: BTreeSet<String>,
}

/// Why a [`DerivedPath`] has no [`StorePathWithOutputs`] form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoLegacyFormError {
    /// An opaque `.drv` would be read back as "build all outputs".
    #[error("cannot request the derivation file '{0}' itself with this protocol version")]
    DerivationFile(StorePath),
    /// Outputs of dynamic derivations have no legacy form.
    #[error(
        "wanted to build a derivation that is itself a build product, but protocols do not support that"
    )]
    Dynamic,
}

impl StorePathWithOutputs {
    /// `path` or `path!o1,o2`.
    pub fn render(&self, store_dir: &StoreDir) -> String {
        let mut s = store_dir.display(&self.path);
        if !self.outputs.is_empty() {
            s.push('!');
            s.push_str(&self.outputs.iter().cloned().collect::<Vec<_>>().join(","));
        }
        s
    }

    /// `parsePathWithOutputs`: split at the first `!`; empty output names
    /// are dropped (`tokenizeString`).
    pub fn parse(store_dir: &StoreDir, s: &str) -> Result<Self, StorePathError> {
        let (path, outputs) = match s.split_once('!') {
            None => (s, BTreeSet::new()),
            Some((p, o)) => (
                p,
                o.split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ),
        };
        Ok(Self {
            path: store_dir.parse_path(path)?,
            outputs,
        })
    }

    /// `toDerivedPath`: a bare `.drv` means "all outputs".
    pub fn to_derived_path(&self) -> DerivedPath {
        if !self.outputs.is_empty() {
            DerivedPath::built(self.path.clone(), OutputsSpec::Names(self.outputs.clone()))
        } else if self.path.is_derivation() {
            DerivedPath::built(self.path.clone(), OutputsSpec::All)
        } else {
            DerivedPath::Opaque(self.path.clone())
        }
    }

    /// `tryFromDerivedPath`.
    pub fn try_from_derived_path(p: &DerivedPath) -> Result<Self, NoLegacyFormError> {
        match p {
            DerivedPath::Opaque(path) if path.is_derivation() => {
                Err(NoLegacyFormError::DerivationFile(path.clone()))
            }
            DerivedPath::Opaque(path) => Ok(Self {
                path: path.clone(),
                outputs: BTreeSet::new(),
            }),
            DerivedPath::Built {
                drv_path: SingleDerivedPath::Opaque(path),
                outputs,
            } => Ok(Self {
                path: path.clone(),
                outputs: match outputs {
                    OutputsSpec::All => BTreeSet::new(),
                    OutputsSpec::Names(n) => n.clone(),
                },
            }),
            DerivedPath::Built { .. } => Err(NoLegacyFormError::Dynamic),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(s: &str) -> StorePath {
        StorePath::from_base_name(s).unwrap()
    }

    #[test]
    fn legacy_round_trip() {
        let dir = StoreDir::default();
        let drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv");
        for (p, s) in [
            (
                DerivedPath::built(drv.clone(), OutputsSpec::All),
                "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv!*",
            ),
            (
                DerivedPath::built(drv.clone(), OutputsSpec::names(["y", "x"])),
                "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv!x,y",
            ),
            (
                DerivedPath::Built {
                    drv_path: SingleDerivedPath::Built {
                        drv_path: Box::new(SingleDerivedPath::Opaque(drv.clone())),
                        output: "out".into(),
                    },
                    outputs: OutputsSpec::All,
                },
                "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv!out!*",
            ),
        ] {
            assert_eq!(p.render_legacy(&dir), s);
            assert_eq!(DerivedPath::parse_legacy(&dir, s).unwrap(), p);
        }
        assert!(DerivedPath::parse_legacy(&dir, "/nix/store/x!").is_err());
        assert!(
            DerivedPath::parse_legacy(
                &dir,
                "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv!a,,b"
            )
            .is_err()
        );
    }

    #[test]
    fn path_with_outputs() {
        let dir = StoreDir::default();
        let drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv");
        let s = StorePathWithOutputs::parse(&dir, &format!("{}!,x,", dir.display(&drv))).unwrap();
        assert_eq!(
            s.to_derived_path(),
            DerivedPath::built(drv.clone(), OutputsSpec::names(["x"]))
        );
        assert_eq!(
            StorePathWithOutputs::try_from_derived_path(&DerivedPath::Opaque(drv.clone())),
            Err(NoLegacyFormError::DerivationFile(drv))
        );
    }
}

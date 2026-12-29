//! The experimental features the derivation model consults.
//!
//! Upstream threads `ExperimentalFeatureSettings` through parsing
//! (`nix:src/libutil/experimental-features.cc`); only these change what a
//! derivation (or a content address, `git-hashing`) may contain.

use super::DerivationError;

/// An experimental feature relevant to derivations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExperimentalFeature {
    CaDerivations,
    DynamicDerivations,
    ImpureDerivations,
    /// `git:` content addresses (`nix:src/libstore/content-address.cc`).
    GitHashing,
}

impl ExperimentalFeature {
    /// The name used in `experimental-features`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::CaDerivations => "ca-derivations",
            Self::DynamicDerivations => "dynamic-derivations",
            Self::ImpureDerivations => "impure-derivations",
            Self::GitHashing => "git-hashing",
        }
    }
}

/// Which derivation-related experimental features are enabled. The default
/// (all off) is upstream's default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ExperimentalFeatures {
    pub ca_derivations: bool,
    pub dynamic_derivations: bool,
    pub impure_derivations: bool,
    pub git_hashing: bool,
}

impl ExperimentalFeatures {
    /// Everything enabled.
    pub const ALL: Self = Self {
        ca_derivations: true,
        dynamic_derivations: true,
        impure_derivations: true,
        git_hashing: true,
    };

    pub fn is_enabled(self, feature: ExperimentalFeature) -> bool {
        match feature {
            ExperimentalFeature::CaDerivations => self.ca_derivations,
            ExperimentalFeature::DynamicDerivations => self.dynamic_derivations,
            ExperimentalFeature::ImpureDerivations => self.impure_derivations,
            ExperimentalFeature::GitHashing => self.git_hashing,
        }
    }

    /// `ExperimentalFeatureSettings::require`.
    pub fn require(
        self,
        feature: ExperimentalFeature,
        reason: Option<&str>,
    ) -> Result<(), DerivationError> {
        if self.is_enabled(feature) {
            Ok(())
        } else {
            Err(DerivationError::MissingFeature {
                feature: feature.name(),
                reason: reason.map(|r| format!(" ({r})")).unwrap_or_default(),
            })
        }
    }

    /// From a list of feature names (unknown names are ignored).
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut xp = Self::default();
        for n in names {
            match n {
                "ca-derivations" => xp.ca_derivations = true,
                "dynamic-derivations" => xp.dynamic_derivations = true,
                "impure-derivations" => xp.impure_derivations = true,
                "git-hashing" => xp.git_hashing = true,
                _ => {}
            }
        }
        xp
    }
}

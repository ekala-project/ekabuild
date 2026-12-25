//! Placement inputs describing a machine, and its health (the circuit
//! breaker of `docs/m5-design.md` §6). `ekabuild-config`'s `Machine`
//! (WP2) maps onto [`MachineSpec`]; the scheduler keeps its own small
//! struct so it does not depend on the configuration crate.

use std::collections::BTreeSet;

use tokio::time::Instant;

use super::cost::{Ewma, PlaceConfig};
use crate::executor::{JobShape, Rejection, TrustClass};

/// A remote machine as placement sees it (one `builders` line).
#[derive(Debug, Clone, PartialEq)]
pub struct MachineSpec {
    /// Column 2; `builtin` is always supported.
    pub systems: BTreeSet<String>,
    /// Column 6.
    pub supported_features: BTreeSet<String>,
    /// Column 7.
    pub mandatory_features: BTreeSet<String>,
    /// Column 4: the machine's pool slots.
    pub max_jobs: u32,
    /// Column 5: the prior for `speed(e)`.
    pub speed_factor: f64,
    pub class: TrustClass,
}

impl MachineSpec {
    /// Upstream's `Machine::systemSupported`, `allSupported` and
    /// `mandatoryMet` (`nix:src/libstore/machines.cc`).
    pub fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        let mut r = Rejection::default();
        if !job.is_builtin && job.system != "builtin" && !self.systems.contains(&job.system) {
            r.bad_platform = Some((
                job.system.clone(),
                self.systems.iter().cloned().collect::<Vec<_>>().join(","),
            ));
        }
        let all_supported = job
            .required_features
            .iter()
            .all(|f| self.supported_features.contains(f) || self.mandatory_features.contains(f));
        let mandatory_met = self.mandatory_features.is_subset(&job.required_features);
        if !all_supported || !mandatory_met {
            r.missing_features = Some((
                job.required_features.clone(),
                self.supported_features
                    .union(&self.mandatory_features)
                    .cloned()
                    .collect(),
            ));
        }
        if r == Rejection::default() {
            Ok(())
        } else {
            Err(r)
        }
    }
}

/// What the scheduler learns about an executor from its runs.
#[derive(Debug, Clone)]
pub struct Health {
    pub consecutive_failures: u32,
    pub disabled_until: Option<Instant>,
    pub quarantined_until: Option<Instant>,
    /// `p_success(e)`.
    pub p_success: Ewma,
    /// `speed(e)`: est/actual, the speed factor as prior.
    pub speed: Ewma,
}

impl Health {
    pub fn new(speed_factor: f64) -> Self {
        let speed = if speed_factor > 0.0 {
            speed_factor
        } else {
            1.0
        };
        Self {
            consecutive_failures: 0,
            disabled_until: None,
            quarantined_until: None,
            p_success: Ewma::new(1.0, 0.2),
            speed: Ewma::new(speed, 0.2),
        }
    }

    /// Not disabled by the circuit breaker nor quarantined.
    pub fn usable(&self, now: Instant) -> bool {
        self.disabled_until.is_none_or(|t| now >= t)
            && self.quarantined_until.is_none_or(|t| now >= t)
    }

    pub fn quarantined(&self, now: Instant) -> bool {
        self.quarantined_until.is_some_and(|t| now < t)
    }

    /// A run ended with a verdict.
    pub fn success(&mut self) {
        self.consecutive_failures = 0;
        self.disabled_until = None;
        self.p_success.update(1.0);
    }

    /// A run was lost: `disabled_until = now + base · 2^n` (capped).
    pub fn failure(&mut self, now: Instant, cfg: &PlaceConfig) {
        self.p_success.update(0.0);
        let n = self.consecutive_failures.min(16);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let backoff = cfg
            .backoff_base
            .saturating_mul(1u32 << n)
            .min(cfg.backoff_cap);
        self.disabled_until = Some(now + backoff);
    }

    /// A failed import check.
    pub fn quarantine(&mut self, now: Instant, cfg: &PlaceConfig) {
        self.quarantined_until = Some(now + cfg.quarantine);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(supported: &[&str], mandatory: &[&str]) -> MachineSpec {
        MachineSpec {
            systems: BTreeSet::from(["x86_64-linux".to_owned()]),
            supported_features: supported.iter().map(|s| (*s).to_owned()).collect(),
            mandatory_features: mandatory.iter().map(|s| (*s).to_owned()).collect(),
            max_jobs: 1,
            speed_factor: 1.0,
            class: TrustClass::Trusted,
        }
    }

    fn job(system: &str, features: &[&str]) -> JobShape {
        JobShape::new(system, features.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn upstream_machine_predicates() {
        let m = spec(&["kvm", "big-parallel"], &["benchmark"]);
        // mandatoryMet: a job must require every mandatory feature.
        assert!(m.eligible(&job("x86_64-linux", &[])).is_err());
        assert!(m.eligible(&job("x86_64-linux", &["kvm"])).is_err());
        assert!(m.eligible(&job("x86_64-linux", &["benchmark"])).is_ok());
        // allSupported: required ⊆ supported ∪ mandatory.
        assert!(
            m.eligible(&job("x86_64-linux", &["benchmark", "kvm"]))
                .is_ok()
        );
        assert!(
            m.eligible(&job("x86_64-linux", &["benchmark", "gpu"]))
                .is_err()
        );
        // systemSupported, with builtin always.
        let m = spec(&["kvm"], &[]);
        assert!(m.eligible(&job("x86_64-linux", &[])).is_ok());
        let e = m.eligible(&job("aarch64-linux", &[])).unwrap_err();
        assert!(e.bad_platform.is_some());
        let mut b = job("aarch64-linux", &[]);
        b.is_builtin = true;
        assert!(m.eligible(&b).is_ok());
        assert!(m.eligible(&job("builtin", &[])).is_ok());
    }

    #[test]
    fn circuit_breaker_backs_off() {
        let cfg = PlaceConfig::default();
        let mut h = Health::new(0.0);
        assert!((h.speed.get() - 1.0).abs() < f64::EPSILON);
        let t = Instant::now();
        h.failure(t, &cfg);
        assert!(!h.usable(t));
        assert!(h.usable(t + cfg.backoff_base));
        h.failure(t, &cfg);
        assert!(!h.usable(t + cfg.backoff_base));
        for _ in 0..20 {
            h.failure(t, &cfg);
        }
        assert!(h.usable(t + cfg.backoff_cap));
        h.success();
        assert!(h.usable(t));
        h.quarantine(t, &cfg);
        assert!(h.quarantined(t) && !h.usable(t));
    }
}

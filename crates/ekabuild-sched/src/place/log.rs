//! The decision log (`docs/m5-design.md` §3.3 step 6): one `debug` line
//! per placement, replayed by `ekabuild-bench`'s simulator (WP9).

use std::fmt;

use super::cost::Cost;
use crate::executor::ExecutorId;

/// One placement decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// The derivation, as shown to users.
    pub drv: String,
    pub exec: ExecutorId,
    pub cost: Cost,
    /// The runner-up and its `T`.
    pub alt: Option<(ExecutorId, f64)>,
}

impl fmt::Display for Decision {
    /// `place <drv> -> <exec> T=… [W=… S=… R=… B=… Π=…] alt=<exec2> T2=…`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = &self.cost;
        write!(
            f,
            "place {} -> {} T={:.3} [W={:.3} S={:.3} R={:.3} B={:.3} Π={:.3}]",
            self.drv,
            self.exec.0,
            c.total(),
            c.w,
            c.s,
            c.r,
            c.b,
            c.pi
        )?;
        if let Some((e, t)) = &self.alt {
            write!(f, " alt={} T2={t:.3}", e.0)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format() {
        let d = Decision {
            drv: "/nix/store/x.drv".into(),
            exec: ExecutorId("b1".into()),
            cost: Cost {
                w: 1.0,
                s: 2.0,
                r: 3.0,
                b: 0.0,
                pi: 0.5,
            },
            alt: Some((ExecutorId("local".into()), 9.25)),
        };
        assert_eq!(
            d.to_string(),
            "place /nix/store/x.drv -> b1 T=5.500 [W=1.000 S=2.000 R=3.000 B=0.000 Π=0.500] alt=local T2=9.250"
        );
    }
}

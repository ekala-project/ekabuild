//! Prints the passive detection report and the policy verdict for the
//! system state directory (or `$NIX_STATE_DIR`). Read-only: takes no locks
//! and never connects to the daemon socket.

use ekabuild_coexist::{DetectOptions, NixStateDir, PolicyConfig, decide, detect};

fn main() {
    let state = NixStateDir::from_env();
    let d = detect(&state, &DetectOptions::default());
    print!("{d}");
    let r = decide(&d, &PolicyConfig::default());
    println!("policy (auto, no fence): {:?}", r.mode);
    for c in &r.conflicts {
        println!("  conflict: {c}");
    }
    for w in &r.warnings {
        println!("  warning: {w}");
    }
}

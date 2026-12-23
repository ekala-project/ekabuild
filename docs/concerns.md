# Concerns log

Small items to address that came up during the milestones. Each entry: the date, where it came from, the concern, and its status. Larger items that need a decision go to the user instead.

| # | Date | Source | Concern | Status |
|---|---|---|---|---|
| 1 | 2026-12-22 | M2a config | C++ clients always send `max-jobs` (default 1) in the fixed `SetOptions` field, so strict Decision 22 capped every request at 1 job. The fixed field now honours only `0`; overrides are clamped. The cost: a C++ client can't lower its share to N>0. | Fixed (`ekabuild-config/src/client.rs`); noted under Decision 22 |
| 2 | 2026-12-22 | M2a config | Upstream's daemon reads user config (`~/.config/nix/nix.conf`, XDG, `NIX_USER_CONF_FILES`) even as root. `LoadOptions::upstream` keeps this. Consider turning it off for system daemons (a root's dotfiles silently change daemon policy). | Open |
| 3 | 2026-12-22 | M2a config | Upstream recurses forever on `nix.conf` include cycles; we return an error. Diverges, but only on input that crashes upstream. | Accepted |
| 4 | 2026-12-22 | M2a conformance | The flake builds only git-tracked files: new crates must be `git add -N`'d before `nix build .#checks…`. | Open (process) |
| 5 | 2026-12-22 | M2a conformance | The shim parses nix's global flags with a hand-written list to find `daemon`. Upstream flag additions can break it. Revisit on each Nix pin bump. | Open |
| 6 | 2026-12-22 | M2a conformance | The nixpkgs meson hook disables per-test timeouts; we re-enable them at 600 s. A hung daemon test costs 10 minutes. Consider a lower value once stable. | Open |
| 7 | 2026-12-22 | M2a conformance | The shims run as `bash --posix` to ignore `BASH_ENV` (the git, repl and plugins suites set it to a daemon-start script, which recursed). Any non-POSIX bashism in the shim would now break silently. | Open |
| 8 | 2026-12-22 | M2a wire | Deliberate divergences in error framing: an untrusted `AddBuildLog` and a bad `AddToStore` method consume their payload before the single error (upstream leaves the stream desynchronised); untrusted `repair` combined with a bad method is recoverable (upstream: fatal). Re-check against conformance results. | Open |
| 9 | 2026-12-22 | M2a wire | Logger messages emitted outside the stderr phase are queued (bounded). Unbounded logs from a misbehaving handler are dropped silently past the cap; consider a counter or warning. | Open |
| 10 | 2026-12-22 | M2a wire | `QueryActiveBuilds` (48) from an untrusted client is a recoverable error. Determinate's exact behaviour is unverified (no local Determinate source). | Open |

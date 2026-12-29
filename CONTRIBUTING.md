# Contributing to ekabuild

Thanks for your interest. ekabuild is in its beta phase: only correctness and parity work
with upstream `nix-daemon` is in scope for now ([docs/beta-parity.md](docs/beta-parity.md)).
Benchmarks, tuning and new features wait until the beta is reached.

## Rules and gates

[AGENTS.md](AGENTS.md) holds the working rules and the gates for every change, for people
and coding agents alike; [CLAUDE.md](CLAUDE.md) has the commands in detail. In short:

- Match upstream Nix exactly where behaviour is observable, and cite the upstream source in
  doc comments. Never copy upstream test data into the repository; tests read it from a Nix
  checkout at test time (`$EKABUILD_NIX_SRC`, default `../nix`).
- No `unsafe` outside `ekabuild-sys`, no `unwrap`/`expect` outside tests, and no new
  dependencies without discussion first.
- Every change passes `scripts/check.sh` (fmt, clippy `-D warnings`, all workspace tests).
- Daemon behaviour changes also pass the upstream functional suite
  (`conformance-ekabuild`, or `conformance/run.sh <tests>` for a subset); build and sandbox
  changes pass the differential builds (`nix run .#difftest`, also with `-- --sandbox`);
  `nix/` changes pass the relevant NixOS VM checks.
- Record issues and divergences you find as a row in [docs/concerns.md](docs/concerns.md).

## Commits

Write commit messages that explain what changed and why. Do not add model attribution: no
`Co-Authored-By:` lines for an AI model and no "Generated with …" footers.

## Licensing of contributions

ekabuild is dual-licensed under the MIT license and the Apache License, Version 2.0. Unless
you explicitly state otherwise, any contribution intentionally submitted for inclusion in
ekabuild by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

The test scripts derived from upstream Nix (see the License section of
[README.md](README.md)) are LGPL-2.1-or-later; changes to them are under that license too.

Security issues go through [SECURITY.md](SECURITY.md), not public issues.

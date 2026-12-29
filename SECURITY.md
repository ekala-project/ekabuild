# Security policy

## Status

ekabuild is beta software under active correctness and parity work
([docs/beta-parity.md](docs/beta-parity.md)). It has not been run outside VMs yet, and there
are **no security support guarantees**: no supported releases, backports or response times.
Reports are still very welcome, and fixes land on the main branch.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting:
open the repository's **Security** tab on
[ekala-project/ekabuild](https://github.com/ekala-project/ekabuild/security) and choose
**Report a vulnerability**. Do not open a public issue or pull request for a security
problem.

Include what you can of the following: the affected commit, the configuration
(`services.ekabuild` options or `nix.conf`, coexistence mode, `buildUsers`), the steps or a
derivation that reproduces the problem, and the impact you expect. We will acknowledge the
report in the advisory and coordinate a fix and disclosure there.

## Scope

ekabuildd builds derivations that may come from untrusted users and untrusted sources, so the
following are in scope:

- **Sandbox escapes**: a build reaching the host, the store, the daemon's state or other
  builds outside what upstream Nix's sandbox allows (namespaces, per-build subordinate uids,
  seccomp, Landlock, `pasta` networking for fixed-output builds; `crates/ekabuild-sandbox`,
  [docs/m3-design.md §4](docs/m3-design.md), [docs/m7-design.md §2](docs/m7-design.md)).
- **Trust boundary violations**: an untrusted client gaining a trusted client's abilities
  (settings, substituters, unsigned imports), or a store path becoming valid without the
  checks upstream Nix makes (hashes, signatures, content addresses). The daemon's privilege
  model and threat model are in
  [research/privilege-model.md §5.3](research/privilege-model.md); remote builder trust is
  Decision 33 in [research/README.md](research/README.md).
- **Store and state integrity**: corruption of `/nix/store`, the metadata DB or the CAS, or
  GC deleting live paths.
- **The privileged pieces**: the NixOS module's units (`nix/module.nix`), the roots daemon
  (`ekabuild-roots`), the user-namespace helper unit, and the AppArmor profile.
- **Peers and remote builders**: authentication and authorisation of iroh peers, leases and
  remote build outputs.

Behaviour that is identical to upstream Nix's (for example, what a trusted user can do by
design) is out of scope here; report it to [NixOS/nix](https://github.com/NixOS/nix) if it is
a problem there. Test fixtures such as the throwaway keys in `nix/tests/` are not secrets.

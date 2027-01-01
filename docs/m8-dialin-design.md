# Dial-in builders

*Proposed and implemented 2026-12-31 (Decision 42 (k)). Inputs: `research/orchestrator.md` §1.2 (Hydra's dial-in model) and §4.4 ("Mode 3"), `docs/m6-design.md` (iroh peers, roles, `Ping`, leases; cited as **M6 §n**), `docs/m5-design.md` (remote builders, placement, failures; **M5 §n**), Decision 33.*

## 1. What and why

Builders in an auto-scaling group (ASG) come and go. A fixed `builders` list on the orchestrator cannot name them, and they usually sit behind NAT. With **dial-in**, a builder dials a central orchestrator and holds the connection; the orchestrator adds it as an executor and builds on it until the builder disconnects, drains or is kicked. This is Hydra's `OpenTunnel` model (OR §1.2) and OR §4.4's "Mode 3", on ekabuild's existing iroh mesh.

## 2. Transport: the same iroh connection, reversed

- The builder dials the orchestrator's node id with ALPN `ekabuild/peer/1` (M6 §2.2). iroh handles NAT (hole punching; a relay with `peer-relays`). The builder needs no `peer-listen`.
- On that connection the builder opens **one** worker-protocol session and sends `DialinJoin` (`0x6b23`, `ekabuild-peer-1` framing). After a successful join, the **orchestrator opens streams on the same connection** for everything else, exactly as for an `ekabuild://` machine: control, job, transfer and pin sessions, `PeerHello`, `InventoryWatch`, `Ping`. The builder accepts them on its outbound connection and serves each as a peer session.
- The orchestrator's executor for the builder is an ordinary M5/M6 remote machine whose `IrohConnector` holds the inbound connection and never dials (`IrohConnector::inbound`). No second protocol stack exists: staging, CAS transfers, imports, the inventory watch and the status are the ones `ekabuild://` machines use.
- Direct peer-to-peer fetches (M6 §4.2) are off for dial-in machines: the builder does not listen, so no other machine can dial it, and placement relays intermediates through the orchestrator instead (`RemoteSettings::direct_fetch = false`).

## 3. Enrolment and trust: join tokens

**Choice: join tokens modelled on lease tickets**, not a pre-shared allow-list.

- An ASG instance gets a fresh node key at first boot. An allow-list of node ids would need each key registered with the orchestrator out of band (not zero-touch), or pre-generated keys baked per instance (a secret per instance, no better than a token). A token is one string in the launch template or user-data that every instance of the group shares, and it also says *where* to dial (node id and addresses), so the builder needs no other configuration.
- Tokens can be scoped and managed: an expiry, a builder cap, a trust class and pinned signing keys, revocation that kicks every builder that joined with it, and a listing of who joined. A PSK allow-list offers none of that without becoming a token system.

**Token** (`ekabuild dialin token issue`): `ekadialin1` + base64url of a versioned record — token id (16 bytes), orchestrator node id, a 32-byte secret, expiry, the orchestrator's direct addresses and relays — signed with the orchestrator's node key, as `ekalease2` (M6 §3.1). The orchestrator stores only BLAKE3(secret) (DB domain `ekabuild-dialin`), compares in constant time, and records per token: name, expiry, revoked, `max-builders`, trust class, pinned keys, joins.

Differences from a lease ticket, because a token serves a whole fleet: it is **multi-use** (any number of nodes, up to `--max-builders`), and there is **no attempt lockout** (a 256-bit secret cannot be guessed, and a lockout would let anyone deny the fleet; handshakes stay rate-limited per source, M6 §8.3).

| Event | Effect |
|---|---|
| Expiry | new joins and rejoins are refused; joined builders stay until they leave or disconnect |
| `ekabuild dialin token revoke ID` | refused at once, and every builder joined with it is kicked (connection closed; its running builds are rescheduled) |
| Token leaked | revoke and issue a new one; update the launch template |

**Trust after joining** (Decision 33 unchanged):
- On the orchestrator, a dial-in builder is executor `dialin:<node-id>` with the token's class (`--trust`, default `trusted`). Its input-addressed outputs are imported only when signed by a key the token pins (`--key`, as `builder-keys`), else by `trusted-public-keys`; `trusted-unsigned`, `verified` and `untrusted` mean what they mean for machines. A fleet bakes one signing key into its image and issues its token with `--key`.
- The builder's sessions on the orchestrator hold **no role**: it can only join, drain and leave. The orchestrator never trusts a builder's claims beyond placement (systems, features, slots, speed); a lying builder only fails its own builds.
- On the builder, the orchestrator it joined gets roles `build` and `serve` (M6 §8.2): never a trusted user, so its uploads need a signature by a key in the builder's `trusted-public-keys` (the orchestrator's `remote-upload-secret-key-file`, as for any fleet peer) or a content address.

## 4. Membership

- **Join:** `DialinJoin {action: join, token id, secret, systems, supported and mandatory features, max-jobs, speed}`. Systems and features default to the builder's own (`system`, `extra-platforms`, `system-features`); slots to `dialin-max-jobs` (else `max-jobs`); speed to `dialin-speed-factor`. A node that joins again (a reconnect) replaces its previous membership.
- **Heartbeat:** the orchestrator sends `Ping` (M6 §2.3) on the builder's connection every `dialin-heartbeat` (10 s). The answer also feeds placement's `W`. After `dialin-heartbeat-misses` (3) failed or late pings in a row, or when the connection closes (QUIC idle timeout 30 s, M6 §2.2), the builder is removed.
- **Removal** retires the executor (`ExecutorSet::retire`, as a machine removed from `builders`): nothing new is placed, and builds running there fail with `Lost` and are re-placed (M5 §6), as for any failed remote.
- **Drain:** `DialinJoin {action: drain}` marks the member draining: placement skips it, running builds finish. The answer carries how many builds the orchestrator runs there (`running`) and how many outputs only this builder holds (`held`: remote-only intermediates, not valid at home, which the builder's leaving would lose; concern 462). Each drain answer starts copying those home (`Scheduler::evacuate`, one copy at a time); one that can't be delivered, or that home rejects, stops counting. The builder repeats the drain until both are 0 (or `dialin-drain-timeout`, 1 h), then sends `leave` and closes. An older builder that ignores `held` leaves when `running` is 0; what it took away is rebuilt when needed (below).
- **Lost holders:** a path whose every holder is gone (a killed builder, or a copy home that found no holder) stays known without a holder, with its producer, so the next consumer rebuilds it and copies it home (the `Rebuild` transition, M6 §4.2): when its input goals are resolved, and again at placement (concern 463). Triggered by `ekabuild dialin leave` (an ASG lifecycle hook) or **SIGTERM** (`systemctl stop`, instance termination with `TimeoutStopSec` long enough); a second SIGTERM stops at once.
- **Reconnects:** a builder whose connection drops redials with backoff (1 s doubling to 60 s) and joins again. A refusal for a bad, expired or revoked token stops it (logged; `ekabuild dialin status` shows why).

## 5. Configuration

| Setting | Side | Default | Meaning |
|---|---|---|---|
| `dialin` | orchestrator | `false` | accept dial-in builders (needs `peer-listen`); unknown nodes are admitted to present a token and closed after 30 s unless they joined |
| `dialin-heartbeat` | orchestrator | `10s` | `Ping` interval |
| `dialin-heartbeat-misses` | orchestrator | `3` | missed pings before removal |
| `dialin-token-file` | builder | empty | a file holding an `ekadialin1` token: join at start |
| `dialin-max-jobs` | builder | `0` (= `max-jobs`) | slots announced |
| `dialin-speed-factor` | builder | `1` | speed announced |
| `dialin-drain-timeout` | builder | `1h` | longest drain at SIGTERM or `leave` (`0`: no limit) |

Commands (one `DialinAdmin` call, `0x6b24`, trusted socket clients only):

```text
ekabuild dialin token issue  [--for 30d] [--name NAME] [--max-builders N]
                             [--trust trusted|trusted-unsigned|verified|untrusted]
                             [--key NAME:KEY]... [--addr HOST:PORT]...
ekabuild dialin token list   [--json]
ekabuild dialin token revoke ID
ekabuild dialin join TOKEN|-            # builder: join now, and again after restarts
ekabuild dialin leave [--no-wait]       # builder: drain, then leave
ekabuild dialin status [--json]         # either side: members, or this builder's membership
```

`ekabuild dialin join` keeps the token in `<state>/dialin/token` (0600) so the daemon rejoins after a restart; `leave` removes it. With `dialin-token-file`, the file is the source and `leave` only drains and leaves until the next start.

NixOS (`services.ekabuild`): `dialin.enable`, `dialin.heartbeat`, `dialin.heartbeatMisses` for orchestrators; `dialin.tokenFile`, `dialin.maxJobs`, `dialin.speedFactor`, `dialin.drainTimeout` for builders, with `TimeoutStopSec` raised to the drain timeout when a token file is set.

## 6. Visibility

Members are machines: `remote/machines.json` and `ekabuild machines` list them with `"source": "dialin"`, their slots, health, load (the last `Ping`), transfers and running builds, plus a `dialin` object (`token`, `state`: `active`/`draining`, `joinedAt`, `missedPings`). `ekabuild dialin status` lists members by token on the orchestrator and the membership on a builder.

## 7. Tests

`crates/ekabuildd/tests/dialin.rs`, daemons on relocated stores, iroh on loopback without relays: a builder joins with a token and gets a build (imported by its pinned key); bad, tampered and expired tokens are refused; drain on SIGTERM finishes the running build and takes no new one, then the builder leaves; a drain copies the outputs only the builder holds home before it leaves; a killed builder's build is rescheduled on another; a revoked token kicks its builders and refuses rejoins. Unit tests: token codec and tampering, settings, the CLI requests; in `crates/ekabuild-sched/tests/place.rs`, evacuation and a failed background copy whose intermediate is rebuilt.

`conformance/dialin-sim/sim.py` is the fleet simulation: an orchestrator at `max-jobs = 0`, instances that join with one token, are replaced after a lifetime (drain, then leave) or spot-killed, and scale to zero, while a stock `nix-build -j0` builds a package DAG whose chained digest checks every intermediate.

## 8. Not done

- Direct fetches between dial-in builders (they do not listen); intermediates are relayed through the orchestrator.
- Token-scoped limits on what a builder may announce (systems, slots); the orchestrator trusts announcements for placement only.
- Several orchestrators per builder (Mode 2); a builder joins one orchestrator.

//! The node key and the iroh endpoint (`docs/m6-design.md` §2.1, §2.2,
//! §2.4).
//!
//! - **Node key**: an ed25519 secret at `<state>/peer/node.key` (mode
//!   0600, in a 0700 directory), created on first use; its public key is
//!   the node id. It is separate from the Nix signing keys
//!   (`secret-key-files`), so either rotates alone: [`rotate_node_key`]
//!   writes a new key and keeps the previous one as `node.key.old`; the
//!   daemon uses the new one from its next start, and peers must update
//!   their `peer-allow` and machines lines.
//! - **Endpoint**: iroh's `Minimal` preset (no n0 discovery; as ekapkgs
//!   `lease`), relays only as `peer-relays` says (default none), ALPN
//!   [`ALPN`], QUIC keepalive [`KEEP_ALIVE`] and idle timeout
//!   [`IDLE_TIMEOUT`], and at most `peer-max-streams` concurrent streams
//!   per connection.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ::iroh::endpoint::{IdleTimeout, QuicTransportConfig, VarInt, presets};
use ::iroh::{Endpoint, EndpointId, RelayMode, RelayUrl, SecretKey};
use ekabuild_config::PeerRelays;

use super::accept::AllowList;

/// The ALPN of the peer protocol (§2.2).
pub const ALPN: &[u8] = b"ekabuild/peer/1";

/// QUIC keepalive (§2.2).
pub const KEEP_ALIVE: Duration = Duration::from_secs(5);

/// QUIC idle timeout (§2.2): a peer silent this long is gone.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The application close code of a refused connection (§8.1).
pub const CLOSE_REFUSED: u32 = 403;

/// `<state>/peer/node.key`, under the ekabuild state dir.
pub fn node_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("peer").join("node.key")
}

/// Read the node key at `path`; `None` if there is none yet. Refuses a key
/// file that others may read.
pub fn load_node_key(path: &Path) -> io::Result<Option<SecretKey>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "node key '{}' is accessible by others (mode {:o}); it must be 0600",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    let bytes = data_hex(text.trim()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("node key '{}' is not 64 hexadecimal digits", path.display()),
        )
    })?;
    Ok(Some(SecretKey::from_bytes(&bytes)))
}

/// The node key at `path`, created (0600) if there is none. Concurrent
/// creators agree on one key.
pub fn load_or_create_node_key(path: &Path) -> io::Result<SecretKey> {
    if let Some(k) = load_node_key(path)? {
        return Ok(k);
    }
    let key = SecretKey::generate();
    let tmp = write_tmp(path, &key)?;
    // Never replaces a key another process created meanwhile.
    let r = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match r {
        Ok(()) => {
            sync_dir(path);
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load_node_key(path)?
            .ok_or_else(|| io::Error::other(format!("node key '{}' vanished", path.display()))),
        Err(e) => Err(e),
    }
}

/// Replace the node key at `path` with a new one, keeping the previous
/// one as `<path>.old`. Returns the previous node id (if there was a key)
/// and the new one.
pub fn rotate_node_key(path: &Path) -> io::Result<(Option<EndpointId>, EndpointId)> {
    let old = load_node_key(path)?;
    let key = SecretKey::generate();
    let tmp = write_tmp(path, &key)?;
    if old.is_some() {
        let mut keep = path.as_os_str().to_owned();
        keep.push(".old");
        std::fs::rename(path, PathBuf::from(keep))?;
    }
    std::fs::rename(&tmp, path)?;
    sync_dir(path);
    Ok((old.map(|k| k.public()), key.public()))
}

/// Write `key` to a new private file beside `path`.
fn write_tmp(path: &Path, key: &SecretKey) -> io::Result<PathBuf> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("node key path without a directory"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".tmp-{}", std::process::id()));
    let tmp = dir.join(name);
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let text = format!("{}\n", data_encoding::HEXLOWER.encode(&key.to_bytes()));
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(tmp)
}

fn sync_dir(path: &Path) {
    if let Some(d) = path.parent()
        && let Ok(f) = std::fs::File::open(d)
    {
        let _ = f.sync_all();
    }
}

fn data_hex(s: &str) -> Option<[u8; 32]> {
    let v = data_encoding::HEXLOWER_PERMISSIVE
        .decode(s.as_bytes())
        .ok()?;
    v.try_into().ok()
}

/// How to bind an endpoint.
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    pub secret_key: SecretKey,
    /// UDP addresses to bind (`peer-listen`); empty: ephemeral ports on
    /// every interface (an endpoint that only dials).
    pub listen: Vec<SocketAddr>,
    /// `peer-relays`.
    pub relays: PeerRelays,
    /// `peer-max-streams`: concurrent bidirectional streams a peer may open
    /// on one connection.
    pub max_streams: u32,
}

impl EndpointConfig {
    /// A dial-only configuration: ephemeral ports, no relays.
    pub fn dial_only(secret_key: SecretKey) -> Self {
        Self {
            secret_key,
            listen: Vec::new(),
            relays: PeerRelays::None,
            max_streams: 64,
        }
    }
}

/// iroh's relay mode for `peer-relays`.
///
/// `none` is a relay transport with an empty relay map, not iroh's
/// `Disabled`: the endpoint has no home relay and contacts no relay by
/// itself, but it can still dial a peer through the relay its machine line
/// names (`ekabuild://…?relay=…`, or a lease ticket's relays), which iroh
/// connects to on demand. With `Disabled` there is no relay transport at
/// all, and such a peer was unreachable unless `peer-relays` named its
/// relay too (concern 166, found by `mesh.rs` `build_through_a_local_relay`).
fn relay_mode(r: &PeerRelays) -> Result<RelayMode, String> {
    Ok(match r {
        PeerRelays::None => RelayMode::Custom(::iroh::RelayMap::empty()),
        PeerRelays::Default => RelayMode::Default,
        PeerRelays::Urls(urls) => {
            let urls = urls
                .iter()
                .map(|u| {
                    u.parse::<RelayUrl>()
                        .map_err(|e| format!("invalid relay URL '{u}': {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            RelayMode::custom(urls)
        }
    })
}

/// Bind an endpoint. With `accept`, it accepts [`ALPN`] connections from
/// the node ids in that list only (refused at the TLS handshake, before any
/// stream is read, §8.1); without, it only dials.
pub async fn bind(cfg: &EndpointConfig, accept: Option<AllowList>) -> Result<Endpoint, String> {
    let idle = IdleTimeout::try_from(IDLE_TIMEOUT).map_err(|e| e.to_string())?;
    let transport = QuicTransportConfig::builder()
        .keep_alive_interval(KEEP_ALIVE)
        .max_idle_timeout(Some(idle))
        .max_concurrent_bidi_streams(VarInt::from_u32(cfg.max_streams.max(1)))
        .build();
    let mut b = Endpoint::builder(presets::Minimal)
        .secret_key(cfg.secret_key.clone())
        .relay_mode(relay_mode(&cfg.relays)?)
        .transport_config(transport);
    if !cfg.listen.is_empty() {
        b = b.clear_ip_transports();
        for a in &cfg.listen {
            b = b
                .bind_addr(*a)
                .map_err(|e| format!("peer-listen '{a}': {e}"))?;
        }
    }
    if let Some(allow) = accept {
        b = b.alpns(vec![ALPN.to_vec()]).hooks(allow);
    }
    b.bind().await.map_err(|err| {
        // iroh's message alone ("Failed to bind sockets") hides the cause.
        let mut e = err.to_string();
        let mut src = std::error::Error::source(&err);
        while let Some(s) = src {
            e = format!("{e}: {s}");
            src = s.source();
        }
        let at: Vec<String> = cfg.listen.iter().map(ToString::to_string).collect();
        if at.is_empty() {
            format!("cannot start the peer endpoint: {e}")
        } else {
            format!("cannot listen for peers on {}: {e}", at.join(", "))
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn node_key_is_created_private_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = node_key_path(dir.path());
        assert!(load_node_key(&path).unwrap().is_none());
        let k = load_or_create_node_key(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        // Persisted: the same node id on the next start.
        assert_eq!(load_or_create_node_key(&path).unwrap().public(), k.public());
        assert_eq!(load_node_key(&path).unwrap().unwrap().public(), k.public());
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.trim().len(), 64);
        // No temporary files left behind.
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );

        // Rotation: a new id, the old key kept aside, still private.
        let (old, new) = rotate_node_key(&path).unwrap();
        assert_eq!(old, Some(k.public()));
        assert_ne!(new, k.public());
        assert_eq!(load_or_create_node_key(&path).unwrap().public(), new);
        assert_eq!(mode(&path), 0o600);
        let kept = path.with_file_name("node.key.old");
        assert_eq!(load_node_key(&kept).unwrap().unwrap().public(), k.public());

        // A key others can read is refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = load_or_create_node_key(&path).unwrap_err();
        assert!(e.to_string().contains("0600"), "{e}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "nonsense").unwrap();
        assert!(load_node_key(&path).is_err());
    }

    #[test]
    fn relay_modes() {
        assert!(matches!(
            relay_mode(&PeerRelays::None).unwrap(),
            RelayMode::Custom(m) if m.is_empty()
        ));
        assert!(matches!(
            relay_mode(&PeerRelays::Default).unwrap(),
            RelayMode::Default
        ));
        assert!(matches!(
            relay_mode(&PeerRelays::Urls(vec!["https://relay.example/".into()])).unwrap(),
            RelayMode::Custom(_)
        ));
        assert!(relay_mode(&PeerRelays::Urls(vec!["not a url".into()])).is_err());
    }
}

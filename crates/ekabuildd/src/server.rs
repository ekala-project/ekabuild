//! Startup, the socket acceptor, `--stdio` sessions and shutdown.
//!
//! Upstream: `nix:src/nix/unix/daemon.cc` (`runDaemon`, `daemonLoop`,
//! `forwardStdioConnection`, `processStdioConnection`). Unlike upstream's
//! acceptor, which re-execs a worker per connection, every connection is a
//! task in this process (Decision 22 needs the single scheduler).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ekabuild_coexist::{NixStateDir, Requested};
use ekabuild_config::{LoadOptions, NixPaths, Trust, load_daemon_config};
use ekabuild_store::{Coexistence, NixCoexist, Store, StoreConfig};
use ekabuild_wire::daemon::{ServeError, ServerConfig, ServerConnection, serve_connection};
use ekabuild_wire::version::FEATURE_EKABUILD_FORCE_UNTRUSTED;
use ekabuild_wire::worker::{WORKER_MAGIC_1, WORKER_MAGIC_2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::cli::{Args, CoexistenceArg, NIX_VERSION};
use crate::peer;
use crate::peer_auth::PeerSession;
use crate::session::Session;
use crate::state::Daemon;
use crate::subst::SubstPool;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The `FDNAME=` under which the coexistence fence (Owner mode's exclusive
/// `db/big-lock`) is kept in systemd's fd store, and found again in
/// `LISTEN_FDNAMES` after a restart (Decision 18).
pub(crate) const FENCE_FD_NAME: &str = "ekabuild-fence";

/// The inherited fds (`LISTEN_FDS`), sorted: listening sockets, and the
/// fence fd and the build user namespace (M7a) if systemd's fd store handed
/// them back. Any other fd (e.g. a stale fd store entry) is closed with a
/// warning rather than failing startup.
#[allow(clippy::type_complexity)]
fn split_activation(
    fds: Vec<ekabuild_sys::ListenFd>,
) -> (
    Vec<(String, std::os::unix::net::UnixListener)>,
    Option<OwnedFd>,
    Option<OwnedFd>,
) {
    let mut listeners = Vec::new();
    let mut fence = None;
    let mut userns = None;
    for l in fds {
        if l.name == FENCE_FD_NAME {
            if fence.is_none() {
                fence = Some(l.fd);
            } else {
                eprintln!("warning: ignoring a second inherited '{FENCE_FD_NAME}' fd");
            }
            continue;
        }
        if l.name == ekabuild_sandbox::userns::FD_NAME {
            if userns.is_none() {
                userns = Some(l.fd);
            } else {
                eprintln!(
                    "warning: ignoring a second inherited '{}' fd",
                    ekabuild_sandbox::userns::FD_NAME
                );
            }
            continue;
        }
        let name = l.name.clone();
        match l.into_unix_listener() {
            Ok(u) => listeners.push((name, u)),
            Err(e) => eprintln!("warning: ignoring inherited fd '{name}': {e}"),
        }
    }
    (listeners, fence, userns)
}

/// Inodes of the listening sockets systemd passed (`LISTEN_FDS`). They are
/// ekabuild's own, so the coexistence policy must not take them for a
/// foreign daemon: in owner mode the unit listens on nix-daemon's own path
/// (`/nix/var/nix/daemon-socket/socket`), which detection inspects
/// (concern 170; found by `vm-owner`).
static ACTIVATED_SOCKET_INODES: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();

/// The socket inodes of `listeners`, as `/proc/net/unix` lists them.
fn socket_inodes(listeners: &[(String, std::os::unix::net::UnixListener)]) -> Vec<u64> {
    listeners
        .iter()
        .filter_map(|(_, l)| rustix::fs::fstat(l).ok().map(|st| st.st_ino))
        .collect()
}

/// Runs the daemon until a signal (socket mode) or the end of the session
/// (`--stdio`).
pub(crate) fn run(args: Args) -> Result<(), BoxError> {
    // Before any thread exists (`ekabuild-sys` precondition).
    let (activated, fence_fd, userns_fd) = if args.stdio || args.stdio_server {
        (Vec::new(), None, None)
    } else {
        split_activation(ekabuild_sys::listen_fds()?)
    };
    let _ = ACTIVATED_SOCKET_INODES.set(socket_inodes(&activated));
    let paths = NixPaths::from_env()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(async move {
        if args.stdio {
            run_stdio(&args, paths).await
        } else {
            run_socket(&args, paths, activated, fence_fd, userns_fd).await
        }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    res
}

/// Loads the configuration and opens the store.
fn open_daemon(
    args: &Args,
    paths: NixPaths,
    fence_fd: Option<OwnedFd>,
    userns_fd: Option<OwnedFd>,
    store_settings: &[(String, String)],
) -> Result<Daemon, BoxError> {
    let adopted = fence_fd.is_some();
    let is_root = rustix::process::geteuid().is_root();
    let mut loaded = load_daemon_config(
        &paths,
        LoadOptions::for_profile(args.config_profile, is_root),
    )?;
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    // `--option NAME VALUE` overrides nix.conf (as upstream's
    // `nix-daemon --option`); store URI parameters are more specific.
    for (k, v) in &args.options {
        if ekabuild_config::settings::resolve(k)
            .is_some_and(|(i, _)| i.name == "experimental-features")
        {
            for w in ekabuild_config::experimental_feature_warnings(v) {
                eprintln!("warning: {w}");
            }
        }
        match loaded.settings.set(k, v) {
            Ok(Some(_)) => {}
            Ok(None) => eprintln!("warning: unknown setting '{k}'"),
            Err(e) => return Err(format!("setting '{k}': {e}").into()),
        }
    }
    // Store URI parameters (`--store URI?k=v`) override nix.conf.
    let store_params = crate::store_uri::apply_store_params(&mut loaded.settings, store_settings)?;
    let read_only = store_params.read_only;
    crate::store_uri::check_symlinked_store(&loaded.settings, &paths)?;
    // A relocated ("chroot") store served with `--stdio --store /root`,
    // typically a remote builder's: `auto` means `isolated`. Nothing else
    // owns that root, and the auto policy, which looks for a C++ daemon to
    // be a guest of, would refuse it (docs/concerns.md).
    let relocated_auto = paths.real_store_dir.is_some() && args.coexistence == CoexistenceArg::Auto;
    let coexist = match args.coexistence {
        CoexistenceArg::Isolated => Coexistence::Isolated,
        _ if relocated_auto => Coexistence::Isolated,
        mode => {
            let requested = match mode {
                CoexistenceArg::Guest => Requested::Guest,
                CoexistenceArg::Owner => Requested::Owner,
                _ => Requested::Auto,
            };
            let mut c = NixCoexist::new(NixStateDir::new(&paths.state_dir), requested)
                .with_store_dir(paths.store_dir.as_str());
            let own_socket_inodes = ACTIVATED_SOCKET_INODES.get().cloned().unwrap_or_default();
            if paths.real_store_dir.is_some() {
                // A relocated ("chroot") store: the system's nix-daemon
                // units serve the system store, not this one; only its own
                // state dir (locks, socket) tells whether C++ Nix uses it.
                c = c.with_detect(ekabuild_coexist::DetectOptions {
                    systemd: false,
                    own_socket_inodes,
                    ..ekabuild_coexist::DetectOptions::default()
                });
            } else if !own_socket_inodes.is_empty() {
                c = c.with_detect(ekabuild_coexist::DetectOptions {
                    own_socket_inodes,
                    ..ekabuild_coexist::DetectOptions::default()
                });
            }
            if let Some(fd) = fence_fd {
                c = c.with_fence_fd(fd);
            }
            Coexistence::Nix(c)
        }
    };
    // `LocalStore::LocalStore` (`nix:src/libstore/local-store.cc:144`).
    if read_only && !crate::build_ops::xp_names(&loaded.settings).contains("read-only-local-store")
    {
        return Err(
            "experimental Nix feature 'read-only-local-store' is disabled; \
             add '--extra-experimental-features read-only-local-store' to enable it"
                .into(),
        );
    }
    let state = &paths.ekabuild_state_dir;
    let config = StoreConfig::default().with_coexist(coexist);
    // A `--stdio` session (or the shared server of a relocated store's
    // sessions, whose predecessor may still be draining) waits for the
    // store instead of failing: upstream's local store has no such
    // exclusive lock.
    let waited = std::time::Instant::now();
    let store = loop {
        match Store::open(state, config.clone()) {
            Err(ekabuild_store::StoreError::Locked(_))
                if (args.stdio || args.stdio_server)
                    && waited.elapsed() < Duration::from_secs(300) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            r => break r,
        }
    }
    .map_err(|e| format!("opening the store state in '{}': {e}", state.display()))?;
    for w in store.coexist_warnings() {
        eprintln!("warning: {w:?}");
    }
    keep_fence(&store, adopted);
    // Every write into the store dir is refused from here on (adds,
    // substitutions, build outputs, repairs, GC deletions).
    // `--readonly-mode` (`settings.readOnlyMode`) needs no feature.
    store.set_read_only(read_only || args.readonly_mode);
    // Upstream's `LocalStore` creates `<store>/.links` on open; not in a
    // guest's (C++-owned) store dir.
    if store.mode() != ekabuild_store::StoreMode::Guest {
        let sd = paths
            .real_store_dir
            .as_deref()
            .unwrap_or(std::path::Path::new(paths.store_dir.as_str()));
        if let Err(e) = ekabuild_store::optimise::create_links_dir(sd) {
            eprintln!("warning: creating '{}/.links': {e}", sd.display());
        }
    }
    let tmp = state.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    let mut subst = SubstPool::new(&loaded.settings, paths.store_dir.clone());
    // A daemon serving a relocated store on the default socket is not the
    // default local store's daemon (`substituters = local`, concern 248).
    let serves_default_socket = paths.real_store_dir.is_some()
        && !args.stdio
        && args
            .socket_path
            .as_ref()
            .is_none_or(|s| *s == paths.daemon_socket);
    subst.set_store_connector(Arc::new(crate::subst_stores::DaemonStores::new(
        state,
        &paths.daemon_socket,
        !serves_default_socket,
    )));
    // Upstream keeps this per user in `~/.cache/nix/binary-cache-v*.sqlite`.
    subst.attach_narinfo_disk_cache(&state.join(NARINFO_DISK_CACHE));
    cold_hint(&store, &loaded.settings);
    // Build uids (M7a): fatal if `subuid` cannot be set up, never a silent
    // fall-back to `single`.
    // A holder of the anchor for later daemons only from `--stdio` store
    // servers: a long-running daemon keeps its anchor (and the fd store
    // across restarts), and a holder left in its cgroup would block the
    // per-build cgroups' `subtree_control` (concern 200).
    let hold = args.stdio || args.stdio_server;
    let uids = crate::build_ops::uid_broker(&loaded.settings, userns_fd, hold, state)?;
    let mut daemon = Daemon::new(store, paths, loaded.settings, tmp, subst);
    daemon.ignore_gc_delete_failure = store_params.ignore_gc_delete_failure;
    let _ = daemon.uid_broker.set(uids);
    // `gc-reserved-space` (concern 202), as upstream's `LocalStore` does.
    crate::gc::reserve_space(&daemon);
    Ok(daemon)
}

/// The persistent narinfo cache in the ekabuild state dir (concerns 26,
/// 95; [`ekabuild_subst::narinfo_cache::DiskCache`]).
const NARINFO_DISK_CACHE: &str = "narinfo-cache-v1.sqlite";

/// At startup: how many paths the cold tier holds, and that they are only
/// restored for clients that substitute from at least one substituter
/// (Decision 31).
fn cold_hint(store: &Store, s: &ekabuild_config::DaemonSettings) {
    if !s.cas_cold_tier {
        return;
    }
    match store.cold_path_count() {
        Ok(0) => {}
        Ok(n) if s.substituters.is_empty() => tracing::info!(
            "the cold tier holds {n} garbage-collected paths; they are restored only for \
             clients with `substitute` and at least one substituter (none is configured)"
        ),
        Ok(n) => tracing::info!("the cold tier holds {n} garbage-collected paths"),
        Err(e) => tracing::warn!("reading the cold tier: {e}"),
    }
}

/// Owner mode: hand the fence fd to systemd's fd store (`FDSTORE=1`,
/// `FDNAME=ekabuild-fence`), so the open file description, and with it the
/// `flock`, outlives this process across restarts and crashes
/// (`FileDescriptorStorePreserve=restart`; a stop releases it, concern 222).
/// Sending it again after adopting it
/// is harmless (systemd drops a duplicate of a stored fd). Otherwise, an
/// adopted fence that is not held any more is removed from the store
/// (`FDSTOREREMOVE=1`), or systemd would keep C++ Nix fenced out.
fn keep_fence(store: &Store, adopted: bool) {
    use std::os::fd::AsFd;
    let (msg, fds) = match store.fence() {
        Some(f) => (
            ekabuild_sys::notify::fd_store_message(FENCE_FD_NAME),
            vec![f.as_fd()],
        ),
        None if adopted => (
            ekabuild_sys::notify::fd_store_remove_message(FENCE_FD_NAME),
            Vec::new(),
        ),
        None => return,
    };
    match ekabuild_sys::notify::notify_with_fds(&msg, &fds) {
        Ok(true) => {}
        // Not under systemd (or no NotifyAccess=): the fence lasts as long
        // as this process.
        Ok(false) => {}
        Err(e) => eprintln!("warning: sending the fence to systemd's fd store: {e}"),
    }
}

async fn open_daemon_async_with(
    args: &Args,
    paths: NixPaths,
    fence_fd: Option<OwnedFd>,
    userns_fd: Option<OwnedFd>,
    store_settings: Vec<(String, String)>,
) -> Result<Arc<Daemon>, BoxError> {
    let args = args.clone();
    let daemon = Arc::new(
        tokio::task::spawn_blocking(move || {
            open_daemon(&args, paths, fence_fd, userns_fd, &store_settings)
        })
        .await??,
    );
    // The scheduler and executor, from the daemon's settings.
    let _ = daemon.builds();
    sweep_stale_build_dirs(&daemon);
    Ok(daemon)
}

/// Concern 192: in the background, delete build directories left by an
/// earlier daemon process killed with its sandbox helpers
/// ([`ekabuild_build::builddir::sweep_stale`]), in the default build root
/// and the configured `build-dir`, handing slot-owned files back first.
fn sweep_stale_build_dirs(daemon: &Arc<Daemon>) {
    let mut roots = vec![daemon.paths.state_dir.join("builds")];
    if let Some(d) = daemon
        .settings
        .other
        .get("build-dir")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        roots.push(PathBuf::from(d));
    }
    roots.dedup();
    let reclaim = daemon.uid_broker.get().and_then(|b| b.reclaim_any());
    tokio::task::spawn_blocking(move || {
        for root in roots {
            let r =
                ekabuild_build::builddir::sweep_stale(&root, Path::new("/proc"), reclaim.as_ref());
            for p in &r.removed {
                tracing::info!("removed the stale build directory '{}'", p.display());
            }
            for (p, e) in &r.failed {
                tracing::warn!(
                    "cannot remove the stale build directory '{}': {e}",
                    p.display()
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Socket mode
// ---------------------------------------------------------------------------

/// Binds the daemon socket: parent directory created, stale socket
/// replaced, mode 0666 (`serveUnixSocket` with `socketMode = 0666`), or
/// `mode` for a private socket.
///
/// The socket is bound and listening under a temporary name and renamed
/// into place, so that it never exists without listening: `bind` creates
/// the file before `listen`, and a client connecting in between (one that
/// waits for the path to appear) got `ECONNREFUSED` (seen in tests under
/// load). Upstream binds in place (`nix:src/libutil/unix/unix-domain-socket.cc`).
fn bind_socket_mode(path: &Path, mode: u32) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".tmp-{}", std::process::id()));
    let tmp = path.with_file_name(name);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = via_short_path(&tmp, |p| std::os::unix::net::UnixListener::bind(p))?;
    let placed = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(l)
}

/// The longest socket path `sockaddr_un` takes, with its NUL.
const SUN_PATH_MAX: usize = 107;

/// Run `f` on `path`, or, when it is too long for a socket address, on
/// `/proc/self/fd/<dir>/<name>` with the directory held open (Linux).
fn via_short_path<T>(path: &Path, f: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    use std::os::fd::AsRawFd;
    if path.as_os_str().len() <= SUN_PATH_MAX {
        return f(path);
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return f(path);
    };
    let d = std::fs::File::open(dir)?;
    let short = PathBuf::from(format!("/proc/self/fd/{}", d.as_raw_fd())).join(name);
    let r = f(&short);
    drop(d);
    r
}

async fn run_socket(
    args: &Args,
    mut paths: NixPaths,
    activated: Vec<(String, std::os::unix::net::UnixListener)>,
    fence_fd: Option<OwnedFd>,
    userns_fd: Option<OwnedFd>,
) -> Result<(), BoxError> {
    let socket_path = args
        .socket_path
        .clone()
        .unwrap_or_else(|| paths.daemon_socket.clone());
    // `--store /root` (or `local?root=…`): serve that store on the socket,
    // as upstream's `nix-daemon --store` does (the socket stays the
    // daemon's: `NIX_DAEMON_SOCKET_PATH` or the global state dir's).
    let mut store_settings = Vec::new();
    if let Some(uri) = &crate::store_uri::served_store(args, &paths)?
        && uri.split('?').next() != Some("auto")
    {
        match parse_stdio_store(uri)? {
            StdioStore::Local { root, params } => {
                store_settings = relocate_local(&mut paths, root, params)?;
            }
            StdioStore::Forward(_) => {
                return Err(
                    format!("a daemon cannot serve the store '{uri}' on its socket").into(),
                );
            }
        }
    }
    let daemon = open_daemon_async_with(args, paths, fence_fd, userns_fd, store_settings).await?;

    // Everything else that listens (the HTTP cache, the peer endpoint) is
    // up before the socket exists: a client that sees the socket (a test,
    // a unit ordered after it) may use the daemon's peers at once, and a
    // daemon that fails to start them leaves no socket that refuses
    // connections.
    let mut tasks = Vec::new();
    if !args.stdio_server
        && let Some(t) = crate::cache_http::start(&daemon).await?
    {
        tasks.push(t);
    }
    if !args.stdio_server {
        crate::mesh::start(&daemon).await?;
    }
    // The `NixRemote` gRPC front-end (M7f WP16), when `grpc-listen` is set.
    if !args.stdio_server
        && let Some((t, _)) = crate::grpc::start(&daemon).await?
    {
        tasks.push(t);
    }
    let mut owned_socket: Option<(PathBuf, (u64, u64))> = None;
    let std_listeners = if activated.is_empty() {
        // The `--stdio` server's socket is private: its sessions are
        // trusted like the `--stdio` sessions they stand for.
        let mode = if args.stdio_server { 0o600 } else { 0o666 };
        let l = bind_socket_mode(&socket_path, mode)
            .map_err(|e| format!("binding '{}': {e}", socket_path.display()))?;
        owned_socket = Some((socket_path.clone(), file_id(&socket_path)?));
        vec![l]
    } else {
        activated.into_iter().map(|(_, l)| l).collect()
    };
    let activity = Activity::new();
    for l in std_listeners {
        l.set_nonblocking(true)?;
        let listener = UnixListener::from_std(l)?;
        let daemon = Arc::clone(&daemon);
        // `--stdio` sessions are trusted unless forced (each forwarding
        // `--stdio --force-untrusted` marks its session untrusted).
        let force = if args.stdio_server {
            Some(args.force_trust.unwrap_or(true))
        } else {
            args.force_trust
        };
        tasks.push(tokio::spawn(accept_loop(
            listener,
            daemon,
            force,
            Arc::clone(&activity),
            args.stdio_server,
        )));
    }
    eprintln!(
        "ekabuildd {} (nix {NIX_VERSION}) listening on '{}'",
        env!("CARGO_PKG_VERSION"),
        socket_path.display()
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    // `SIGHUP` re-reads the machines files of `builders` (they are also
    // re-read whenever one changes; `docs/m5-design.md` §7).
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let idle = async {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if activity.idle_for().is_some_and(|d| d >= STDIO_SERVER_IDLE) {
                return;
            }
        }
    };
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = &mut idle, if args.stdio_server => break,
            _ = hup.recv() => {
                if let Some(b) = daemon.builds.get() {
                    b.machines.invalidate();
                }
                eprintln!("ekabuildd: SIGHUP: machines files will be re-read");
            }
        }
    }
    // A dial-in builder drains first (ASG scale-in, `systemctl stop`):
    // the orchestrator's running builds here finish, nothing new comes,
    // then it leaves (`docs/m8-dialin-design.md` §4). The daemon keeps
    // serving meanwhile; a second signal stops at once.
    if !args.stdio_server && daemon.mesh.dialin.joined() {
        eprintln!("ekabuildd: leaving the orchestrator (signal again to stop now)");
        tokio::select! {
            _ = crate::dialin::leave(&daemon) => {}
            _ = term.recv() => eprintln!("ekabuildd: stopping without draining"),
            _ = int.recv() => eprintln!("ekabuildd: stopping without draining"),
        }
    }
    // The socket goes first, so that no new client finds it (a new
    // `--stdio` session then starts the next server, which waits for this
    // one's store lock); connections already in the backlog are still
    // accepted for a moment. Only our own socket is removed: after the
    // store was deleted and re-created, the path may be another server's.
    if let Some((p, id)) = &owned_socket
        && file_id(p).ok() == Some(*id)
    {
        let _ = std::fs::remove_file(p);
    }
    if args.stdio_server {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    for t in &tasks {
        t.abort();
    }
    if args.stdio_server {
        // Sessions in flight finish (they stand for `--stdio` processes).
        while activity.open() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    daemon.mesh.close().await;
    // A CAS compaction in flight stops at its next step; one that does not
    // in time is cut short by the exit, which it survives like a crash.
    stop_compactor(&daemon, !args.stdio_server).await;
    Ok(())
}

/// The paths a socket-mode daemon with `args` uses (`--store /root`
/// relocates them), for `--peer-id` and `--rotate-peer-key`.
pub(crate) fn daemon_paths(args: &Args) -> Result<NixPaths, BoxError> {
    let mut paths = NixPaths::from_env()?;
    if let Some(uri) = &crate::store_uri::served_store(args, &paths)?
        && uri.split('?').next() != Some("auto")
        && let StdioStore::Local { root, params } = parse_stdio_store(uri)?
    {
        relocate_local(&mut paths, root, params)?;
    }
    Ok(paths)
}

/// How long the shared `--stdio` server of a relocated store stays up
/// without sessions.
const STDIO_SERVER_IDLE: Duration = Duration::from_secs(3);

/// Device and inode of `p`.
fn file_id(p: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p)?;
    Ok((m.dev(), m.ino()))
}

/// Closes the CAS compactor at exit: with `cancel`, the run in flight is
/// asked to stop early; otherwise it is waited for (`--stdio`: the session
/// asked for it). The wait is bounded either way.
async fn stop_compactor(daemon: &Arc<Daemon>, cancel: bool) {
    // At exit: the last uses of paths (`gc-retention-period`) persist.
    crate::gc::save_last_uses(daemon);
    let c = Arc::clone(&daemon.compactor);
    let timeout = Duration::from_secs(if cancel { 5 } else { 3600 });
    let done = tokio::task::spawn_blocking(move || c.close(cancel, timeout))
        .await
        .unwrap_or(false);
    if !done {
        eprintln!("warning: exiting with a CAS compaction in flight");
    }
}

/// Open connections and when the last one ended (the `--stdio` server's
/// idle exit).
#[derive(Debug)]
struct Activity {
    open: std::sync::atomic::AtomicUsize,
    last: std::sync::Mutex<std::time::Instant>,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            open: std::sync::atomic::AtomicUsize::new(0),
            last: std::sync::Mutex::new(std::time::Instant::now()),
        })
    }

    fn open(&self) -> usize {
        self.open.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn idle_for(&self) -> Option<Duration> {
        if self.open() > 0 {
            return None;
        }
        Some(crate::state::lock(&self.last).elapsed())
    }
}

/// A counted connection; the count drops when it ends.
struct Counted(Arc<Activity>);

impl Drop for Counted {
    fn drop(&mut self) {
        *crate::state::lock(&self.0.last) = std::time::Instant::now();
        self.0
            .open
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

async fn accept_loop(
    listener: UnixListener,
    daemon: Arc<Daemon>,
    force: Option<bool>,
    activity: Arc<Activity>,
    stdio_server: bool,
) {
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("error accepting connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Counted before the next await, so an idle exit never drops an
        // accepted connection.
        activity
            .open
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let counted = Counted(Arc::clone(&activity));
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            let _counted = counted;
            if let Err(e) = handle_connection(stream, daemon, force, stdio_server).await {
                eprintln!("error processing connection: {e}");
            }
        });
    }
}

/// Decides trust from the peer credentials (`authPeer`). Names come from
/// NSS (`getent`, [`peer::identity`]), off the async threads.
async fn authorize(daemon: &Daemon, stream: &UnixStream) -> Result<bool, BoxError> {
    let cred = peer::peer_cred(stream)?;
    let groups = peer::listed_groups(&daemon.settings);
    let id = tokio::task::spawn_blocking(move || peer::identity(&cred, &groups)).await?;
    let user = id.user.clone().unwrap_or_else(|| "<unknown>".into());
    let pid = cred
        .pid
        .map_or_else(|| "<unknown>".to_owned(), |p| p.to_string());
    match daemon.settings.authorize(&id) {
        Ok(t) => {
            let trusted = t == Trust::Trusted;
            eprintln!(
                "accepted connection from pid {pid}, user {user}{}",
                if trusted { " (trusted)" } else { "" }
            );
            Ok(trusted)
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    daemon: Arc<Daemon>,
    force: Option<bool>,
    stdio_server: bool,
) -> Result<(), BoxError> {
    let trusted = match force {
        Some(t) => t,
        None => authorize(&daemon, &stream).await?,
    };
    // A shared `--stdio` server's session first says which settings it
    // has of its own (concern 151).
    let base = if stdio_server {
        let opts = tokio::time::timeout(Duration::from_secs(30), read_session_options(&mut stream))
            .await
            .map_err(|_| "timed out reading the session's options")??;
        Some(session_base(&daemon.settings, &opts))
    } else {
        None
    };
    let hangup = {
        use std::os::fd::AsFd as _;
        ekabuild_wire::daemon::HangupWatch::new(stream.as_fd())
    };
    let (r, w) = stream.into_split();
    serve_session(r, w, daemon, trusted, None, hangup, base).await
}

/// One session (`processConnection`); also each peer stream
/// ([`crate::mesh`]), with its [`PeerSession`]: a peer is never trusted
/// (`docs/m6-design.md` §8.2), whatever `trusted` says.
pub(crate) async fn serve<R, W>(
    r: R,
    w: W,
    daemon: Arc<Daemon>,
    trusted: bool,
    peer: Option<Arc<PeerSession>>,
) -> Result<(), BoxError>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    serve_watched(r, w, daemon, trusted, peer, None).await
}

/// [`serve`], cancelling an operation (and ending the session) when
/// `hangup` sees the client hang up (upstream's `MonitorFdHup`); without
/// one, only builds are cancelled, on end of file (concern 238).
pub(crate) async fn serve_watched<R, W>(
    r: R,
    w: W,
    daemon: Arc<Daemon>,
    trusted: bool,
    peer: Option<Arc<PeerSession>>,
    hangup: Option<ekabuild_wire::daemon::HangupWatch>,
) -> Result<(), BoxError>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    serve_session(r, w, daemon, trusted, peer, hangup, None).await
}

/// [`serve_watched`], the session's settings starting from `base` when
/// given ([`Session::with_base`]).
async fn serve_session<R, W>(
    r: R,
    w: W,
    daemon: Arc<Daemon>,
    trusted: bool,
    peer: Option<Arc<PeerSession>>,
    hangup: Option<ekabuild_wire::daemon::HangupWatch>,
    base: Option<ekabuild_config::DaemonSettings>,
) -> Result<(), BoxError>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let mut config = ServerConfig::new(trusted && peer.is_none());
    config.store_dir = daemon.store_dir().clone();
    config.daemon_nix_version = NIX_VERSION.to_owned();
    // ekabuild's private CAS operations for ekabuildd orchestrators
    // (`docs/m5-design.md` §2.4); C++ clients never offer the feature.
    config.version = config.version.clone().with_features([
        crate::cas_ops::FEATURE_EKABUILD_CAS,
        // Streamed, resumable transfers (`docs/m6-design.md` §6).
        crate::cas_ops::FEATURE_EKABUILD_CAS_STREAM,
        // Durable commit acks in `CasPushStream` (concern 167 (b)).
        ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM_ACK,
        // On-demand byte deltas between peers (§7, M6c).
        crate::cas_ops::FEATURE_EKABUILD_CAS_DELTA,
        // `PeerHello`, `Ping`, `InventoryWatch` (§2.3): for iroh peers,
        // and ekabuildd orchestrators over ssh.
        crate::cas_ops::FEATURE_EKABUILD_PEER,
    ]);
    // Determinate Nix's negotiated features (Decision 42 (i)), advertised
    // only to a client that offers them (concern 450): a stock client reads
    // the daemon's feature set without them.
    let mut det = vec![
        ekabuild_wire::version::FEATURE_QUERY_ACTIVE_BUILDS,
        ekabuild_wire::version::FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE,
        ekabuild_wire::version::FEATURE_OPEN_TELEMETRY,
        ekabuild_wire::version::FEATURE_NAMED_ACTIVITIES,
        ekabuild_wire::version::FEATURE_STRINGLY_RESULTS,
    ];
    // Provenance, only with `experimental-features = provenance`, as
    // Determinate's daemon (`det:src/libstore/daemon.cc:1297`).
    if crate::provenance::enabled(&daemon) {
        det.push(ekabuild_wire::version::FEATURE_PROVENANCE);
    }
    config.version = config.version.clone().with_features(det.iter().copied());
    config
        .on_request
        .extend(det.iter().map(|f| (*f).to_owned()));
    // Single-round-trip sync (`research/cas/single-round-trip-sync.md`).
    if ekabuild_peer::remote::sync_offered() {
        config.version = config
            .version
            .clone()
            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_CAS_SYNC]);
    }
    // Slot reservations (`docs/m7-design.md` §5.2, M7d), only with
    // `peer-reservations = on`.
    if crate::reserve::enabled(&daemon) {
        config.version = config
            .version
            .clone()
            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_RESERVE]);
    }
    // Experimental tree uploads (`docs/m7-design.md` §7 item 5), only with
    // `experimental-features = ekabuild-trees`, and only to trusted
    // clients (Decision 42 (f), concern 212): an untrusted session never
    // negotiates the feature and uses `AddToStore`.
    if crate::trees::offered(&daemon, trusted && peer.is_none()) {
        config.version = config
            .version
            .clone()
            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_TREES]);
    }
    let conn = match ServerConnection::handshake(r, w, config).await {
        Ok(c) => c.with_hangup(hangup),
        // A client that connects and goes away (e.g. a socket probe).
        Err(ServeError::Wire(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let cas_peer = conn
        .version()
        .has_feature(crate::cas_ops::FEATURE_EKABUILD_CAS);
    let mut session = match peer {
        Some(p) => Session::for_peer(Arc::clone(&daemon), p),
        None => match base {
            Some(b) => Session::with_base(Arc::clone(&daemon), b),
            None => Session::new(Arc::clone(&daemon)),
        },
    };
    let res = serve_connection(conn, &mut session).await;
    if cas_peer {
        // An orchestrator's pins outlive its connection (§4.3).
        crate::cas_ops::hold_lease(&daemon, session.roots());
    }
    if let Some(p) = session.peer() {
        // Its pending pushes count until its temp roots go (§8.3).
        Arc::clone(p).end(crate::cas_ops::lease_duration(&daemon));
    }
    match res {
        Ok(()) => Ok(()),
        // Already reported to the client.
        Err(ServeError::Fatal(_) | ServeError::InputStream(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------------
// --stdio
// ---------------------------------------------------------------------------

/// What a `--stdio` session serves.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StdioStore {
    /// Forward to this daemon socket: `daemon`, `unix://PATH`, or `auto`
    /// with a live socket (upstream opens a `RemoteStore` and forwards to
    /// it).
    Forward(PathBuf),
    /// Serve the local store ourselves: `local`, `auto` without a daemon,
    /// or a store rooted elsewhere (`/root`, `local?root=/root`, upstream's
    /// "chroot store"), with the URI's query parameters.
    Local {
        root: Option<PathBuf>,
        params: std::collections::BTreeMap<String, String>,
    },
}

/// `%XX` decoding of a URI query component.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a store URI for `--stdio` (upstream `StoreReference::parse`, for
/// the store types a daemon serves).
fn parse_stdio_store(uri: &str) -> Result<StdioStore, String> {
    let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut params = std::collections::BTreeMap::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        params.insert(percent_decode(k), percent_decode(v));
    }
    let local = |root: Option<PathBuf>, mut params: std::collections::BTreeMap<String, String>| {
        // `?root=` wins over the path, and an empty one means no root
        // (`LocalFSStoreConfig(path, params)`, `nix:src/libstore/local-fs-store.cc`).
        let root = match params.remove("root") {
            Some(r) => Some(r).filter(|r| !r.is_empty()).map(PathBuf::from),
            None => root,
        };
        Ok(StdioStore::Local { root, params })
    };
    match base {
        "daemon" => Ok(StdioStore::Forward(PathBuf::new())),
        "local" | "" => local(None, params),
        _ if base.starts_with('/') || base.starts_with("./") || base.starts_with("../") => {
            local(Some(PathBuf::from(base)), params)
        }
        _ => match base.strip_prefix("unix://") {
            Some(p) => Ok(StdioStore::Forward(PathBuf::from(p))),
            None => match base.strip_prefix("local://") {
                Some(p) if !p.is_empty() => local(Some(PathBuf::from(p)), params),
                _ => Err(format!(
                    "ekabuildd --stdio does not support the store '{base}' yet"
                )),
            },
        },
    }
}

/// The store a `--stdio` session serves, as given.
fn stdio_uri(args: &Args, paths: &NixPaths) -> Result<String, BoxError> {
    Ok(crate::store_uri::served_store(args, paths)?.unwrap_or_else(|| "auto".to_owned()))
}

/// What the `--stdio` session should serve.
async fn stdio_target(args: &Args, paths: &NixPaths) -> Result<StdioStore, BoxError> {
    let uri = stdio_uri(args, paths)?;
    if uri.split('?').next() == Some("auto") {
        let s = &paths.daemon_socket;
        return Ok(if UnixStream::connect(s).await.is_ok() {
            StdioStore::Forward(s.clone())
        } else {
            StdioStore::Local {
                root: None,
                params: std::collections::BTreeMap::new(),
            }
        });
    }
    match parse_stdio_store(&uri)? {
        StdioStore::Forward(p) if p.as_os_str().is_empty() => {
            Ok(StdioStore::Forward(paths.daemon_socket.clone()))
        }
        other => Ok(other),
    }
}

/// Serve the local store rooted at `root` (if any): relocates `paths` and
/// creates the store's directories. Returns the URI's other parameters,
/// which are store settings (e.g. a remote builder's `system-features`).
fn relocate_local(
    paths: &mut NixPaths,
    root: Option<PathBuf>,
    mut params: std::collections::BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, BoxError> {
    if let Some(root) = root {
        let root = std::path::absolute(&root)?;
        paths.relocate(&root, &params)?;
        for k in ["state", "log", "real", "store"] {
            params.remove(k);
        }
        // As upstream's `LocalStore` constructor.
        for d in [
            paths.real_store_dir.clone().unwrap_or_default(),
            paths.state_dir.clone(),
            paths.log_dir.join("drvs"),
        ] {
            std::fs::create_dir_all(&d).map_err(|e| format!("creating '{}': {e}", d.display()))?;
        }
    }
    Ok(params.into_iter().collect())
}

async fn run_stdio(args: &Args, mut paths: NixPaths) -> Result<(), BoxError> {
    // `--process-ops` without `--force-untrusted` gives the same
    // observable trust as forwarding; see docs/concerns.md.
    let untrusted = args.force_trust == Some(false);
    let store_settings = match stdio_target(args, &paths).await? {
        StdioStore::Forward(socket) => {
            let sock = UnixStream::connect(&socket)
                .await
                .map_err(|e| format!("cannot connect to daemon at '{}': {e}", socket.display()))?;
            return forward_stdio(sock, untrusted).await;
        }
        StdioStore::Local {
            root: Some(root),
            params,
        } => {
            // Concurrent sessions on one relocated store share one
            // daemon (concern 87), as upstream's processes share the
            // SQLite store; each session brings its own session-scoped
            // settings (concern 151).
            let root = std::path::absolute(&root)?;
            let split = split_stdio_options(&args.options, &params)?;
            relocate_local(&mut paths, Some(root.clone()), params)?;
            let server_uri = local_store_uri(&root, &split.server_params);
            let mut sock = shared_server(args, &paths, &server_uri, &split.server_options).await?;
            sock.write_all(&encode_session_options(&split.session))
                .await?;
            return forward_stdio(sock, untrusted).await;
        }
        StdioStore::Local { root: None, params } => relocate_local(&mut paths, None, params)?,
    };
    let daemon = open_daemon_async_with(args, paths, None, None, store_settings).await?;
    // Nobody to authenticate on a pipe: trusted unless forced
    // (`processStdioConnection(store, forceTrustClientOpt.value_or(Trusted))`).
    let trusted = args.force_trust.unwrap_or(true);
    // Upstream's `MonitorFdHup` watches standard input: a pipe hangs up
    // once its writer is gone.
    let hangup = {
        use std::os::fd::AsFd as _;
        ekabuild_wire::daemon::HangupWatch::new(std::io::stdin().as_fd())
    };
    let res = serve_watched(
        tokio::io::stdin(),
        tokio::io::stdout(),
        Arc::clone(&daemon),
        trusted,
        None,
        hangup,
    )
    .await;
    // The session's reply is out; finish the compaction it asked for.
    stop_compactor(&daemon, false).await;
    res
}

async fn read_u64(r: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    r.read_u64_le().await
}

async fn read_string(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let n = read_u64(r).await?;
    if n > 1 << 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "string too long",
        ));
    }
    let len = usize::try_from(n).map_err(io::Error::other)?;
    let padded = len.div_ceil(8) * 8;
    let mut buf = vec![0u8; padded];
    r.read_exact(&mut buf).await?;
    buf.truncate(len);
    Ok(buf)
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s);
    out.resize(out.len().div_ceil(8) * 8, 0);
}

/// The shared server of `--stdio` sessions on this relocated store
/// (`paths` relocated), started if none runs: a connection to it.
///
/// Upstream opens a chroot store in each `nix-daemon --stdio` process, and
/// SQLite lets them share it. ekabuildd's store is opened by one process
/// at a time, so the first session spawns `ekabuildd --stdio-server` on a
/// private socket in the store's ekabuild state dir and every session
/// forwards to it, as `--stdio` does to a daemon socket. The server
/// exits when it has had no session for a few seconds.
///
/// One server serves each root, `--coexistence`, `--config-profile` and
/// set of *daemon-wide* settings (`uri` and `options`, see
/// [`split_stdio_options`]); sessions that differ only in session-scoped
/// settings share it and run concurrently, each with its own settings
/// (concern 151).
async fn shared_server(
    args: &Args,
    paths: &NixPaths,
    uri: &str,
    options: &[(String, String)],
) -> Result<UnixStream, BoxError> {
    let uri = uri.to_owned();
    let key = {
        let mut h = blake3::Hasher::new();
        // `v2`: sessions send their options first (concern 151).
        h.update(b"v2\0");
        h.update(uri.as_bytes());
        h.update(
            format!(
                "\0{:?}\0{:?}\0{:?}",
                args.coexistence, args.config_profile, options
            )
            .as_bytes(),
        );
        h.finalize().to_hex()[..16].to_owned()
    };
    let dir = paths.ekabuild_state_dir.clone();
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    let socket = dir.join(format!("stdio-{key}.sock"));
    let connect = |socket: &Path| -> io::Result<UnixStream> {
        let s = via_short_path(socket, |p| std::os::unix::net::UnixStream::connect(p))?;
        s.set_nonblocking(true)?;
        UnixStream::from_std(s)
    };
    if let Ok(s) = connect(&socket) {
        return Ok(s);
    }
    // One session starts the server; the others wait for it.
    let lock_path = dir.join(format!("stdio-{key}.lock"));
    let _lock = tokio::task::spawn_blocking(move || -> io::Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(f)
    })
    .await??;
    if let Ok(s) = connect(&socket) {
        return Ok(s);
    }
    let log_path = dir.join("stdio-server.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("opening '{}': {e}", log_path.display()))?;
    let exe = std::env::current_exe()?;
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.arg("--stdio-server")
        .args(["--store", &uri])
        .arg("--socket-path")
        .arg(&socket)
        .arg("--coexistence")
        .arg(match args.coexistence {
            CoexistenceArg::Auto => "auto",
            CoexistenceArg::Guest => "guest",
            CoexistenceArg::Owner => "owner",
            CoexistenceArg::Isolated => "isolated",
        })
        .arg("--config-profile")
        .arg(match args.config_profile {
            ekabuild_config::LoadProfile::Upstream => "upstream",
            ekabuild_config::LoadProfile::System => "system",
        });
    for (k, v) in options {
        cmd.args(["--option", k, v]);
    }
    // Detached from the session: its own process group, no stdio of
    // ours (an ssh session waits for those to close).
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log)
        .process_group(0)
        .kill_on_drop(false);
    for v in [
        "LISTEN_FDS",
        "LISTEN_PID",
        "LISTEN_FDNAMES",
        "NOTIFY_SOCKET",
    ] {
        cmd.env_remove(v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("starting '{}': {e}", exe.display()))?;
    let started = std::time::Instant::now();
    // Polled from 1 ms, doubling to 20 ms: the server is usually up within
    // tens of ms, and a fixed 20 ms step added up to that much to every
    // `--stdio` session that starts one (concern 200).
    let mut step = Duration::from_millis(1);
    loop {
        if let Ok(s) = connect(&socket) {
            return Ok(s);
        }
        if let Some(status) = child.try_wait()? {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let tail: Vec<&str> = tail.lines().rev().take(5).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            return Err(format!(
                "the store server for '{uri}' exited ({status}): {}",
                tail.join("\n")
            )
            .into());
        }
        if started.elapsed() > Duration::from_secs(330) {
            return Err(format!("timed out starting the store server for '{uri}'").into());
        }
        tokio::time::sleep(step).await;
        step = (step * 2).min(Duration::from_millis(20));
    }
}

/// Settings a `--stdio` session on a shared relocated-store server may
/// have of its own (concern 151): those ekabuildd reads per session or per
/// build request (`Session::settings`, `build_ops::job_settings`), as a
/// trusted client's `SetOptions` overrides would set them. Every other
/// setting is daemon-wide (read when the server starts: `system-features`,
/// `max-jobs`, `cores`, `system`, `extra-platforms`, cgroups, the
/// substituter pool's transfer settings, `experimental-features`, …), so
/// sessions that differ in one still get separate servers, which take
/// turns on the store (Decision 22: one scheduler and pool per store).
const SESSION_SCOPED_SETTINGS: &[&str] = &[
    "allow-new-privileges",
    "allowed-impure-host-deps",
    "build-dir",
    "builders",
    "diff-hook",
    "fallback",
    "filter-syscalls",
    "hashed-mirrors",
    "impure-env",
    "keep-derivations",
    "keep-failed",
    "keep-going",
    "keep-outputs",
    "max-silent-time",
    "post-build-hook",
    "pre-build-hook",
    "require-sigs",
    "run-diff-hook",
    "sandbox",
    "sandbox-build-dir",
    "sandbox-dev-shm-size",
    "sandbox-fallback",
    "sandbox-paths",
    "secret-key-files",
    "substitute",
    "substituters",
    "timeout",
    "trusted-public-keys",
    "trusted-substituters",
];

/// Whether `name` (any alias, `extra-` form) is in
/// [`SESSION_SCOPED_SETTINGS`].
fn session_scoped(name: &str) -> bool {
    ekabuild_config::settings::resolve(name)
        .is_some_and(|(info, _)| SESSION_SCOPED_SETTINGS.contains(&info.name))
}

/// A relocated `--stdio` session's settings, split.
#[derive(Debug, Default, PartialEq, Eq)]
struct StdioOptions {
    /// Daemon-wide `--option`s: the server's command line.
    server_options: Vec<(String, String)>,
    /// Daemon-wide store URI parameters: the server's `--store`.
    server_params: std::collections::BTreeMap<String, String>,
    /// The session's own settings, `--option`s then URI parameters (the
    /// precedence of [`open_daemon`]).
    session: Vec<(String, String)>,
}

/// Splits `--option`s and store URI parameters into daemon-wide and
/// session-scoped ones; a session-scoped value that does not parse fails
/// here, as it fails `nix-daemon --stdio` at startup.
fn split_stdio_options(
    options: &[(String, String)],
    params: &std::collections::BTreeMap<String, String>,
) -> Result<StdioOptions, BoxError> {
    let mut out = StdioOptions::default();
    let mut check = ekabuild_config::DaemonSettings::default();
    for (k, v) in options {
        if session_scoped(k) {
            check.set(k, v).map_err(|e| format!("setting '{k}': {e}"))?;
            out.session.push((k.clone(), v.clone()));
        } else {
            out.server_options.push((k.clone(), v.clone()));
        }
    }
    for (k, v) in params {
        if session_scoped(k) {
            check
                .set(k, v)
                .map_err(|e| format!("store setting '{k}': {e}"))?;
            out.session.push((k.clone(), v.clone()));
        } else {
            out.server_params.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}

/// `root?k=v&…`, percent-encoded as [`parse_stdio_store`] decodes it.
fn local_store_uri(root: &Path, params: &std::collections::BTreeMap<String, String>) -> String {
    fn enc(s: &str) -> String {
        let mut o = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
                o.push(char::from(b));
            } else {
                o.push_str(&format!("%{b:02X}"));
            }
        }
        o
    }
    let mut uri = root.to_string_lossy().into_owned();
    for (i, (k, v)) in params.iter().enumerate() {
        uri.push(if i == 0 { '?' } else { '&' });
        uri.push_str(&enc(k));
        uri.push('=');
        uri.push_str(&enc(v));
    }
    uri
}

/// Starts every connection to a shared `--stdio` server (before the worker
/// protocol): `"ekstdio1"`, then the session's settings as a count and
/// name/value strings (worker-protocol framing).
const SESSION_OPTIONS_MAGIC: u64 = u64::from_le_bytes(*b"ekstdio1");

fn encode_session_options(opts: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SESSION_OPTIONS_MAGIC.to_le_bytes());
    out.extend_from_slice(&(opts.len() as u64).to_le_bytes());
    for (k, v) in opts {
        put_string(&mut out, k.as_bytes());
        put_string(&mut out, v.as_bytes());
    }
    out
}

async fn read_session_options(
    r: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<(String, String)>, BoxError> {
    if read_u64(r).await? != SESSION_OPTIONS_MAGIC {
        return Err("not a --stdio session (no options preamble)".into());
    }
    let n = read_u64(r).await?;
    if n > 4096 {
        return Err("too many session options".into());
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let k = String::from_utf8(read_string(r).await?)?;
        let v = String::from_utf8(read_string(r).await?)?;
        out.push((k, v));
    }
    Ok(out)
}

/// The server's settings with a session's own applied over them.
fn session_base(
    daemon: &ekabuild_config::DaemonSettings,
    opts: &[(String, String)],
) -> ekabuild_config::DaemonSettings {
    let mut s = daemon.clone();
    for (k, v) in opts {
        // Checked by the session before it connected.
        if let Err(e) = s.set(k, v) {
            eprintln!("warning: session setting '{k}': {e}");
        }
    }
    s
}

/// `forwardStdioConnection`: ferries bytes between stdio and the daemon
/// socket until standard input closes. With `untrusted`, the client's
/// feature list (≥ 1.38) gains [`FEATURE_EKABUILD_FORCE_UNTRUSTED`] so the
/// daemon distrusts the session, in place of upstream's in-process proxy.
async fn forward_stdio(sock: UnixStream, untrusted: bool) -> Result<(), BoxError> {
    if !untrusted {
        // Nothing to rewrite: two plain threads copying with blocking
        // reads and writes. Every request and reply of a serial client
        // (an evaluation sends thousands) crosses this proxy; tokio's
        // stdin and stdout go through its blocking pool, a hand-off per
        // read and write.
        let sock = sock.into_std()?;
        sock.set_nonblocking(false)?;
        return tokio::task::spawn_blocking(move || forward_stdio_threads(sock)).await?;
    }
    let (mut from, mut to) = sock.into_split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    if untrusted {
        let magic = read_u64(&mut stdin).await?;
        let client_version = read_u64(&mut stdin).await?;
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&client_version.to_le_bytes());
        to.write_all(&out).await?;
        if magic != WORKER_MAGIC_1 {
            return Err("protocol mismatch".into());
        }
        let magic2 = read_u64(&mut from).await?;
        let daemon_version = read_u64(&mut from).await?;
        let mut back = Vec::new();
        back.extend_from_slice(&magic2.to_le_bytes());
        back.extend_from_slice(&daemon_version.to_le_bytes());
        stdout.write_all(&back).await?;
        stdout.flush().await?;
        if magic2 != WORKER_MAGIC_2 {
            return Err("protocol mismatch".into());
        }
        let negotiated = client_version.min(daemon_version);
        if negotiated < 0x126 {
            return Err(
                "--force-untrusted with a daemon store needs protocol 1.38 or newer".into(),
            );
        }
        let n = read_u64(&mut stdin).await?;
        if n > 1024 {
            return Err("too many protocol features".into());
        }
        let mut features = Vec::new();
        for _ in 0..n {
            features.push(read_string(&mut stdin).await?);
        }
        features.push(FEATURE_EKABUILD_FORCE_UNTRUSTED.as_bytes().to_vec());
        let mut out = Vec::new();
        out.extend_from_slice(&(features.len() as u64).to_le_bytes());
        for f in &features {
            put_string(&mut out, f);
        }
        to.write_all(&out).await?;
    }

    let down = async {
        let n = tokio::io::copy(&mut from, &mut stdout).await;
        let _ = stdout.flush().await;
        n
    };
    let up = tokio::io::copy(&mut stdin, &mut to);
    tokio::select! {
        r = up => { r?; }
        r = down => {
            r?;
            return Err("unexpected EOF from daemon socket".into());
        }
    }
    Ok(())
}

/// [`forward_stdio`]'s copy loop, on two threads: returns when standard
/// input closes (an error if the daemon side closes first).
fn forward_stdio_threads(sock: std::os::unix::net::UnixStream) -> Result<(), BoxError> {
    use std::io::Write as _;
    let mut down_sock = sock.try_clone()?;
    let (tx, rx) = std::sync::mpsc::channel::<Result<bool, std::io::Error>>();
    let tx_down = tx.clone();
    std::thread::Builder::new()
        .name("ekabuild-stdio-down".into())
        .spawn(move || {
            let mut out = std::io::stdout().lock();
            let r = copy_flushing(&mut down_sock, &mut out).map(|()| false);
            let _ = tx_down.send(r);
        })?;
    let mut up_sock = sock;
    std::thread::Builder::new()
        .name("ekabuild-stdio-up".into())
        .spawn(move || {
            let mut input = std::io::stdin().lock();
            let r = std::io::copy(&mut input, &mut up_sock)
                .and_then(|_| up_sock.flush())
                .map(|()| true);
            let _ = tx.send(r);
        })?;
    match rx.recv() {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err("unexpected EOF from daemon socket".into()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err("stdio forwarding threads stopped".into()),
    }
}

/// Copies `from` to `to` until EOF, flushing after every read (`to` may
/// buffer, as stdout does).
fn copy_flushing(
    from: &mut impl std::io::Read,
    to: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buf[..n])?;
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn stdio_store_uris() {
        let local = |root: Option<&str>, kv: &[(&str, &str)]| StdioStore::Local {
            root: root.map(PathBuf::from),
            params: kv
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        };
        assert_eq!(parse_stdio_store("local").unwrap(), local(None, &[]));
        assert_eq!(
            parse_stdio_store("/tmp/remote?system-features=foo%20bar baz").unwrap(),
            local(Some("/tmp/remote"), &[("system-features", "foo bar baz")])
        );
        assert_eq!(
            parse_stdio_store("local?root=/r&store=/s").unwrap(),
            local(Some("/r"), &[("store", "/s")])
        );
        // `?root=` wins over the path; an empty one is no root.
        assert_eq!(
            parse_stdio_store("/p?root=/r").unwrap(),
            local(Some("/r"), &[])
        );
        assert_eq!(parse_stdio_store("/p?root=").unwrap(), local(None, &[]));
        assert_eq!(
            parse_stdio_store("local:///r").unwrap(),
            local(Some("/r"), &[])
        );
        assert_eq!(
            parse_stdio_store("unix:///x/sock").unwrap(),
            StdioStore::Forward("/x/sock".into())
        );
        assert_eq!(
            parse_stdio_store("daemon").unwrap(),
            StdioStore::Forward(PathBuf::new())
        );
        assert!(parse_stdio_store("s3://bucket").is_err());
        assert_eq!(percent_decode("a%3Fb%2"), "a?b%2");
    }

    /// A stored fence fd (or any other non-socket fd) among the inherited
    /// ones no longer stops the daemon (concern 56).
    #[test]
    fn stdio_options_split_by_scope() {
        let opts = vec![
            ("max-jobs".to_owned(), "4".to_owned()),
            ("extra-substituters".to_owned(), "http://x".to_owned()),
            ("build-timeout".to_owned(), "7".to_owned()),
        ];
        let params: std::collections::BTreeMap<String, String> = [
            ("system-features", "kvm big"),
            ("require-sigs", "false"),
            ("read-only", "true"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let s = split_stdio_options(&opts, &params).unwrap();
        assert_eq!(s.server_options, vec![("max-jobs".into(), "4".into())]);
        assert_eq!(
            s.session,
            vec![
                ("extra-substituters".into(), "http://x".into()),
                ("build-timeout".into(), "7".into()),
                ("require-sigs".into(), "false".into()),
            ]
        );
        let uri = local_store_uri(Path::new("/r oot"), &s.server_params);
        assert_eq!(uri, "/r oot?read-only=true&system-features=kvm%20big");
        let StdioStore::Local { root, params } = parse_stdio_store(&uri).unwrap() else {
            panic!()
        };
        assert_eq!(root.as_deref(), Some(Path::new("/r oot")));
        assert_eq!(params, s.server_params);
        // A bad session-scoped value fails the session, as upstream's
        // process fails to start.
        assert!(
            split_stdio_options(
                &[("require-sigs".into(), "maybe".into())],
                &Default::default()
            )
            .is_err()
        );
        // The preamble round-trips.
        let enc = encode_session_options(&s.session);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let got = rt.block_on(read_session_options(&mut &enc[..])).unwrap();
        assert_eq!(got, s.session);
        let base = session_base(&ekabuild_config::DaemonSettings::default(), &got);
        assert!(!base.require_sigs);
        assert_eq!(base.timeout, 7);
    }

    #[test]
    fn activated_socket_inodes_match_proc_net_unix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let listeners = [(
            "nix-daemon".to_owned(),
            std::os::unix::net::UnixListener::bind(&path).unwrap(),
        )];
        let inodes = socket_inodes(&listeners);
        assert_eq!(inodes.len(), 1);
        // Num RefCount Protocol Flags Type St Inode Path: the listener's
        // inode is listed, as detection reads it.
        let table = std::fs::read_to_string("/proc/net/unix").unwrap();
        let listed: Vec<u64> = table
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().nth(6)?.parse().ok())
            .collect();
        assert!(
            listed.contains(&inodes[0]),
            "{inodes:?} not in /proc/net/unix"
        );
    }

    #[test]
    fn inherited_fds_are_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let sock = std::os::unix::net::UnixListener::bind(dir.path().join("s")).unwrap();
        let fence = tempfile::tempfile().unwrap();
        let other = tempfile::tempfile().unwrap();
        let fds = vec![
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(sock),
                name: "nix-daemon.socket".into(),
            },
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(fence),
                name: FENCE_FD_NAME.into(),
            },
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(other),
                name: "stale".into(),
            },
        ];
        let (listeners, fence, userns) = split_activation(fds);
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].0, "nix-daemon.socket");
        assert!(fence.is_some());
        assert!(userns.is_none());
    }
}

//! The `<state>/gc-socket/socket` roots server, upstream's half of the
//! temp-roots handshake for C++ store users that find `gc.lock` taken
//! (`nix:src/libstore/gc.cc`, `collectGarbage`).
//!
//! Protocol: the client sends `"<full store path>\n"` lines; the server
//! records the hash part as a temp root, waits if that path is being deleted
//! right now, then replies with the single byte `'1'`. Garbage lines are
//! logged (`received garbage instead of a root from client`) and still
//! acknowledged.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use ekabuild_core::StoreDir;
use parking_lot::Mutex;
use tracing::{debug, error};

use crate::error::GcError;
use crate::paths::maybe_parse_store_path;
use crate::registry::TempRootRegistry;
use crate::temproots::read_line;

type Conns = Arc<Mutex<HashMap<u64, (UnixStream, JoinHandle<()>)>>>;

/// A running roots server. Stop it with [`GcSocketServer::stop`] (also on
/// drop) before the GC epoch ends.
#[derive(Debug)]
pub struct GcSocketServer {
    path: PathBuf,
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    conns: Conns,
}

impl GcSocketServer {
    /// Bind `socket_path` (unlinking a stale one, creating its directory,
    /// mode 0666, backlog as upstream) and start accepting.
    pub fn start(
        socket_path: &Path,
        store_dir: StoreDir,
        registry: Arc<TempRootRegistry>,
    ) -> Result<Self, GcError> {
        if let Some(dir) = socket_path.parent() {
            fs::create_dir_all(dir).map_err(|e| GcError::io_path("creating directory", dir, e))?;
        }
        match fs::remove_file(socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(GcError::io_path("removing", socket_path, e)),
        }
        let listener = UnixListener::bind(socket_path)
            .map_err(|e| GcError::io_path("binding", socket_path, e))?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o666))
            .map_err(|e| GcError::io_path("changing permissions of", socket_path, e))?;

        let stop = Arc::new(AtomicBool::new(false));
        let conns: Conns = Arc::default();
        let accept_listener = listener
            .try_clone()
            .map_err(|e| GcError::io("cloning GC socket", e))?;
        let accept_thread = {
            let stop = stop.clone();
            let conns = conns.clone();
            std::thread::Builder::new()
                .name("gc-socket".into())
                .spawn(move || accept_loop(accept_listener, stop, conns, store_dir, registry))
                .map_err(|e| GcError::io("spawning GC socket thread", e))?
        };
        Ok(Self {
            path: socket_path.to_owned(),
            listener,
            stop,
            accept_thread: Some(accept_thread),
            conns,
        })
    }

    /// The socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop accepting, disconnect clients and join every thread. The socket
    /// file is left behind, as upstream does.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(t) = self.accept_thread.take() else {
            return;
        };
        debug!("GC roots server shutting down");
        self.stop.store(true, Ordering::SeqCst);
        // On Linux, shutting down a listening socket wakes a blocked accept().
        let _ = rustix::net::shutdown(&self.listener, rustix::net::Shutdown::Both);
        let _ = t.join();
        let conns: Vec<_> = self.conns.lock().drain().collect();
        // Shut down only the read half: a client whose root was just
        // accepted still gets its '1', then sees EOF.
        for (_, (stream, handle)) in conns {
            let _ = stream.shutdown(std::net::Shutdown::Read);
            let _ = handle.join();
        }
    }
}

impl Drop for GcSocketServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    conns: Conns,
    store_dir: StoreDir,
    registry: Arc<TempRootRegistry>,
) {
    let mut next_id = 0u64;
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let stream = match accepted {
            Ok((s, _)) => s,
            Err(e) => {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                debug!("GC roots server accept failed: {e}");
                break;
            }
        };
        debug!("GC roots server accepted new client");
        let Ok(handle_stream) = stream.try_clone() else {
            continue;
        };
        let id = next_id;
        next_id += 1;
        let store_dir = store_dir.clone();
        let registry = registry.clone();
        let mut conns_guard = conns.lock();
        // Reap finished clients so the map stays small during long GCs.
        conns_guard.retain(|_, (_, h)| !h.is_finished());
        let Ok(handle) = std::thread::Builder::new()
            .name("gc-socket-client".into())
            .spawn(move || serve_client(stream, &store_dir, &registry))
        else {
            continue;
        };
        conns_guard.insert(id, (handle_stream, handle));
    }
}

fn serve_client(stream: UnixStream, store_dir: &StoreDir, registry: &TempRootRegistry) {
    // SO_PEERCRED, for logs only (Determinate marks the PID as FIXME).
    let pid = rustix::net::sockopt::socket_peercred(&stream)
        .ok()
        .map(|c| c.pid.as_raw_nonzero().get());
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    loop {
        let line = match read_line(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                debug!("reading GC root from client: {e}");
                break;
            }
        };
        let parsed = std::str::from_utf8(&line)
            .ok()
            .and_then(|s| maybe_parse_store_path(store_dir, s));
        match parsed {
            Some(p) => {
                debug!(
                    "got new GC root '{}/{p}' from pid {pid:?}",
                    store_dir.as_str()
                );
                registry.add_gc_scoped(&p);
            }
            None => error!("received garbage instead of a root from client"),
        }
        if writer.write_all(b"1").is_err() {
            break;
        }
    }
}

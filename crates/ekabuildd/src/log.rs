//! Logging: the daemon's own log (stderr, `EKABUILD_LOG` filter) and the
//! capture of warnings and errors that libraries (the substituter, the
//! GC) emit through `tracing` while serving a client, so they reach that
//! client as upstream's `warn()`/`logError()` lines do.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ekabuild_subst::activity::{ActField, ActivityLog};
use ekabuild_wire::daemon::{
    ActivityId, ActivityType, Field as WireField, Logger, ResultType, Verbosity,
};
use tokio::sync::mpsc;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;

use crate::state::lock;

/// Messages captured for one client operation: buffered, or, while a
/// [`LiveForward`] runs, sent to the client as they happen (concern 39).
pub(crate) type Captured = Arc<Capture>;

/// See [`Captured`].
#[derive(Debug, Default)]
pub(crate) struct Capture {
    buf: Mutex<Vec<(Level, String)>>,
    live: Mutex<Option<mpsc::UnboundedSender<ClientEvent>>>,
    /// The last activity id handed out (ids are this capture's own; the
    /// forwarder maps them to the logger's).
    next_act: AtomicU64,
}

/// What reaches the client while an operation runs. Activity ids are the
/// capture's own (see [`Forwarder`]).
#[derive(Debug)]
pub(crate) enum ClientEvent {
    /// A warning or error.
    Message(Level, String),
    /// An activity starts (`parent` 0: none).
    Start {
        id: u64,
        level: u64,
        ty: u64,
        text: String,
        fields: Vec<ActField>,
        parent: u64,
    },
    /// A result of an activity.
    Result {
        id: u64,
        ty: u64,
        fields: Vec<ActField>,
    },
    /// An activity stops.
    Stop { id: u64 },
    /// A path's download starts: `actSubstitute` `subst` with the
    /// `actCopyPath` child `copy`.
    CopyStarted {
        subst: u64,
        copy: u64,
        path: String,
        cache: String,
        nar_size: u64,
        file_size: u64,
    },
    /// It ended; `ok`: the path was substituted.
    CopyDone {
        subst: u64,
        copy: u64,
        ok: bool,
        nar_size: u64,
        file_size: u64,
    },
}

/// What a [`Forwarder`] tells a build request about downloads, for
/// upstream's `Worker` counters (`actCopyPaths` progress and the
/// expected sizes of `actRealise`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyNote {
    Started {
        nar_size: u64,
        file_size: u64,
    },
    Done {
        ok: bool,
        nar_size: u64,
        file_size: u64,
    },
}

impl Capture {
    /// Sends `ev` live if a forwarder runs; `false` otherwise.
    fn send_live(&self, ev: ClientEvent) -> bool {
        lock(&self.live)
            .as_ref()
            .is_some_and(|tx| tx.send(ev).is_ok())
    }

    fn push(&self, level: Level, msg: String) {
        if let Err(ClientEvent::Message(level, msg)) =
            self.try_live(ClientEvent::Message(level, msg))
        {
            lock(&self.buf).push((level, msg));
        }
    }

    fn try_live(&self, ev: ClientEvent) -> Result<(), ClientEvent> {
        match &*lock(&self.live) {
            Some(tx) => tx.send(ev).map_err(|e| e.0),
            None => Err(ev),
        }
    }

    fn next_id(&self) -> u64 {
        self.next_act.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Reports a path's download to the client (if a forwarder runs):
    /// the handle reports progress and ends the activities when dropped.
    pub(crate) fn copy_started(
        self: &Arc<Self>,
        path: String,
        cache: String,
        nar_size: u64,
        file_size: u64,
    ) -> Option<Arc<dyn ekabuild_subst::CopyProgress>> {
        let (subst, copy) = (self.next_id(), self.next_id());
        self.send_live(ClientEvent::CopyStarted {
            subst,
            copy,
            path,
            cache,
            nar_size,
            file_size,
        })
        .then(|| -> Arc<dyn ekabuild_subst::CopyProgress> {
            Arc::new(CopyHandle {
                cap: Arc::clone(self),
                subst,
                copy,
                nar_size,
                file_size,
                ok: AtomicBool::new(false),
            })
        })
    }
}

/// A [`Capture`] as the substituter's [`ActivityLog`]
/// (`ekabuild_subst::activity::scope`).
pub(crate) struct ClientLog(pub(crate) Captured);

impl ActivityLog for ClientLog {
    fn start(&self, level: u64, ty: u64, text: String, fields: Vec<ActField>, parent: u64) -> u64 {
        let id = self.0.next_id();
        self.0.send_live(ClientEvent::Start {
            id,
            level,
            ty,
            text,
            fields,
            parent,
        });
        id
    }

    fn result(&self, id: u64, ty: u64, fields: Vec<ActField>) {
        self.0.send_live(ClientEvent::Result { id, ty, fields });
    }

    fn stop(&self, id: u64) {
        self.0.send_live(ClientEvent::Stop { id });
    }

    fn enter(&self) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(CaptureGuard::new(&self.0)))
    }
}

struct CopyHandle {
    cap: Captured,
    subst: u64,
    copy: u64,
    nar_size: u64,
    file_size: u64,
    ok: AtomicBool,
}

impl ekabuild_subst::CopyProgress for CopyHandle {
    fn progress(&self, done: u64, total: u64) {
        self.cap.send_live(ClientEvent::Result {
            id: self.copy,
            ty: ResultType::PROGRESS.0,
            fields: vec![done.into(), total.into(), 0.into(), 0.into()],
        });
    }

    fn activity(&self) -> u64 {
        self.copy
    }

    fn succeeded(&self) {
        self.ok.store(true, Ordering::Relaxed);
    }
}

impl Drop for CopyHandle {
    fn drop(&mut self) {
        self.cap.send_live(ClientEvent::CopyDone {
            subst: self.subst,
            copy: self.copy,
            ok: self.ok.load(Ordering::Relaxed),
            nar_size: self.nar_size,
            file_size: self.file_size,
        });
    }
}

fn wire_fields(fields: Vec<ActField>) -> Vec<WireField> {
    fields
        .into_iter()
        .map(|f| match f {
            ActField::Int(n) => WireField::Int(n),
            ActField::Str(s) => WireField::String(s),
        })
        .collect()
}

/// Sends a [`Capture`]'s events to the client's logger: warnings and
/// errors (`warn()`/`logError()` lines), the substituter's activities
/// (`actFileTransfer`, `actQueryPathInfo`, …), and each download as
/// upstream's `actSubstitute` activity (fields: the store path and the
/// cache URI) with an `actCopyPath` child (`copying path '<path>' from
/// '<cache>'`; fields: path, cache, `local`) carrying `resProgress`
/// results (`nix:src/libstore/build/store-object-substitution-goal.cc`,
/// `tryToRun`; `copyStorePath` in `nix:src/libstore/store-api.cc`).
pub(crate) struct Forwarder {
    logger: Logger,
    /// The logger's id of each running activity, by the capture's id.
    ids: BTreeMap<u64, ActivityId>,
}

impl Forwarder {
    pub(crate) fn new(logger: &Logger) -> Self {
        Self {
            logger: logger.clone(),
            ids: BTreeMap::new(),
        }
    }

    async fn start(
        &mut self,
        id: u64,
        level: u64,
        ty: ActivityType,
        text: &str,
        fields: Vec<WireField>,
        parent: u64,
    ) {
        let parent = self.ids.get(&parent).copied().unwrap_or(0);
        let aid = self
            .logger
            .start_activity(Verbosity::from_u64_clamped(level), ty, text, fields, parent)
            .await;
        self.ids.insert(id, aid);
    }

    async fn stop(&mut self, id: u64) {
        if let Some(aid) = self.ids.remove(&id) {
            self.logger.stop_activity(aid).await;
        }
    }

    /// Sends one event; returns what a build request counts.
    pub(crate) async fn handle(&mut self, ev: ClientEvent) -> Option<CopyNote> {
        match ev {
            ClientEvent::Message(level, msg) => send_message(&self.logger, level, &msg).await,
            ClientEvent::Start {
                id,
                level,
                ty,
                text,
                fields,
                parent,
            } => {
                self.start(
                    id,
                    level,
                    ActivityType(ty),
                    &text,
                    wire_fields(fields),
                    parent,
                )
                .await;
            }
            ClientEvent::Result { id, ty, fields } => {
                if let Some(aid) = self.ids.get(&id) {
                    self.logger
                        .result(*aid, ResultType(ty), wire_fields(fields))
                        .await;
                }
            }
            ClientEvent::Stop { id } => self.stop(id).await,
            ClientEvent::CopyStarted {
                subst,
                copy,
                path,
                cache,
                nar_size,
                file_size,
            } => {
                self.start(
                    subst,
                    Verbosity::Error as u64,
                    ActivityType::SUBSTITUTE,
                    "",
                    vec![
                        WireField::String(path.clone()),
                        WireField::String(cache.clone()),
                    ],
                    0,
                )
                .await;
                self.start(
                    copy,
                    Verbosity::Info as u64,
                    ActivityType::COPY_PATH,
                    &format!("copying path '{path}' from '{cache}'"),
                    vec![
                        WireField::String(path),
                        WireField::String(cache),
                        WireField::String("local".to_owned()),
                    ],
                    subst,
                )
                .await;
                return Some(CopyNote::Started {
                    nar_size,
                    file_size,
                });
            }
            ClientEvent::CopyDone {
                subst,
                copy,
                ok,
                nar_size,
                file_size,
            } => {
                self.stop(copy).await;
                self.stop(subst).await;
                return Some(CopyNote::Done {
                    ok,
                    nar_size,
                    file_size,
                });
            }
        }
        None
    }

    /// Stops what is still running, newest first.
    pub(crate) async fn finish(mut self) {
        while let Some((_, aid)) = self.ids.pop_last() {
            self.logger.stop_activity(aid).await;
        }
    }
}

/// Connects a [`Capture`] to a client while an operation runs: its events
/// go to the returned receiver instead of being buffered. Undone by
/// [`Tap::detach`].
pub(crate) struct Tap {
    cap: Captured,
}

impl Tap {
    pub(crate) fn attach(cap: &Captured) -> (Self, mpsc::UnboundedReceiver<ClientEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        *lock(&cap.live) = Some(tx);
        (
            Self {
                cap: Arc::clone(cap),
            },
            rx,
        )
    }

    /// Later messages are buffered again (see [`drain`]); the receiver
    /// ends after the events sent so far.
    pub(crate) fn detach(self) {
        lock(&self.cap.live).take();
    }
}

/// Forwards a [`Capture`]'s events to the client while an operation runs
/// (a [`Forwarder`] on its own task). [`LiveForward::finish`] stops it,
/// ends open activities and sends what was buffered meanwhile.
pub(crate) struct LiveForward {
    tap: Tap,
    task: tokio::task::JoinHandle<()>,
}

impl LiveForward {
    pub(crate) fn start(cap: &Captured, logger: &Logger) -> Self {
        let (tap, mut rx) = Tap::attach(cap);
        let mut fwd = Forwarder::new(logger);
        let task = tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                fwd.handle(ev).await;
            }
            fwd.finish().await;
        });
        Self { tap, task }
    }

    /// Stops forwarding; returns once everything sent live reached the
    /// logger. Messages captured later are buffered again (see
    /// [`drain`]).
    pub(crate) async fn finish(self) {
        self.tap.detach();
        let _ = self.task.await;
    }
}

/// A captured message as upstream logs it: `logError` for errors, else
/// `warn()`.
pub(crate) async fn send_message(logger: &Logger, level: Level, msg: &str) {
    if level == Level::ERROR {
        logger.log_error_info(Verbosity::Error, msg).await;
    } else {
        logger.warn(msg).await;
    }
}

thread_local! {
    static CAPTURE: RefCell<Option<Captured>> = const { RefCell::new(None) };
}

/// Runs `f` with this thread's warnings and errors going (also) to `into`.
pub(crate) fn capture<T>(into: &Captured, f: impl FnOnce() -> T) -> T {
    let _guard = CaptureGuard::new(into);
    f()
}

/// This thread's warnings and errors go to a capture until dropped.
struct CaptureGuard {
    prev: Option<Captured>,
}

impl CaptureGuard {
    fn new(into: &Captured) -> Self {
        Self {
            prev: CAPTURE.with(|c| c.replace(Some(Arc::clone(into)))),
        }
    }
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        CAPTURE.with(|c| *c.borrow_mut() = prev);
    }
}

/// Takes the captured messages that were not sent live.
pub(crate) fn drain(c: &Captured) -> Vec<(Level, String)> {
    std::mem::take(&mut *lock(&c.buf))
}

struct Message<'a>(&'a mut String);

impl Visit for Message<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        }
    }
}

struct ClientLayer;

impl<S: Subscriber> Layer<S> for ClientLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let level = *event.metadata().level();
        // `Level` orders by verbosity: WARN and ERROR only.
        if level > Level::WARN {
            return;
        }
        CAPTURE.with(|c| {
            if let Some(into) = &*c.borrow() {
                let mut msg = String::new();
                event.record(&mut Message(&mut msg));
                into.push(level, msg);
            }
        });
    }
}

/// Installs the global subscriber.
pub(crate) fn init() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("EKABUILD_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    // `EKABUILD_LOG_UPTIME=1` prefixes each line with the time since
    // startup (profiling, with `EKABUILD_LOG=debug`).
    let uptime = std::env::var_os("EKABUILD_LOG_UPTIME").is_some_and(|v| v == "1");
    let fmt = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_target(false);
    let fmt: Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync> = if uptime {
        Box::new(fmt.with_timer(tracing_subscriber::fmt::time::uptime()))
    } else {
        Box::new(fmt.without_time())
    };
    let _ = tracing_subscriber::registry()
        .with(fmt.with_filter(filter))
        .with(ClientLayer)
        .try_init();
}

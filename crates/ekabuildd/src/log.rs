//! Logging: the daemon's own log (stderr, `EKABUILD_LOG` filter) and the
//! capture of warnings and errors that libraries (the substituter, the
//! GC) emit through `tracing` while serving a client, so they reach that
//! client as upstream's `warn()`/`logError()` lines do.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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
    next_copy: AtomicU64,
}

/// What reaches the client while an operation runs.
#[derive(Debug)]
pub(crate) enum ClientEvent {
    /// A warning or error.
    Message(Level, String),
    /// A path's download starts (`actSubstitute` + `actCopyPath`).
    CopyStarted {
        token: u64,
        path: String,
        cache: String,
    },
    /// Its NAR progress.
    CopyProgress { token: u64, done: u64, total: u64 },
    /// It ended.
    CopyDone { token: u64 },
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

    /// Reports a path's download to the client (if a forwarder runs):
    /// the handle reports progress and ends the activities when dropped.
    pub(crate) fn copy_started(
        self: &Arc<Self>,
        path: String,
        cache: String,
    ) -> Option<Arc<dyn ekabuild_subst::CopyProgress>> {
        let token = self.next_copy.fetch_add(1, Ordering::Relaxed);
        self.send_live(ClientEvent::CopyStarted { token, path, cache })
            .then(|| -> Arc<dyn ekabuild_subst::CopyProgress> {
                Arc::new(CopyHandle {
                    cap: Arc::clone(self),
                    token,
                })
            })
    }
}

struct CopyHandle {
    cap: Captured,
    token: u64,
}

impl ekabuild_subst::CopyProgress for CopyHandle {
    fn progress(&self, done: u64, total: u64) {
        self.cap.send_live(ClientEvent::CopyProgress {
            token: self.token,
            done,
            total,
        });
    }
}

impl Drop for CopyHandle {
    fn drop(&mut self) {
        self.cap
            .send_live(ClientEvent::CopyDone { token: self.token });
    }
}

/// Forwards a [`Capture`]'s events to the client while an operation runs:
/// warnings and errors as they happen (`warn()`/`logError()` lines), and
/// each download as upstream's `actSubstitute` activity (fields: the
/// store path and the cache URI) with an `actCopyPath` child (`copying
/// path '<path>' from '<cache>'`; fields: path, cache, `local`) carrying
/// `resProgress` results (`nix:src/libstore/store-api.cc`,
/// `copyStorePath`). [`LiveForward::finish`] stops it, ends open
/// activities and sends what was buffered meanwhile.
pub(crate) struct LiveForward {
    cap: Captured,
    task: tokio::task::JoinHandle<()>,
}

impl LiveForward {
    pub(crate) fn start(cap: &Captured, logger: &Logger) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel();
        *lock(&cap.live) = Some(tx);
        let logger = logger.clone();
        let task = tokio::spawn(async move {
            let mut acts: HashMap<u64, (ActivityId, ActivityId)> = HashMap::new();
            while let Some(ev) = rx.recv().await {
                match ev {
                    ClientEvent::Message(level, msg) => send_message(&logger, level, &msg).await,
                    ClientEvent::CopyStarted { token, path, cache } => {
                        let subst = logger
                            .start_activity(
                                Verbosity::Error,
                                ActivityType::SUBSTITUTE,
                                "",
                                vec![
                                    WireField::String(path.clone()),
                                    WireField::String(cache.clone()),
                                ],
                                0,
                            )
                            .await;
                        let copy = logger
                            .start_activity(
                                Verbosity::Info,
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
                        acts.insert(token, (subst, copy));
                    }
                    ClientEvent::CopyProgress { token, done, total } => {
                        if let Some((_, copy)) = acts.get(&token) {
                            logger
                                .result(
                                    *copy,
                                    ResultType::PROGRESS,
                                    vec![
                                        WireField::Int(done),
                                        WireField::Int(total),
                                        WireField::Int(0),
                                        WireField::Int(0),
                                    ],
                                )
                                .await;
                        }
                    }
                    ClientEvent::CopyDone { token } => {
                        if let Some((subst, copy)) = acts.remove(&token) {
                            logger.stop_activity(copy).await;
                            logger.stop_activity(subst).await;
                        }
                    }
                }
            }
            for (subst, copy) in acts.into_values() {
                logger.stop_activity(copy).await;
                logger.stop_activity(subst).await;
            }
        });
        Self {
            cap: Arc::clone(cap),
            task,
        }
    }

    /// Stops forwarding; returns once everything sent live reached the
    /// logger. Messages captured later are buffered again (see
    /// [`drain`]).
    pub(crate) async fn finish(self) {
        lock(&self.cap.live).take();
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
    let prev = CAPTURE.with(|c| c.replace(Some(Arc::clone(into))));
    let r = f();
    CAPTURE.with(|c| *c.borrow_mut() = prev);
    r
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

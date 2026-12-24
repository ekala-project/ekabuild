//! Logging: the daemon's own log (stderr, `EKABUILD_LOG` filter) and the
//! capture of warnings and errors that libraries (the substituter, the
//! GC) emit through `tracing` while serving a client, so they reach that
//! client as upstream's `warn()`/`logError()` lines do.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;

use crate::state::lock;

/// Messages captured for one client operation.
pub(crate) type Captured = Arc<Mutex<Vec<(Level, String)>>>;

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

/// Takes the captured messages.
pub(crate) fn drain(c: &Captured) -> Vec<(Level, String)> {
    std::mem::take(&mut *lock(c))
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
                lock(into).push((level, msg));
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

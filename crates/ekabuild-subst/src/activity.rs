//! Client-visible activities of substitution: upstream's `Activity`
//! (`nix:src/libutil/include/nix/util/logging.hh`) as the daemon's client
//! sees them, e.g. `actFileTransfer` for every HTTP download
//! (`nix:src/libstore/filetransfer.cc`, `TransferItem::act`) and
//! `actQueryPathInfo` for every narinfo lookup that misses the narinfo
//! caches (`BinaryCacheStore::queryPathInfoUncached`,
//! `nix:src/libstore/binary-cache-store.cc`).
//!
//! The caller (the daemon) runs a substitution future inside [`scope`]
//! with its [`ActivityLog`]; code in that future (the same task, not tasks
//! it spawns) starts activities with [`Activity::start`]. Upstream's
//! current activity (`PushActivity`, the default parent) is
//! [`with_parent`]. Without a scope nothing is reported.

use std::future::Future;
use std::sync::Arc;

/// `actUnknown`.
pub const ACT_UNKNOWN: u64 = 0;
/// `actCopyPath`.
pub const ACT_COPY_PATH: u64 = 100;
/// `actFileTransfer`.
pub const ACT_FILE_TRANSFER: u64 = 101;
/// `actQueryPathInfo`.
pub const ACT_QUERY_PATH_INFO: u64 = 109;
/// `resProgress`.
pub const RES_PROGRESS: u64 = 105;
/// `lvlTalkative`.
pub const LVL_TALKATIVE: u64 = 4;
/// `lvlDebug`.
pub const LVL_DEBUG: u64 = 6;

/// A field of an activity or result (`Logger::Field`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActField {
    Int(u64),
    Str(String),
}

impl From<u64> for ActField {
    fn from(v: u64) -> Self {
        Self::Int(v)
    }
}

impl From<String> for ActField {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}

impl From<&str> for ActField {
    fn from(v: &str) -> Self {
        Self::Str(v.to_owned())
    }
}

/// Where activities go (the client of the operation). Must not block.
pub trait ActivityLog: Send + Sync {
    /// Starts an activity; returns its id (not 0). `parent` 0: none.
    fn start(&self, level: u64, ty: u64, text: String, fields: Vec<ActField>, parent: u64) -> u64;
    /// A result of activity `id`.
    fn result(&self, id: u64, ty: u64, fields: Vec<ActField>);
    /// Stops activity `id`.
    fn stop(&self, id: u64);
    /// Makes diagnostics (`tracing` warnings and errors) of the current
    /// thread go to this log's client until the guard drops: for work the
    /// scope hands to another thread ([`on_thread`]).
    fn enter(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
}

#[derive(Clone)]
struct Current {
    log: Arc<dyn ActivityLog>,
    parent: u64,
}

tokio::task_local! {
    static CURRENT: Current;
}

/// Runs `fut` with the activities it starts going to `log`.
pub async fn scope<F: Future>(log: Arc<dyn ActivityLog>, fut: F) -> F::Output {
    CURRENT.scope(Current { log, parent: 0 }, fut).await
}

/// Runs `fut` with `parent` as the parent of the activities it starts
/// (upstream's `PushActivity`). `parent` 0 or no [`scope`]: unchanged.
pub async fn with_parent<F: Future>(parent: u64, fut: F) -> F::Output {
    match CURRENT.try_with(Current::clone) {
        Ok(mut c) if parent != 0 => {
            c.parent = parent;
            CURRENT.scope(c, fut).await
        }
        _ => fut.await,
    }
}

/// Wraps `f`, to run on another thread (`spawn_blocking`), so that it runs
/// in the current scope: its diagnostics reach the same client
/// ([`ActivityLog::enter`]) and its activities the same log.
pub fn on_thread<T, F: FnOnce() -> T + Send>(f: F) -> impl FnOnce() -> T + Send {
    let cur = CURRENT.try_with(Current::clone).ok();
    move || match cur {
        None => f(),
        Some(c) => {
            let _guard = c.log.enter();
            let _ = THREAD.with(|t| t.replace(Some(c)));
            let r = f();
            THREAD.with(|t| t.take());
            r
        }
    }
}

thread_local! {
    /// The scope of a thread running [`on_thread`] work.
    static THREAD: std::cell::RefCell<Option<Current>> = const { std::cell::RefCell::new(None) };
}

fn current() -> Option<Current> {
    CURRENT
        .try_with(Current::clone)
        .ok()
        .or_else(|| THREAD.with(|t| t.borrow().clone()))
}

/// A started activity, stopped on drop. Inert outside a [`scope`].
pub struct Activity {
    log: Option<Arc<dyn ActivityLog>>,
    id: u64,
}

impl std::fmt::Debug for Activity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Activity").field("id", &self.id).finish()
    }
}

impl Activity {
    /// Starts an activity under the current parent; `text` is only
    /// rendered inside a [`scope`].
    pub fn start(
        level: u64,
        ty: u64,
        text: impl FnOnce() -> String,
        fields: impl FnOnce() -> Vec<ActField>,
    ) -> Self {
        match current() {
            Some(c) => {
                let id = c.log.start(level, ty, text(), fields(), c.parent);
                Self {
                    log: Some(c.log),
                    id,
                }
            }
            None => Self { log: None, id: 0 },
        }
    }

    /// Its id (0 when inert), for [`with_parent`].
    pub fn id(&self) -> u64 {
        self.id
    }

    /// A `resProgress` result: `done` of `expected`.
    pub fn progress(&self, done: u64, expected: u64) {
        if let Some(log) = &self.log {
            log.result(
                self.id,
                RES_PROGRESS,
                vec![done.into(), expected.into(), 0.into(), 0.into()],
            );
        }
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        if let Some(log) = &self.log {
            log.stop(self.id);
        }
    }
}

/// An `actFileTransfer` for `url` (`downloading '<url>'`, field: the URL,
/// `lvlTalkative`) with `resProgress` results of the bytes received and
/// the expected size (`Content-Length`, 0 if unknown), at most every
/// 100 ms, and once complete (upstream's `progressCallback` and the final
/// `act().progress(dlSize, dlSize)`).
#[derive(Debug)]
pub struct TransferProgress {
    act: Activity,
    last: std::time::Instant,
    expected: u64,
}

impl TransferProgress {
    /// Starts the activity with `done` of `expected` bytes received
    /// (upstream starts it lazily, when the transfer starts).
    pub fn start(url: &str, done: u64, expected: u64) -> Self {
        let act = Activity::start(
            LVL_TALKATIVE,
            ACT_FILE_TRANSFER,
            || format!("downloading '{url}'"),
            || vec![url.into()],
        );
        act.progress(done, expected);
        Self {
            act,
            last: std::time::Instant::now(),
            expected,
        }
    }

    /// `done` bytes received so far.
    pub fn received(&mut self, done: u64) {
        if self.last.elapsed() >= std::time::Duration::from_millis(100) {
            self.last = std::time::Instant::now();
            self.act.progress(done, self.expected);
        }
    }

    /// The transfer completed with `size` bytes.
    pub fn complete(self, size: u64) {
        self.act.progress(size, size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Rec(Mutex<Vec<String>>, std::sync::atomic::AtomicU64);

    impl ActivityLog for Rec {
        fn start(&self, _: u64, ty: u64, text: String, _: Vec<ActField>, parent: u64) -> u64 {
            let id = self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            self.0
                .lock()
                .unwrap()
                .push(format!("start {id} {ty} {text} parent {parent}"));
            id
        }
        fn result(&self, id: u64, ty: u64, fields: Vec<ActField>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("result {id} {ty} {fields:?}"));
        }
        fn stop(&self, id: u64) {
            self.0.lock().unwrap().push(format!("stop {id}"));
        }
    }

    #[tokio::test]
    async fn scoped_activities_nest_and_stop() {
        let rec = Arc::new(Rec::default());
        // Outside a scope: inert.
        let a = Activity::start(0, ACT_UNKNOWN, || unreachable!(), Vec::new);
        assert_eq!(a.id(), 0);
        drop(a);
        scope(rec.clone(), async {
            let q = Activity::start(LVL_TALKATIVE, ACT_QUERY_PATH_INFO, || "q".into(), Vec::new);
            with_parent(q.id(), async {
                let t = TransferProgress::start("http://x/y", 0, 3);
                t.complete(3);
            })
            .await;
        })
        .await;
        assert_eq!(
            *rec.0.lock().unwrap(),
            [
                "start 1 109 q parent 0",
                "start 2 101 downloading 'http://x/y' parent 1",
                "result 2 105 [Int(0), Int(3), Int(0), Int(0)]",
                "result 2 105 [Int(3), Int(3), Int(0), Int(0)]",
                "stop 2",
                "stop 1",
            ]
        );
    }
}

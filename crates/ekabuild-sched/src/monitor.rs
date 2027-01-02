//! Running a job under the scheduler's policy: `max-silent-time`,
//! `timeout`, `max-build-log-size`, the `log-lines` tail, and forwarding
//! events to every interested request (`docs/m3-design.md` §3.3).
//!
//! Upstream enforces these in `readBuilderLog`/`readChild`
//! (`nix:src/libstore/build/derivation-building-goal.cc:180-275,375-398`):
//! the nearest of the two deadlines wins, a builder that never stops
//! writing still times out, and the build is killed. Here "killed" means
//! the [`Executor::run`](crate::Executor::run) future is dropped.

use std::collections::VecDeque;
use std::time::Duration;

use ekabuild_core::BuildTimings;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::executor::{BuildEvent, EventSink, Executor, RunOutcome};
use crate::graph::{NodeCx, Policy};
use crate::pool::Grant;
use crate::{BuildJob, Inner};

/// `BuildLog`'s tail: the last `n` complete lines. As upstream
/// (`nix:src/libstore/build/build-log.cc`), a `\r` resets the column unless
/// it ends a `\r\n`, and structured `@nix` lines are not part of the tail
/// (lines starting with `@nix {` are taken to be valid JSON here).
#[derive(Debug, Default)]
pub(crate) struct Tail {
    lines: VecDeque<String>,
    current: Vec<u8>,
    pos: usize,
    pending_cr: bool,
    /// Not log: the run's [`BuildEvent::MemoryPeak`], kept here because
    /// the tail is what a monitored run leaves behind.
    pub(crate) memory_peak: Option<u64>,
}

impl Tail {
    fn push(&mut self, data: &[u8], max: usize) {
        for &b in data {
            if self.pending_cr {
                self.pending_cr = false;
                if b != b'\n' {
                    self.pos = 0;
                }
            }
            match b {
                b'\n' => self.flush_line(max),
                b'\r' => self.pending_cr = true,
                _ => {
                    if self.pos >= self.current.len() {
                        self.current.resize(self.pos + 1, 0);
                    }
                    self.current[self.pos] = b;
                    self.pos += 1;
                }
            }
        }
    }

    fn flush_line(&mut self, max: usize) {
        self.current.truncate(self.pos);
        self.pos = 0;
        let line = std::mem::take(&mut self.current);
        if line.starts_with(b"@nix {") {
            return;
        }
        self.lines
            .push_back(String::from_utf8_lossy(&line).into_owned());
        while self.lines.len() > max {
            self.lines.pop_front();
        }
    }

    /// The tail, with an unterminated last line (as upstream's `flush`).
    pub(crate) fn lines(mut self, max: usize) -> Vec<String> {
        if !self.current.is_empty() {
            self.flush_line(max);
        }
        while self.lines.len() > max {
            self.lines.pop_front();
        }
        self.lines.into()
    }
}

/// How a monitored run ended.
#[derive(Debug)]
pub(crate) enum Monitored {
    Done(RunOutcome),
    /// Killed by `max-silent-time` or `timeout`: the limit in seconds.
    TimedOut(u64, BuildTimings),
    /// Killed for writing more than this many bytes.
    LogLimit(u64, BuildTimings),
}

fn deadline(p: &Policy, started: Instant, last_output: Instant) -> Option<(Instant, u64)> {
    let at = |limit: u64, from: Instant| {
        (limit != 0).then(|| (from + Duration::from_secs(limit), limit))
    };
    match (
        at(p.max_silent_time, last_output),
        at(p.build_timeout, started),
    ) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Run `job` on `executor` and watch it.
pub(crate) async fn run(
    inner: &Inner,
    executor: &dyn Executor,
    cx: &NodeCx,
    policy: &mut watch::Receiver<Policy>,
    job: BuildJob,
    grant: Grant,
    tail: &mut Tail,
) -> Monitored {
    supervise(inner, executor, Some(cx), policy, job, grant, tail).await
}

/// A speculative second run (M7e, concern 232 (b)): watched exactly as
/// [`run`] watches a build's first run, with its own `max-silent-time`,
/// `timeout` and `max-build-log-size` counted from its own start and its
/// own output, and its own `log-lines` tail (returned). Its events are
/// not forwarded to the build's clients, who follow the first run; its
/// log file is its own ([`crate::SpeculativeLog`]).
pub(crate) async fn run_speculative(
    inner: &Inner,
    executor: &dyn Executor,
    mut policy: watch::Receiver<Policy>,
    job: BuildJob,
    grant: Grant,
) -> (Monitored, Tail) {
    let mut tail = Tail::default();
    let m = supervise(inner, executor, None, &mut policy, job, grant, &mut tail).await;
    (m, tail)
}

/// [`run`], forwarding events to `forward` if given.
async fn supervise(
    inner: &Inner,
    executor: &dyn Executor,
    forward: Option<&NodeCx>,
    policy: &mut watch::Receiver<Policy>,
    job: BuildJob,
    grant: Grant,
    tail: &mut Tail,
) -> Monitored {
    let emit = |ev: &BuildEvent| {
        if let Some(cx) = forward {
            cx.emit(ev);
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let started = Instant::now();
    let mut last_output = started;
    let mut log_size: u64 = 0;
    let killed_timings = BuildTimings {
        start_time: inner.clock.now(),
        ..BuildTimings::default()
    };
    let mut fut = executor.run(job, grant, EventSink(tx));
    let mut events_open = true;
    let mut policy_open = true;
    loop {
        let p = policy.borrow_and_update().clone();
        let dl = deadline(&p, started, last_output);
        // A builder that never stops writing must still time out.
        if let Some((at, limit)) = dl
            && Instant::now() >= at
        {
            return Monitored::TimedOut(limit, killed_timings);
        }
        tokio::select! {
            biased;
            out = &mut fut => {
                // Forward what the executor sent before it finished.
                while let Ok(ev) = rx.try_recv() {
                    if let BuildEvent::MemoryPeak(m) = ev {
                        tail.memory_peak = Some(m);
                        continue;
                    }
                    if let BuildEvent::Log(b) = &ev {
                        tail.push(b, p.log_lines);
                    }
                    emit(&ev);
                }
                return Monitored::Done(out);
            }
            ev = rx.recv(), if events_open => {
                let Some(ev) = ev else {
                    events_open = false;
                    continue;
                };
                if let BuildEvent::MemoryPeak(m) = ev {
                    tail.memory_peak = Some(m);
                    continue;
                }
                if let BuildEvent::Log(b) = &ev {
                    last_output = Instant::now();
                    log_size += b.len() as u64;
                    if p.max_log_size != 0 && log_size > p.max_log_size {
                        return Monitored::LogLimit(p.max_log_size, killed_timings);
                    }
                    tail.push(b, p.log_lines);
                }
                emit(&ev);
            }
            () = sleep_until(dl.map(|d| d.0)), if dl.is_some() => {
                if let Some((_, limit)) = dl {
                    return Monitored::TimedOut(limit, killed_timings);
                }
            }
            r = policy.changed(), if policy_open => {
                if r.is_err() {
                    policy_open = false;
                }
            }
        }
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => futures::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_keeps_last_lines() {
        let mut t = Tail::default();
        t.push(b"a\nb\nc\r\nd\npartial\rover", 2);
        assert_eq!(t.lines(2), vec!["d".to_owned(), "over".to_owned()]);
        let mut t = Tail::default();
        t.push(b"x\r\n@nix {}\ny\r", 5);
        t.push(b"\n", 5);
        assert_eq!(t.lines(5), vec!["x".to_owned(), "y".to_owned()]);
    }
}

//! The global ready queue (`docs/m5-design.md` §3.3 step 1): every job
//! waiting for placement or running, in the pools' admission order, with
//! its tentative executor. Placement reads it for the `W` term (work
//! placed ahead on an executor, running jobs' expected ends) and for the
//! bounded-load share.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

use crate::pool::{DEFAULT_AGING, Priority, Ticket, order_key};

#[derive(Debug, Clone)]
struct QJob {
    class: Priority,
    since: Instant,
    rank: Vec<u64>,
    est: f64,
    /// Tentative (or, once running, final) executor index.
    exec: Option<usize>,
    started: Option<Instant>,
}

/// Load on one executor as placement sees it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Load {
    /// Seconds until the earliest running job is expected to end.
    pub earliest_end: f64,
    /// Seconds of work placed on the executor ahead of the job.
    pub queued_ahead: f64,
    /// Jobs placed (queued or running) on the executor.
    pub placed: usize,
}

/// The ready queue. Cloning shares it.
#[derive(Debug, Clone, Default)]
pub struct ReadyQueue {
    jobs: Arc<Mutex<HashMap<u64, QJob>>>,
}

/// A job's place in the [`ReadyQueue`]; leaves it on drop.
#[derive(Debug)]
pub struct QueueEntry {
    queue: ReadyQueue,
    seq: u64,
}

impl Drop for QueueEntry {
    fn drop(&mut self) {
        self.queue.jobs.lock().remove(&self.seq);
    }
}

impl QueueEntry {
    /// Tentatively assign the job to executor `exec`.
    pub fn assign(&self, exec: usize) {
        if let Some(j) = self.queue.jobs.lock().get_mut(&self.seq) {
            j.exec = Some(exec);
            j.started = None;
        }
    }

    /// The job was admitted on `exec` and runs.
    pub fn start(&self, exec: usize, now: Instant) {
        if let Some(j) = self.queue.jobs.lock().get_mut(&self.seq) {
            j.exec = Some(exec);
            j.started = Some(now);
        }
    }

    /// The run ended (lost: the job is back to waiting, unassigned).
    pub fn requeue(&self) {
        if let Some(j) = self.queue.jobs.lock().get_mut(&self.seq) {
            j.exec = None;
            j.started = None;
        }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
}

impl ReadyQueue {
    /// Enter a job with its pool ticket, class, rank and expected
    /// duration (seconds).
    pub fn enter(
        &self,
        ticket: Ticket,
        class: Priority,
        rank: Vec<u64>,
        est: Duration,
    ) -> QueueEntry {
        self.jobs.lock().insert(
            ticket.seq(),
            QJob {
                class,
                since: ticket.since(),
                rank,
                est: est.as_secs_f64(),
                exec: None,
                started: None,
            },
        );
        QueueEntry {
            queue: self.clone(),
            seq: ticket.seq(),
        }
    }

    pub fn len(&self) -> usize {
        self.jobs.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The load on `exec` as seen by job `seq` (only queued work ahead of
    /// it in admission order counts).
    pub fn load(&self, exec: usize, seq: u64, now: Instant) -> Load {
        self.load_at(exec, seq, now, 1.0)
    }

    /// [`ReadyQueue::load`] with the jobs' (normalised) estimates divided
    /// by `exec`'s speed (`placement-estimates = history`).
    pub fn load_at(&self, exec: usize, seq: u64, now: Instant, speed: f64) -> Load {
        let speed = if speed.is_finite() && speed > 1e-3 {
            speed
        } else {
            1.0
        };
        let jobs = self.jobs.lock();
        let me = jobs.get(&seq);
        let my_key = me.map(|j| order_key(j.class, j.since, &j.rank, seq, now, DEFAULT_AGING));
        let mut load = Load {
            earliest_end: f64::INFINITY,
            ..Load::default()
        };
        for (s, j) in jobs.iter() {
            if j.exec != Some(exec) || *s == seq {
                continue;
            }
            load.placed += 1;
            match j.started {
                Some(t) => {
                    let left = j.est / speed - now.saturating_duration_since(t).as_secs_f64();
                    load.earliest_end = load.earliest_end.min(left.max(0.0));
                }
                None => {
                    let ahead = my_key.as_ref().is_none_or(|k| {
                        order_key(j.class, j.since, &j.rank, *s, now, DEFAULT_AGING) < *k
                    });
                    if ahead {
                        load.queued_ahead += j.est / speed;
                    }
                }
            }
        }
        if !load.earliest_end.is_finite() {
            load.earliest_end = 0.0;
        }
        load
    }

    /// Jobs placed on each of `execs` (queued or running), for shares.
    pub fn placed(&self, execs: &[usize], except: u64) -> Vec<usize> {
        let jobs = self.jobs.lock();
        execs
            .iter()
            .map(|e| {
                jobs.iter()
                    .filter(|(s, j)| **s != except && j.exec == Some(*e))
                    .count()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn load_counts_work_ahead_and_running() {
        let q = ReadyQueue::default();
        let est = Duration::from_secs(10);
        let a = q.enter(Ticket::new(), Priority::Interactive, vec![], est);
        let b = q.enter(Ticket::new(), Priority::Interactive, vec![], est);
        let c = q.enter(Ticket::new(), Priority::Interactive, vec![], est);
        a.start(0, Instant::now());
        b.assign(0);
        c.assign(0);
        tokio::time::advance(Duration::from_secs(4)).await;
        let l = q.load(0, c.seq(), Instant::now());
        assert!((l.earliest_end - 6.0).abs() < 1e-6);
        assert!((l.queued_ahead - 10.0).abs() < 1e-6);
        assert_eq!(l.placed, 2);
        // b sees nothing queued ahead of it.
        assert!(q.load(0, b.seq(), Instant::now()).queued_ahead.abs() < 1e-6);
        assert_eq!(q.placed(&[0, 1], u64::MAX), vec![3, 0]);
        drop(a);
        assert_eq!(q.len(), 2);
    }
}

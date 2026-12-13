use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use super::CancellationToken;

pub(super) const JOB_BATCH: usize = 4;

#[derive(Debug)]
pub(super) struct Job {
    pub path: PathBuf,
    /// Physical path relative to the already-resolved scan root. When present,
    /// this lets exclusion checks avoid canonicalizing every visited entry.
    pub exclusion_path: Option<PathBuf>,
    pub depth: usize,
    pub metadata: Option<std::fs::Metadata>,
}

#[derive(Default)]
struct State {
    pending: VecDeque<Job>,
    active: usize,
}

/// Workers never wait to publish work: on a full queue they traverse that entry
/// locally, depth first. This prevents both unbounded fan-out and pool deadlock.
pub(super) struct WorkQueue {
    state: Mutex<State>,
    changed: Condvar,
    capacity: usize,
    stopped: AtomicBool,
    // A conservative hint only: stale saturation sends work to the owning
    // worker's bounded DFS stack. The mutex remains authoritative on enqueue.
    saturated: AtomicBool,
}

impl WorkQueue {
    #[cfg(test)]
    pub fn new(root: PathBuf, exclusion_path: Option<PathBuf>, capacity: usize) -> Self {
        Self::new_many(
            [Job {
                path: root,
                exclusion_path,
                depth: 0,
                metadata: None,
            }],
            capacity,
        )
    }

    pub fn new_many(jobs: impl IntoIterator<Item = Job>, capacity: usize) -> Self {
        let pending: VecDeque<_> = jobs.into_iter().collect();
        let saturated = pending.len() >= capacity;
        Self {
            state: Mutex::new(State { pending, active: 0 }),
            changed: Condvar::new(),
            capacity,
            stopped: AtomicBool::new(false),
            saturated: AtomicBool::new(saturated),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn take_batch(
        &self,
        cancellation: &CancellationToken,
        jobs: &mut VecDeque<Job>,
    ) -> Option<ActiveJob<'_>> {
        debug_assert!(jobs.is_empty());
        let mut state = self.lock();
        loop {
            if self.is_stopped() || cancellation.is_cancelled() {
                self.stopped.store(true, Ordering::Relaxed);
                state.pending.clear();
                self.changed.notify_all();
                return None;
            }
            if !state.pending.is_empty() {
                let count = state.pending.len().min(JOB_BATCH);
                jobs.extend(state.pending.drain(..count));
                self.saturated
                    .store(state.pending.len() >= self.capacity, Ordering::Relaxed);
                state.active += 1;
                if !state.pending.is_empty() {
                    self.changed.notify_one();
                }
                return Some(ActiveJob(self));
            }
            if state.active == 0 {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Return overflow work to its worker without allocating a boxed error.
    /// A full queue is normal backpressure, so `None` means it was accepted.
    #[inline]
    pub fn try_push(&self, job: Job) -> Option<Job> {
        // Avoid contending with the consumer for entries we can process locally.
        // Workers never depend on publishing an entry to make progress.
        if self.is_stopped() || self.saturated.load(Ordering::Relaxed) {
            return Some(job);
        }
        self.push_if_room(job)
    }

    fn push_if_room(&self, job: Job) -> Option<Job> {
        let mut state = self.lock();
        if self.is_stopped() || state.pending.len() >= self.capacity {
            return Some(job);
        }
        let wake = state.pending.is_empty();
        state.pending.push_back(job);
        self.saturated
            .store(state.pending.len() >= self.capacity, Ordering::Relaxed);
        if wake {
            self.changed.notify_one();
        }
        None
    }

    #[cfg(test)]
    fn take(&self, cancellation: &CancellationToken) -> Option<(Job, ActiveJob<'_>)> {
        let mut jobs = VecDeque::new();
        let active = self.take_batch(cancellation, &mut jobs)?;
        assert_eq!(jobs.len(), 1);
        Some((jobs.pop_front().unwrap(), active))
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.lock().pending.clear();
        self.changed.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
}

/// Always balances the in-flight job count, including during stack unwinding.
pub(super) struct ActiveJob<'a>(&'a WorkQueue);

impl Drop for ActiveJob<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.stop();
        }
        let mut state = self.0.lock();
        state.active -= 1;
        if state.active == 0 && state.pending.is_empty() {
            self.0.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(number: usize) -> Job {
        Job {
            path: format!("child-{number}").into(),
            exclusion_path: None,
            depth: 1,
            metadata: None,
        }
    }

    #[test]
    fn saturated_hint_reopens_after_a_batch_and_never_owns_overflow_work() {
        let queue = WorkQueue::new("root".into(), None, 2);
        let token = CancellationToken::new();
        let (_, root) = queue.take(&token).unwrap();
        assert!(queue.try_push(child(0)).is_none());
        assert!(queue.try_push(child(1)).is_none());
        assert!(queue.saturated.load(Ordering::Relaxed));
        assert_eq!(queue.try_push(child(2)).unwrap().path, child(2).path);
        let mut jobs = VecDeque::new();
        let batch = queue.take_batch(&token, &mut jobs).unwrap();
        assert!(!queue.saturated.load(Ordering::Relaxed));
        assert!(queue.try_push(child(2)).is_none());
        // A stale true hint can only keep ownership with the caller, even
        // while a consumer has freed space. No work is discarded or awaited.
        queue.saturated.store(true, Ordering::Relaxed);
        assert_eq!(queue.try_push(child(3)).unwrap().path, child(3).path);
        assert_eq!(queue.lock().pending.len(), 1);
        drop(batch);
        drop(root);
        queue.stop();
        assert!(queue.try_push(child(4)).is_some());
    }

    #[test]
    fn sprint_perf_saturated_publication_matches_locked_reference() {
        // Keep the previous publication path, including its stop/capacity
        // checks and return type, as the independent timing reference.
        #[inline]
        fn locked_push(queue: &WorkQueue, job: Job) -> Option<Job> {
            let mut state = queue.lock();
            if queue.is_stopped() || state.pending.len() >= queue.capacity {
                return Some(job);
            }
            let wake = state.pending.is_empty();
            state.pending.push_back(job);
            if wake {
                queue.changed.notify_one();
            }
            None
        }
        let queue = WorkQueue::new("root".into(), None, 1);
        let mut timings = [Vec::new(), Vec::new()];
        for _ in 0..5 {
            for (method, timing) in timings.iter_mut().enumerate() {
                let started = std::time::Instant::now();
                for _ in 0..100_000 {
                    // Empty paths isolate synchronization from allocation and IO.
                    let job = Job {
                        path: PathBuf::new(),
                        exclusion_path: None,
                        depth: 1,
                        metadata: None,
                    };
                    let returned = if method == 0 {
                        locked_push(std::hint::black_box(&queue), job)
                    } else {
                        std::hint::black_box(&queue).try_push(job)
                    };
                    assert!(std::hint::black_box(returned).is_some());
                }
                timing.push(started.elapsed().as_secs_f64() * 1000.0);
            }
        }
        for timing in &mut timings {
            timing.sort_by(f64::total_cmp);
        }
        eprintln!(
            "100,000 saturated publications: locked {:.3} ms, hint {:.3} ms",
            timings[0][2], timings[1][2]
        );
    }

    #[test]
    fn batches_preserve_fifo_order_and_do_not_finish_while_claimed_work_remains() {
        let queue = WorkQueue::new("root".into(), None, 9);
        let token = CancellationToken::new();
        let (_, root) = queue.take(&token).unwrap();
        for number in 0..9 {
            assert!(queue.try_push(child(number)).is_none());
        }
        assert!(queue.try_push(child(9)).is_some());
        let mut jobs = VecDeque::new();
        let first = queue.take_batch(&token, &mut jobs).unwrap();
        assert_eq!(jobs.len(), JOB_BATCH);
        assert_eq!(queue.lock().active, 2);
        assert_eq!(queue.lock().pending.len(), 5);
        for number in 0..4 {
            assert_eq!(jobs.pop_front().unwrap().path, child(number).path);
        }
        drop(root);
        drop(first);
        let second = queue.take_batch(&token, &mut jobs).unwrap();
        for number in 4..8 {
            assert_eq!(jobs.pop_front().unwrap().path, child(number).path);
        }
        drop(second);
        let last = queue.take_batch(&token, &mut jobs).unwrap();
        assert_eq!(jobs.pop_front().unwrap().path, child(8).path);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let mut jobs = VecDeque::new();
                assert!(queue.take_batch(&token, &mut jobs).is_none());
            });
            drop(last);
            waiter.join().unwrap();
        });
    }

    #[test]
    fn cancellation_with_a_claimed_batch_discards_pending_work() {
        let queue = WorkQueue::new("root".into(), None, 8);
        let token = CancellationToken::new();
        let (_, root) = queue.take(&token).unwrap();
        for number in 0..8 {
            assert!(queue.try_push(child(number)).is_none());
        }
        let mut jobs = VecDeque::new();
        let batch = queue.take_batch(&token, &mut jobs).unwrap();
        token.cancel();
        let mut next = VecDeque::new();
        assert!(queue.take_batch(&token, &mut next).is_none());
        assert!(queue.lock().pending.is_empty());
        assert_eq!(jobs.len(), JOB_BATCH);
        drop(batch);
        drop(root);
        assert_eq!(queue.lock().active, 0);
    }

    #[test]
    fn queue_is_bounded_and_finishes_when_all_active_work_is_done() {
        let queue = WorkQueue::new("root".into(), None, 1);
        let token = CancellationToken::new();
        let (root, active) = queue.take(&token).unwrap();
        assert_eq!(root.path, PathBuf::from("root"));
        assert!(
            queue
                .try_push(Job {
                    path: "child".into(),
                    exclusion_path: None,
                    depth: 1,
                    metadata: None,
                })
                .is_none()
        );
        assert!(
            queue
                .try_push(Job {
                    path: "overflow".into(),
                    exclusion_path: None,
                    depth: 1,
                    metadata: None
                })
                .is_some()
        );
        drop(active);
        let (child, active) = queue.take(&token).unwrap();
        assert_eq!(child.path, PathBuf::from("child"));
        drop(active);
        assert!(queue.take(&token).is_none());
    }

    #[test]
    fn stopping_wakes_waiters_and_rejects_new_work() {
        let queue = WorkQueue::new("root".into(), None, 1);
        let token = CancellationToken::new();
        let (_, active) = queue.take(&token).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| assert!(queue.take(&token).is_none()));
            queue.stop();
            waiter.join().unwrap();
        });
        drop(active);
        assert!(
            queue
                .try_push(Job {
                    path: "late".into(),
                    exclusion_path: None,
                    depth: 1,
                    metadata: None
                })
                .is_some()
        );
    }

    #[test]
    fn cancelled_queue_does_not_dispatch_pending_paths() {
        let queue = WorkQueue::new("root".into(), None, 4);
        let token = CancellationToken::new();
        token.cancel();
        assert!(queue.take(&token).is_none());
        assert!(queue.is_stopped());
        assert!(queue.lock().pending.is_empty());
    }

    #[test]
    fn panicking_worker_releases_job_and_stops_queue() {
        let queue = WorkQueue::new("root".into(), None, 1);
        let token = CancellationToken::new();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let (_, _active) = queue.take(&token).unwrap();
                panic!("synthetic worker failure");
            });
            assert!(worker.join().is_err());
        });
        assert!(queue.is_stopped());
        assert_eq!(queue.lock().active, 0);
    }
}

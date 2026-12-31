//! Work that many threads do in parallel and that leaves in its original order.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Condvar, Mutex};

/// Queue between threads. [`Self::pop`] ends when it is closed and empty.
pub struct WorkQueue<T> {
    state: Mutex<(VecDeque<T>, bool)>,
    changed: Condvar,
}

impl<T> Default for WorkQueue<T> {
    fn default() -> Self {
        Self { state: Mutex::new((VecDeque::new(), false)), changed: Condvar::new() }
    }
}

impl<T> WorkQueue<T> {
    pub fn push(&self, item: T) {
        self.state.lock().unwrap().0.push_back(item);
        self.changed.notify_one();
    }

    /// Drops the item when `limit` others are waiting.
    pub fn push_below(&self, limit: usize, item: T) {
        let mut state = self.state.lock().unwrap();
        if state.0.len() < limit {
            state.0.push_back(item);
            drop(state);
            self.changed.notify_one();
        }
    }

    pub fn pop(&self) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(item) = state.0.pop_front() {
                return Some(item);
            }
            if state.1 {
                return None;
            }
            state = self.changed.wait(state).unwrap();
        }
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap().0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn close(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

/// Counts packets on their way, so that a reader can wait for the slow part.
#[derive(Default)]
pub struct InFlight {
    count: Mutex<usize>,
    fewer: Condvar,
}

impl InFlight {
    pub fn add(self: &Arc<Self>, count: usize) -> InFlightGuard {
        *self.count.lock().unwrap() += count;
        InFlightGuard { all: self.clone(), count }
    }

    /// Only threads that no other one waits for may call this.
    pub fn wait_below(&self, limit: usize) {
        let _count = self.fewer.wait_while(self.count.lock().unwrap(), |c| *c >= limit).unwrap();
    }
}

pub struct InFlightGuard {
    all: Arc<InFlight>,
    count: usize,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        *self.all.count.lock().unwrap() -= self.count;
        self.all.fewer.notify_all();
    }
}

pub struct Job<T> {
    done: AtomicBool,
    data: Mutex<T>,
}

impl<T> Job<T> {
    pub fn new(data: T) -> Arc<Self> {
        Arc::new(Self { done: AtomicBool::new(false), data: Mutex::new(data) })
    }
}

/// Jobs of one peer. Any thread finishes them in any order; they are passed on
/// one by one in the order they were pushed.
pub struct Ordered<T> {
    jobs: Mutex<VecDeque<Arc<Job<T>>>>,
    draining: Mutex<()>,
}

impl<T> Default for Ordered<T> {
    fn default() -> Self {
        Self { jobs: Mutex::default(), draining: Mutex::default() }
    }
}

impl<T> Ordered<T> {
    pub fn push(&self, job: Arc<Job<T>>) {
        self.jobs.lock().unwrap().push_back(job);
    }

    /// Does the job and passes on every finished one at the head of the queue,
    /// unless another thread is doing that right now: then it takes this one too.
    pub fn finish(&self, job: &Job<T>, work: impl FnOnce(&mut T), pass_on: impl Fn(&mut T)) {
        work(&mut job.data.lock().unwrap());
        job.done.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        // The other thread unlocks and then looks at the head again, so either it
        // sees our job as done, or we see the lock as free.
        while self.has_finished_head() {
            let Ok(draining) = self.draining.try_lock() else {
                return;
            };
            while let Some(job) = self.take_finished_head() {
                pass_on(&mut job.data.lock().unwrap());
            }
            drop(draining);
            fence(Ordering::SeqCst);
        }
    }

    fn has_finished_head(&self) -> bool {
        self.jobs.lock().unwrap().front().is_some_and(|job| job.done.load(Ordering::SeqCst))
    }

    fn take_finished_head(&self) -> Option<Arc<Job<T>>> {
        self.jobs.lock().unwrap().pop_front_if(|job| job.done.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_below;

    #[test]
    fn parallel_work_keeps_the_order() {
        const JOBS: usize = 20_000;
        type Shared = (WorkQueue<Arc<Job<usize>>>, Ordered<usize>, Mutex<Vec<usize>>);
        let shared: Shared = Default::default();
        let in_flight = Arc::new(InFlight::default());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let (work, ordered, out) = &shared;
                    while let Some(job) = work.pop() {
                        let double = |n: &mut usize| {
                            for _ in 0..random_below(200) {
                                std::hint::spin_loop();
                            }
                            *n *= 2;
                        };
                        ordered.finish(&job, double, |n| out.lock().unwrap().push(*n));
                    }
                });
            }
            let (work, ordered, _) = &shared;
            for n in 0..JOBS {
                in_flight.wait_below(64);
                let _guard = in_flight.add(1);
                let job = Job::new(n);
                ordered.push(job.clone());
                work.push(job);
            }
            work.close();
        });
        // Nothing is stuck and nothing is swapped.
        let out = shared.2.into_inner().unwrap();
        assert!(out.iter().copied().eq((0..JOBS).map(|n| n * 2)), "{} jobs", out.len());
    }

    #[test]
    fn a_slow_head_holds_the_rest() {
        let ordered = Ordered::default();
        let out = Mutex::new(Vec::new());
        let jobs = [1, 2, 3].map(Job::new);
        jobs.iter().for_each(|job| ordered.push(job.clone()));
        let finish = |i: usize| {
            ordered.finish(&jobs[i], |_| (), |n| out.lock().unwrap().push(*n));
            out.lock().unwrap().clone()
        };
        assert_eq!(finish(1), []);
        assert_eq!(finish(0), [1, 2]);
        assert_eq!(finish(2), [1, 2, 3]);
    }

    #[test]
    fn limits() {
        let queue = WorkQueue::default();
        for n in 0..5 {
            queue.push_below(3, n);
        }
        queue.close();
        assert_eq!(std::iter::from_fn(|| queue.pop()).collect::<Vec<_>>(), [0, 1, 2]);

        let in_flight = Arc::new(InFlight::default());
        let guard = in_flight.add(10);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| in_flight.wait_below(10));
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(!waiter.is_finished());
            drop(guard);
        });
    }
}

//! Ownership of the node's long-running tasks and their cooperative shutdown.
//!
//! Every task spawned through [`TaskManager::spawn`] holds a clone of a shutdown-completion
//! sender that is dropped when the task finishes. [`TaskManager::shutdown`] drops the manager's
//! own sender and waits for the receiver to report that every task is done, aborting whatever is
//! still running once the grace period runs out.
use std::sync::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};
use tracing::{info, span, warn, Instrument, Level};

/// Time tasks get to exit after shutdown starts before they are aborted.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Spawns and tracks tasks so shutdown can wait for all of them to finish.
#[derive(Debug)]
pub struct TaskManager {
    /// One lock, so a task is either spawned and recorded before shutdown starts or not at all.
    state: Mutex<State>,
    completion_rx: tokio::sync::Mutex<mpsc::Receiver<()>>,
}

#[derive(Debug)]
struct State {
    tasks: Vec<JoinHandle<()>>,
    /// `None` once shutdown has started; no task is spawned after that.
    completion_tx: Option<mpsc::Sender<()>>,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskManager {
    /// Creates an empty manager.
    pub fn new() -> Self {
        let (completion_tx, completion_rx) = mpsc::channel(1);
        Self {
            state: Mutex::new(State {
                tasks: Vec::new(),
                completion_tx: Some(completion_tx),
            }),
            completion_rx: tokio::sync::Mutex::new(completion_rx),
        }
    }

    /// Spawns `fut` as a tracked task, recording the caller's location in its tracing span.
    ///
    /// Does nothing once [`TaskManager::shutdown`] has started.
    #[track_caller]
    pub fn spawn<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut state = lock(&self.state);
        let Some(done) = state.completion_tx.clone() else {
            warn!("Task not spawned: shutdown already in progress");
            return;
        };
        let location = std::panic::Location::caller();
        let span = span!(
            Level::DEBUG,
            "task",
            file = location.file(),
            line = location.line()
        );
        let handle = tokio::spawn(
            async move {
                fut.await;
                drop(done);
            }
            .instrument(span),
        );
        // Miner connections come and go; keep only handles that can still be aborted.
        state.tasks.retain(|task| !task.is_finished());
        state.tasks.push(handle);
    }

    /// Waits up to `grace` for every spawned task to finish, then aborts the rest.
    ///
    /// Returns `true` if all tasks exited on their own.
    pub async fn shutdown(&self, grace: Duration) -> bool {
        drop(lock(&self.state).completion_tx.take());
        let mut completion_rx = self.completion_rx.lock().await;
        // `recv` yields `None` once the last task has dropped its sender.
        if timeout(grace, completion_rx.recv()).await.is_ok() {
            info!(component = "task_manager", "All tasks completed gracefully");
            return true;
        }
        warn!(
            component = "task_manager",
            grace_secs = grace.as_secs(),
            "Graceful shutdown timeout exceeded, aborting remaining tasks"
        );
        self.abort_all();
        false
    }

    /// Aborts every task that is still running.
    pub fn abort_all(&self) {
        for task in lock(&self.state).tasks.drain(..) {
            task.abort();
        }
    }
}

/// Locks a std mutex, recovering the data if a panicking task poisoned it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_waits_for_tasks_then_aborts_stragglers() {
        let manager = TaskManager::new();
        let (finished_tx, mut finished_rx) = mpsc::unbounded_channel();
        manager.spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            finished_tx.send(()).unwrap();
        });
        assert!(manager.shutdown(Duration::from_secs(2)).await);
        assert!(
            finished_rx.try_recv().is_ok(),
            "task must finish before shutdown returns"
        );

        let manager = TaskManager::new();
        manager.spawn(std::future::pending());
        assert!(!manager.shutdown(Duration::from_millis(50)).await);
        manager.spawn(async {});
        assert!(
            lock(&manager.state).tasks.is_empty(),
            "no task may start after shutdown"
        );
    }
}

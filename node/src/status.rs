//! Status reporting from tasks to the main coordinator, and the stop signals it listens for.
use std::net::SocketAddr;
use std::time::SystemTime;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

/// Identifies the component that reports a [`Status`] and carries the channel to `main`.
#[derive(Debug, Clone)]
pub enum StatusSender {
    /// A single downstream miner connection.
    DownstreamMiner {
        connection_id: u32,
        peer_addr: SocketAddr,
        tx: mpsc::UnboundedSender<Status>,
    },
    /// The Stratum listener.
    StratumServer(mpsc::UnboundedSender<Status>),
    /// The Stratum notifier (`mining.notify`).
    StratumNotifier(mpsc::UnboundedSender<Status>),
    /// The IBD manager.
    IBDManager(mpsc::UnboundedSender<Status>),
    /// The database query handler.
    DatabaseHandler(mpsc::UnboundedSender<Status>),
    /// The IPC link to Bitcoin Core.
    IPCHandler(mpsc::UnboundedSender<Status>),
}

impl StatusSender {
    fn tx(&self) -> &mpsc::UnboundedSender<Status> {
        match self {
            Self::DownstreamMiner { tx, .. }
            | Self::StratumServer(tx)
            | Self::StratumNotifier(tx)
            | Self::IBDManager(tx)
            | Self::DatabaseHandler(tx)
            | Self::IPCHandler(tx) => tx,
        }
    }

    /// Sends `status` to `main`; fails only if `main` has already exited.
    pub fn send(&self, status: Status) -> Result<(), mpsc::error::SendError<Status>> {
        debug!(component = self.component_name(), state = ?status.state, "Sending status");
        self.tx().send(status)
    }

    /// Human-readable name of the reporting component.
    pub fn component_name(&self) -> &'static str {
        match self {
            Self::DownstreamMiner { .. } => "DownstreamMiner",
            Self::StratumServer(_) => "StratumServer",
            Self::StratumNotifier(_) => "StratumNotifier",
            Self::IBDManager(_) => "IBDManager",
            Self::DatabaseHandler(_) => "DatabaseHandler",
            Self::IPCHandler(_) => "IPCHandler",
        }
    }
}

/// What a component reports to `main`.
#[derive(Debug, Clone)]
pub enum State {
    /// A recoverable error
    Error {
        component: &'static str,
        error: TaskError,
        timestamp: SystemTime,
    },
    /// A miner connection ended because of an error.
    DownstreamShutdown {
        connection_id: u32,
        peer_addr: SocketAddr,
        reason: TaskError,
    },
    StratumServerShutdown {
        reason: TaskError,
    },
    StratumNotifierShutdown {
        reason: TaskError,
    },
    IBDManagerShutdown {
        reason: TaskError,
    },
    DatabaseShutdown {
        reason: TaskError,
    },
    IPCTaskShutdown {
        reason: TaskError,
    },
}

impl State {
    /// Whether this state means the node cannot keep running and must shut down.
    pub fn requires_shutdown(&self) -> bool {
        matches!(
            self,
            Self::StratumServerShutdown { .. }
                | Self::StratumNotifierShutdown { .. }
                | Self::DatabaseShutdown { .. }
                | Self::IPCTaskShutdown { .. }
        )
    }
}

/// Errors tasks report, grouped by how the node reacts to them.
#[derive(Debug, Clone)]
pub enum TaskError {
    /// One miner connection failed; only that miner is affected.
    DownstreamDisconnected {
        connection_id: u32,
        peer_addr: SocketAddr,
        details: String,
    },
    /// The Stratum listener failed (node-wide shutdown).
    StratumServerError { error: String },
    /// The database is unusable (node-wide shutdown).
    DatabaseError { error: String },
    /// The IPC link to Bitcoin Core failed (node-wide shutdown).
    IPCError { details: String },
    /// An IBD error.
    IBDError { details: String },
    /// The notifier failed (node-wide shutdown).
    StratumNotifierError { details: String },
}

/// One state update from a component to `main`.
#[derive(Debug, Clone)]
pub struct Status {
    pub state: State,
}

/// How the node reacts to a [`TaskError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorAction {
    /// Drop the one miner connection.
    DisconnectDownstream,
    /// Keep running; the component recovers or retries.
    Fallback,
    /// Shut the whole node down.
    Shutdown,
}

/// Classifies `error` into the [`ErrorAction`] the node takes.
pub fn determine_action(error: &TaskError) -> ErrorAction {
    match error {
        TaskError::DownstreamDisconnected { .. } => ErrorAction::DisconnectDownstream,
        TaskError::DatabaseError { .. }
        | TaskError::IPCError { .. }
        | TaskError::StratumServerError { .. }
        | TaskError::StratumNotifierError { .. } => ErrorAction::Shutdown,
        TaskError::IBDError { .. } => ErrorAction::Fallback,
    }
}

/// Reports `error` from `sender` to `main`, which shuts the node down if the error requires it.
pub fn handle_error(sender: &StatusSender, error: TaskError) {
    let action = determine_action(&error);
    let state = match (action, sender) {
        (
            ErrorAction::DisconnectDownstream,
            StatusSender::DownstreamMiner {
                connection_id,
                peer_addr,
                ..
            },
        ) => State::DownstreamShutdown {
            connection_id: *connection_id,
            peer_addr: *peer_addr,
            reason: error,
        },
        (ErrorAction::Fallback, StatusSender::IBDManager(_)) => {
            State::IBDManagerShutdown { reason: error }
        }
        (ErrorAction::Shutdown, StatusSender::StratumServer(_)) => {
            State::StratumServerShutdown { reason: error }
        }
        (ErrorAction::Shutdown, StatusSender::StratumNotifier(_)) => {
            State::StratumNotifierShutdown { reason: error }
        }
        (ErrorAction::Shutdown, StatusSender::DatabaseHandler(_)) => {
            State::DatabaseShutdown { reason: error }
        }
        (ErrorAction::Shutdown, StatusSender::IPCHandler(_)) => {
            State::IPCTaskShutdown { reason: error }
        }
        _ => State::Error {
            component: sender.component_name(),
            error,
            timestamp: SystemTime::now(),
        },
    };
    match action {
        ErrorAction::Shutdown => {
            error!(component = sender.component_name(), state = ?state, "Critical error, requesting shutdown")
        }
        _ => warn!(component = sender.component_name(), state = ?state, "Component error"),
    }
    if let Err(e) = sender.send(Status { state }) {
        // `main` is gone, so the node is already shutting down.
        debug!(error = %e, "Status not delivered, main coordinator exited");
    }
}

/// Listens for the signals that ask the node to stop.  
pub struct StopSignals {
    sigint: Signal,
    sigterm: Signal,
}

impl StopSignals {
    /// Starts listening. Create this early so a signal sent during startup is not missed.
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            sigint: signal(SignalKind::interrupt())?,
            sigterm: signal(SignalKind::terminate())?,
        })
    }

    /// Waits for the next stop signal and returns its name and the conventional exit code
    /// (`128 + signal number`). Calling it again during shutdown detects an operator who is
    /// no longer willing to wait for the graceful path.
    pub async fn wait(&mut self) -> (&'static str, i32) {
        tokio::select! {
            _ = self.sigint.recv() => ("SIGINT", 130),
            _ = self.sigterm.recv() => ("SIGTERM", 143),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn critical_errors_request_shutdown_and_reach_main() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        handle_error(
            &StatusSender::DatabaseHandler(tx.clone()),
            TaskError::DatabaseError {
                error: "pool closed".into(),
            },
        );
        assert!(rx.recv().await.unwrap().state.requires_shutdown());
        handle_error(
            &StatusSender::IBDManager(tx),
            TaskError::IBDError {
                details: "no peers".into(),
            },
        );
        assert!(!rx.recv().await.unwrap().state.requires_shutdown());
    }
}

//! In-process client wrapping [`RnsNode`], preserving the synchronous
//! `call` / `call_async` + `events` API of the Python helper process it
//! replaced.

use crate::error::{FtError, Result};
use crate::node::{RnsNode, TransferConfig};
use crate::protocol::Event;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type PendingMap = Arc<Mutex<HashMap<u64, Sender<std::result::Result<Value, String>>>>>;

/// In-process handle to a pure-Rust Reticulum file transfer node.
///
/// `call` takes `&self` and routes responses through `PendingCall`.
pub struct BridgeClient {
    node: Arc<RnsNode>,
    pending: PendingMap,
    next_id: AtomicU64,
    /// Unprompted events (ready, announces, link/resource lifecycle) from the node.
    pub events: Receiver<Event>,
}

impl BridgeClient {
    /// Starts an in-process [`RnsNode`] with the given [`TransferConfig`].
    pub fn start(config: TransferConfig) -> Result<Self> {
        let (node, events) = RnsNode::start(config)?;
        Ok(Self {
            node,
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(0),
            events,
        })
    }

    /// Starts an in-process [`RnsNode`] configured from `NETFT_*` environment variables.
    pub fn start_default() -> Result<Self> {
        Self::start(TransferConfig::from_env())
    }

    /// Dispatches a command against the in-process node and returns its result.
    pub fn call(&self, cmd: &'static str, params: Value, timeout: Duration) -> Result<Value> {
        self.call_async(cmd, params)?.wait(timeout)
    }

    /// Dispatches a command and returns a [`PendingCall`] handle.
    pub fn call_async(&self, cmd: &'static str, params: Value) -> Result<PendingCall> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = channel();
        self.pending
            .lock()
            .map_err(|err| FtError::Protocol(format!("pending map poisoned: {err}")))?
            .insert(id, tx.clone());

        let outcome = self.node.handle_command(cmd, &params);
        let mapped = outcome.map_err(|e| e.to_string());
        let _ = tx.send(mapped);

        Ok(PendingCall {
            id,
            cmd,
            rx,
            pending: self.pending.clone(),
        })
    }

    /// Returns a reference to the underlying [`RnsNode`].
    pub fn node(&self) -> &Arc<RnsNode> {
        &self.node
    }

    /// Stops the in-process node's background threads and fails pending waiters.
    pub fn shutdown(&mut self) {
        self.node.shutdown();
        fail_all_pending(&self.pending, "node was shut down");
    }
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A command already dispatched to the node, waiting to be observed.
pub struct PendingCall {
    id: u64,
    cmd: &'static str,
    rx: Receiver<std::result::Result<Value, String>>,
    pending: PendingMap,
}

impl PendingCall {
    /// Blocks until the response arrives or `timeout` elapses.
    pub fn wait(self, timeout: Duration) -> Result<Value> {
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(msg)) => Err(FtError::Protocol(format!(
                "bridge error for {}: {msg}",
                self.cmd
            ))),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&self.id);
                }
                Err(FtError::Timeout(self.cmd))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&self.id);
                }
                Err(FtError::Protocol(format!(
                    "node dropped the pending response channel for {}",
                    self.cmd
                )))
            }
        }
    }

    /// Non-blocking poll for the response.
    pub fn try_wait(&self) -> Result<Option<Value>> {
        match self.rx.try_recv() {
            Ok(Ok(result)) => Ok(Some(result)),
            Ok(Err(msg)) => Err(FtError::Protocol(format!(
                "bridge error for {}: {msg}",
                self.cmd
            ))),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(FtError::Protocol(format!(
                "node dropped the pending response channel for {}",
                self.cmd
            ))),
        }
    }
}

impl Drop for PendingCall {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&self.id);
        }
    }
}

fn fail_all_pending(pending: &PendingMap, message: &str) {
    let Ok(mut pending) = pending.lock() else {
        return;
    };
    for (_, tx) in pending.drain() {
        let _ = tx.send(Err(message.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_all_pending_notifies_every_waiter_and_empties_the_map() {
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (tx1, rx1) = channel();
        let (tx2, rx2) = channel();
        pending.lock().unwrap().insert(1, tx1);
        pending.lock().unwrap().insert(2, tx2);

        fail_all_pending(&pending, "node shut down");

        assert_eq!(rx1.recv().unwrap(), Err("node shut down".to_string()));
        assert_eq!(rx2.recv().unwrap(), Err("node shut down".to_string()));
        assert!(pending.lock().unwrap().is_empty());
    }

    fn pending_call_with(id: u64) -> (PendingCall, Sender<std::result::Result<Value, String>>) {
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = channel();
        pending.lock().unwrap().insert(id, tx.clone());
        (
            PendingCall {
                id,
                cmd: "test.cmd",
                rx,
                pending,
            },
            tx,
        )
    }

    #[test]
    fn try_wait_and_wait_behave_correctly() {
        let (call, tx) = pending_call_with(1);
        assert_eq!(call.try_wait().unwrap(), None);
        tx.send(Ok(serde_json::json!({"ok": true}))).unwrap();
        assert_eq!(
            call.try_wait().unwrap(),
            Some(serde_json::json!({"ok": true}))
        );

        let (call2, _tx2) = pending_call_with(2);
        let pending2 = call2.pending.clone();
        assert!(matches!(
            call2.wait(Duration::from_millis(10)),
            Err(FtError::Timeout("test.cmd"))
        ));
        assert!(!pending2.lock().unwrap().contains_key(&2));
    }

    #[test]
    fn dropping_pending_call_cleans_map() {
        let (call, _tx) = pending_call_with(3);
        let pending = call.pending.clone();
        assert!(pending.lock().unwrap().contains_key(&3));
        drop(call);
        assert!(!pending.lock().unwrap().contains_key(&3));
    }
}

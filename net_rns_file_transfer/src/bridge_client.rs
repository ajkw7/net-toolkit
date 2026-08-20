use crate::error::{FtError, Result};
use crate::protocol::{Event, Inbound, Request};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

type PendingMap = Arc<Mutex<HashMap<u64, Sender<std::result::Result<Value, String>>>>>;

/// Owns the `rns_bridge` Python subprocess and the request/response
/// correlation built on top of its stdin/stdout.
///
/// `call` takes `&self`, not `&mut self`: responses are routed back by
/// id regardless of arrival order, so unrelated calls never wait on each
/// other — only `stdin`/`next_id`, the state a concurrent `call` actually
/// touches, need synchronizing.
pub struct BridgeClient {
    child: Arc<Mutex<Child>>,
    stdin: Mutex<ChildStdin>,
    pending: PendingMap,
    next_id: AtomicU64,
    /// Unprompted events (announces, link/resource lifecycle) from the bridge.
    pub events: Receiver<Event>,
}

impl BridgeClient {
    /// Spawns `python3 -m rns_bridge.bridge` with cwd set to `net/`
    /// (the parent of both `rns_bridge/` and `net_rns_file_transfer/`) so the
    /// module import resolves.
    pub fn spawn(net_dir: &std::path::Path) -> Result<Self> {
        let mut child = spawn_python(net_dir).map_err(FtError::Io)?;

        // `Child::drop` doesn't kill the process, only closes our pipe
        // handles — an early return here must kill it explicitly or it's
        // orphaned.
        let stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FtError::Protocol(
                    "bridge stdin pipe was not created".to_string(),
                ));
            }
        };
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FtError::Protocol(
                    "bridge stdout pipe was not created".to_string(),
                ));
            }
        };

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, event_rx) = channel();
        let child = Arc::new(Mutex::new(child));

        spawn_reader_thread(stdout, pending.clone(), event_tx, child.clone());

        Ok(Self {
            child,
            stdin: Mutex::new(stdin),
            pending,
            next_id: AtomicU64::new(0),
            events: event_rx,
        })
    }

    /// Sends a request and blocks until its response arrives or `timeout`
    /// elapses. Safe to call concurrently from multiple threads against
    /// the same `BridgeClient` — each call only ever waits on its own
    /// response, never on another in-flight call's.
    pub fn call(&self, cmd: &'static str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;

        let (tx, rx) = channel();
        self.pending
            .lock()
            .map_err(|err| FtError::Protocol(format!("bridge pending map poisoned: {err}")))?
            .insert(id, tx);

        // A write failure must still remove the `pending` entry, or it
        // leaks (nothing else will ever call recv() on its Receiver).
        if let Err(err) = self.write_request(&Request { id, cmd, params }) {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            return Err(err);
        }

        match rx.recv_timeout(timeout) {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(msg)) => Err(FtError::Protocol(format!("bridge error for {cmd}: {msg}"))),
            Err(_) => {
                let mut pending = self.pending.lock().map_err(|err| {
                    FtError::Protocol(format!("bridge pending map poisoned: {err}"))
                })?;
                pending.remove(&id);
                Err(FtError::Timeout(cmd))
            }
        }
    }

    fn write_request(&self, req: &Request) -> Result<()> {
        let line = serde_json::to_string(req).map_err(|e| FtError::Protocol(e.to_string()))?;
        let mut stdin = self
            .stdin
            .lock()
            .map_err(|err| FtError::Protocol(format!("bridge stdin lock poisoned: {err}")))?;
        // Held across both calls so concurrent callers can't interleave mid-write.
        writeln!(stdin, "{line}")?;
        stdin.flush()?;
        Ok(())
    }

    /// Kills the bridge subprocess and waits for it to exit.
    pub fn shutdown(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Tries `python3` (the common Unix name) first, falling back to
/// `python` — a stock python.org install on Windows provides the
/// latter but not the former, and `python3` there resolves only
/// through the Microsoft Store app-execution alias.
fn spawn_python(net_dir: &std::path::Path) -> std::io::Result<Child> {
    let mut last_err = None;
    for interpreter in ["python3", "python"] {
        match Command::new(interpreter)
            .args(["-u", "-m", "rns_bridge.bridge"])
            .current_dir(net_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no python interpreter found")
    }))
}

fn spawn_reader_thread(
    stdout: std::process::ChildStdout,
    pending: PendingMap,
    events: Sender<Event>,
    child: Arc<Mutex<Child>>,
) {
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Inbound>(&line) {
                Ok(Inbound::Response {
                    id,
                    ok,
                    result,
                    error,
                }) => {
                    let Some(id) = id else {
                        if !ok {
                            log::warn!(
                                "bridge rejected an unparseable request: {}",
                                error.unwrap_or_default()
                            );
                        }
                        continue;
                    };
                    let mut pending = match pending.lock() {
                        Ok(pending) => pending,
                        Err(err) => {
                            log::warn!("bridge pending map was poisoned: {err}");
                            return;
                        }
                    };
                    if let Some(tx) = pending.remove(&id) {
                        let _ = tx.send(if ok {
                            Ok(result)
                        } else {
                            Err(error.unwrap_or_default())
                        });
                    }
                }
                Ok(Inbound::Event(ev)) => {
                    let _ = events.send(ev);
                }
                Err(e) => log::warn!("bridge: unparseable line ({e}): {line}"),
            }
        }
        log::warn!("bridge stdout closed; process likely exited");
        // Reap now rather than leaving a zombie until `BridgeClient` is
        // eventually dropped — non-blocking, since the process may not
        // have fully exited the instant stdout closed.
        if let Ok(mut child) = child.lock() {
            let _ = child.try_wait();
        }
    });
}

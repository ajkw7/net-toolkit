use crate::error::{FtError, Result};
use crate::protocol::{Event, Inbound, Request};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

type PendingMap = Arc<Mutex<HashMap<u64, Sender<std::result::Result<Value, String>>>>>;

/// Owns the `rns_bridge` Python subprocess and the request/response
/// correlation built on top of its stdin/stdout.
///
/// `call` takes `&self`: responses route back by id regardless of
/// arrival order, so unrelated calls never wait on each other — only
/// `stdin`/`next_id`, the state a concurrent `call` actually touches,
/// need synchronizing.
pub struct BridgeClient {
    child: Arc<Mutex<Child>>,
    stdin: Mutex<ChildStdin>,
    pending: PendingMap,
    next_id: AtomicU64,
    reader_dead: Arc<AtomicBool>,
    /// Unprompted events (announces, link/resource lifecycle) from the bridge.
    pub events: Receiver<Event>,
}

impl BridgeClient {
    /// Spawns `python3 -m rns_bridge.bridge` with cwd set to `net/`
    /// (parent of `rns_bridge/` and `net_rns_file_transfer/`) so the
    /// module import resolves.
    pub fn spawn(net_dir: &std::path::Path) -> Result<Self> {
        let mut child = spawn_python(net_dir).map_err(FtError::Io)?;

        let stdin = take_pipe(child.stdin.take(), &mut child, "stdin")?;
        let stdout = take_pipe(child.stdout.take(), &mut child, "stdout")?;

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, event_rx) = channel();
        let child = Arc::new(Mutex::new(child));
        let reader_dead = Arc::new(AtomicBool::new(false));

        spawn_reader_thread(
            stdout,
            pending.clone(),
            event_tx,
            child.clone(),
            reader_dead.clone(),
        );

        Ok(Self {
            child,
            stdin: Mutex::new(stdin),
            pending,
            next_id: AtomicU64::new(0),
            reader_dead,
            events: event_rx,
        })
    }

    /// Sends a request and blocks until its response arrives or `timeout`
    /// elapses. Safe to call concurrently from multiple threads against the
    /// same `BridgeClient` — see the struct docs for why. Ties up the
    /// calling thread for the whole round trip; a caller juggling several
    /// requests at once from one thread wants [`BridgeClient::call_async`]
    /// instead.
    pub fn call(&self, cmd: &'static str, params: Value, timeout: Duration) -> Result<Value> {
        self.call_async(cmd, params)?.wait(timeout)
    }

    /// Sends a request without blocking for its response — pairs with
    /// [`PendingCall::wait`]/[`PendingCall::try_wait`]. [`BridgeClient::call`]
    /// is `call_async(..).wait(timeout)` for the common case; use this
    /// split form to have several requests in flight without dedicating
    /// one thread to each (e.g. polling `try_wait` on each of them from a
    /// single event loop, rather than blocking a thread per concurrent
    /// transfer).
    pub fn call_async(&self, cmd: &'static str, params: Value) -> Result<PendingCall> {
        if self.reader_dead.load(Ordering::SeqCst) {
            return Err(FtError::Protocol(
                "bridge reader thread exited; bridge is no longer usable".to_string(),
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;

        let (tx, rx) = channel();
        self.pending
            .lock()
            .map_err(|err| FtError::Protocol(format!("bridge pending map poisoned: {err}")))?
            .insert(id, tx);

        // A write failure must still remove the `pending` entry, or it leaks:
        // nothing else will ever call recv() on its Receiver.
        if let Err(err) = self.write_request(&Request { id, cmd, params }) {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            return Err(err);
        }

        Ok(PendingCall {
            id,
            cmd,
            rx,
            pending: self.pending.clone(),
        })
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
        fail_all_pending(&self.pending, "bridge process was shut down");
    }
}

/// A request already sent to the bridge, not yet waited on —
/// [`BridgeClient::call_async`]'s result. Dropping one without calling
/// [`PendingCall::wait`]/[`PendingCall::try_wait`] removes its entry from
/// `BridgeClient`'s pending map (see `Drop` below), so a caller that
/// abandons a request mid-flight — rather than always eventually calling
/// `wait`/`try_wait` to completion — can't grow the map without bound. If
/// the bridge's response does still arrive afterward, `handle_bridge_line`
/// just finds no entry to correlate it to and drops it on the floor.
pub struct PendingCall {
    id: u64,
    cmd: &'static str,
    rx: Receiver<std::result::Result<Value, String>>,
    pending: PendingMap,
}

impl PendingCall {
    /// Blocks until the response arrives or `timeout` elapses — same
    /// semantics as [`BridgeClient::call`]'s all-in-one blocking wait.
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
                    "bridge dropped the pending response channel for {}",
                    self.cmd
                )))
            }
        }
    }

    /// Non-blocking: `Ok(None)` if the response hasn't arrived yet, so a
    /// caller can poll several `PendingCall`s from one thread instead of
    /// dedicating a thread to each one's [`PendingCall::wait`].
    pub fn try_wait(&self) -> Result<Option<Value>> {
        match self.rx.try_recv() {
            Ok(Ok(result)) => Ok(Some(result)),
            Ok(Err(msg)) => Err(FtError::Protocol(format!(
                "bridge error for {}: {msg}",
                self.cmd
            ))),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(FtError::Protocol(format!(
                "bridge dropped the pending response channel for {}",
                self.cmd
            ))),
        }
    }
}

/// Guarantees `pending`'s growth is bounded by "currently in-flight
/// requests," regardless of whether the caller ever calls
/// [`PendingCall::wait`]/[`PendingCall::try_wait`] to completion. Runs on
/// every drop, including after `wait` consumes `self` — by then the entry
/// is normally already gone (`wait`/`try_wait` remove it themselves on
/// every path that observes it: `handle_bridge_line` on a real response,
/// `wait` on timeout), so this is typically a harmless no-op second
/// removal (`HashMap::remove` on an absent key just returns `None`), not a
/// double free or a re-lock of anything still held — `wait`/`try_wait`
/// never hold `pending`'s lock past their own return. The one path where
/// this is load-bearing is a `PendingCall` dropped without ever being
/// waited on at all.
impl Drop for PendingCall {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&self.id);
        }
    }
}

/// Sends `message` as an error to every request still waiting on a
/// response, and forgets it. Without this, a thread blocked in `call`'s
/// `recv_timeout` at the moment the bridge is killed or crashes has no
/// way to learn the transport is already gone, and simply waits out the
/// rest of its timeout (10-20s) before erroring, even though the outcome
/// was already decided.
fn fail_all_pending(pending: &PendingMap, message: &str) {
    let Ok(mut pending) = pending.lock() else {
        return;
    };
    for (_, tx) in pending.drain() {
        let _ = tx.send(Err(message.to_string()));
    }
}

impl Drop for BridgeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Takes `pipe` or, if it's `None`, kills `child` and returns a
/// `Protocol` error naming which pipe was missing.
///
/// `Child::drop` only closes our pipe handles, it doesn't kill the
/// process — a missing pipe here must kill it explicitly or it leaks.
fn take_pipe<T>(pipe: Option<T>, child: &mut Child, which: &str) -> Result<T> {
    pipe.ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        FtError::Protocol(format!("bridge {which} pipe was not created"))
    })
}

/// Tries `python3` first on Unix, and `python` first on Windows — on
/// Windows 10/11 with a python.org install, `python3` resolves to the
/// Microsoft Store `WindowsApps\python3.exe` stub whose `spawn()` succeeds
/// and immediately exits with code 9009 instead of falling through.
fn spawn_python(net_dir: &std::path::Path) -> std::io::Result<Child> {
    let interpreters = if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    };
    let mut last_err = None;
    for interpreter in interpreters {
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

const MAX_BRIDGE_LINE_BYTES: usize = 1024 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take(MAX_BRIDGE_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_BRIDGE_LINE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bridge stdout line exceeded maximum size",
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn spawn_reader_thread(
    stdout: std::process::ChildStdout,
    pending: PendingMap,
    events: Sender<Event>,
    child: Arc<Mutex<Child>>,
    reader_dead: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut abnormal_error = false;
        loop {
            match read_bounded_line(&mut reader) {
                Ok(Some(line)) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if !handle_bridge_line(&line, &pending, &events) {
                        abnormal_error = true;
                        break; // pending map poisoned; no point continuing
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    log::warn!("bridge stdout read error: {err}");
                    abnormal_error = true;
                    break;
                }
            }
        }
        log::warn!("bridge stdout closed; process likely exited");
        reader_dead.store(true, Ordering::SeqCst);
        fail_all_pending(&pending, "bridge process exited unexpectedly");
        // Reap (and kill if the reader exited abnormally while the child
        // is still alive, e.g. overlong stdout line or poisoned map).
        if let Ok(mut child) = child.lock() {
            if abnormal_error {
                let _ = child.kill();
                let _ = child.wait();
            } else {
                let _ = child.try_wait();
            }
        }
    });
}

/// Parses and dispatches one line of the bridge's stdout. Returns `false`
/// if the pending-request map was poisoned, telling the caller to stop
/// reading rather than process further lines against a dead map.
fn handle_bridge_line(line: &str, pending: &PendingMap, events: &Sender<Event>) -> bool {
    match serde_json::from_str::<Inbound>(line) {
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
                return true;
            };
            let mut pending = match pending.lock() {
                Ok(pending) => pending,
                Err(err) => {
                    log::warn!("bridge pending map was poisoned: {err}");
                    return false;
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
    true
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

        fail_all_pending(&pending, "bridge process exited unexpectedly");

        assert_eq!(
            rx1.recv().unwrap(),
            Err("bridge process exited unexpectedly".to_string())
        );
        assert_eq!(
            rx2.recv().unwrap(),
            Err("bridge process exited unexpectedly".to_string())
        );
        assert!(
            pending.lock().unwrap().is_empty(),
            "a notified request must not still be tracked as pending"
        );
    }

    #[test]
    fn fail_all_pending_on_an_empty_map_is_a_no_op() {
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        fail_all_pending(&pending, "unused");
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
    fn try_wait_returns_none_until_the_response_arrives() {
        let (call, tx) = pending_call_with(1);

        assert_eq!(call.try_wait().unwrap(), None);

        tx.send(Ok(serde_json::json!({"ok": true}))).unwrap();
        assert_eq!(
            call.try_wait().unwrap(),
            Some(serde_json::json!({"ok": true}))
        );
    }

    #[test]
    fn try_wait_surfaces_a_bridge_error() {
        let (call, tx) = pending_call_with(1);
        tx.send(Err("boom".to_string())).unwrap();

        let err = call.try_wait().unwrap_err();
        assert!(matches!(err, FtError::Protocol(msg) if msg.contains("boom")));
    }

    #[test]
    fn wait_times_out_and_removes_itself_from_the_pending_map() {
        let (call, _tx) = pending_call_with(1);
        let pending = call.pending.clone();

        let err = call.wait(Duration::from_millis(10));

        assert!(matches!(err, Err(FtError::Timeout("test.cmd"))));
        assert!(
            !pending.lock().unwrap().contains_key(&1),
            "a timed-out call must not linger in the pending map"
        );
    }

    #[test]
    fn wait_returns_the_response_once_sent() {
        let (call, tx) = pending_call_with(1);
        tx.send(Ok(serde_json::json!(42))).unwrap();

        assert_eq!(
            call.wait(Duration::from_secs(1)).unwrap(),
            serde_json::json!(42)
        );
    }

    #[test]
    fn dropping_a_pending_call_without_waiting_removes_it_from_the_pending_map() {
        let (call, _tx) = pending_call_with(1);
        let pending = call.pending.clone();
        assert!(pending.lock().unwrap().contains_key(&1));

        drop(call);

        assert!(
            !pending.lock().unwrap().contains_key(&1),
            "an abandoned call must not linger in the pending map forever"
        );
    }

    #[test]
    fn drop_after_a_timed_out_wait_does_not_panic_on_the_already_removed_entry() {
        // `wait`'s timeout path already removes the entry itself; `Drop`
        // then runs on top when `self` goes out of scope at the end of
        // `wait`. This must be a harmless no-op, not a double-remove panic
        // or a re-lock of anything `wait` still held.
        let (call, _tx) = pending_call_with(1);
        let pending = call.pending.clone();

        let err = call.wait(Duration::from_millis(10));

        assert!(matches!(err, Err(FtError::Timeout("test.cmd"))));
        assert!(!pending.lock().unwrap().contains_key(&1));
    }

    #[test]
    fn drop_after_try_wait_observes_a_response_is_a_harmless_no_op() {
        // Once `handle_bridge_line` (simulated here by inserting straight
        // into the channel and separately removing from `pending`, since
        // this test doesn't run a real reader thread) has already removed
        // the entry, `Drop` finding nothing left to remove must not panic
        // or otherwise misbehave.
        let (call, tx) = pending_call_with(1);
        let pending = call.pending.clone();
        tx.send(Ok(serde_json::json!(42))).unwrap();
        pending.lock().unwrap().remove(&1);

        assert_eq!(call.try_wait().unwrap(), Some(serde_json::json!(42)));
        drop(call);

        assert!(!pending.lock().unwrap().contains_key(&1));
    }

    #[test]
    fn wait_returns_protocol_error_when_channel_disconnects() {
        let (call, tx) = pending_call_with(7);
        call.pending.lock().unwrap().remove(&7);
        drop(tx);
        let err = call.wait(Duration::from_secs(1));
        assert!(matches!(err, Err(FtError::Protocol(_))));
    }

    #[test]
    fn read_bounded_line_rejects_overlong_line() {
        let overlong = vec![b'a'; MAX_BRIDGE_LINE_BYTES + 10];
        let mut cursor = BufReader::new(std::io::Cursor::new(overlong));
        assert!(read_bounded_line(&mut cursor).is_err());
    }
}

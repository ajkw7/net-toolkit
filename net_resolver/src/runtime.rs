//! Shared Tokio runtime bridge for running async HTTP/2, HTTP/3, and DoQ
//! transports behind this crate's synchronous public API.

use crate::error::ResolverError;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinSet;

static SHARED_RUNTIME: OnceLock<Runtime> = OnceLock::new();

fn get_or_init_runtime() -> Result<&'static Runtime, ResolverError> {
    if let Some(rt) = SHARED_RUNTIME.get() {
        return Ok(rt);
    }
    let rt = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| ResolverError::Quic(format!("failed to initialize async runtime: {e}")))?;
    if let Err(unused) = SHARED_RUNTIME.set(rt) {
        // Another thread was faster. Simply dropping a runtime panics if
        // the caller is inside one.
        unused.shutdown_background();
    }
    SHARED_RUNTIME
        .get()
        .ok_or_else(|| ResolverError::Quic("async runtime unavailable".to_string()))
}

/// Runs `future` to completion on the shared Tokio runtime.
///
/// If the caller is already inside a Tokio runtime (where calling
/// `Runtime::block_on` directly would panic), the shared runtime is entered
/// from a scoped OS thread instead. Always using the shared runtime lets
/// connections finish closing after `future` has returned its answer.
///
/// # Errors
/// Returns [`ResolverError::Quic`] if runtime initialization fails or
/// the scoped worker thread terminates unexpectedly.
pub(crate) fn block_on<F, T>(future: F) -> Result<T, ResolverError>
where
    F: Future<Output = Result<T, ResolverError>> + Send,
    T: Send,
{
    let rt = get_or_init_runtime()?;
    if Handle::try_current().is_err() {
        return rt.block_on(future);
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, move || rt.block_on(future))
            .map_err(|e| ResolverError::Quic(format!("failed to start a worker thread: {e}")))?
            .join()
            .map_err(|_| ResolverError::Quic("async worker thread panicked".to_string()))?
    })
}

/// How long an attempt gets before the next address is tried alongside it
/// (RFC 8305 §8 recommends 250 ms).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Connects to whichever of `addrs` answers first. They are started in
/// order, each one as soon as the previous has failed or has been silent
/// for [`ATTEMPT_DELAY`], so a dead address can't use up the deadline.
///
/// # Errors
/// Returns the last error if every address failed, or `None` without one.
pub(crate) async fn connect_any<T, E, Fut>(
    addrs: &[SocketAddr],
    mut connect: impl FnMut(SocketAddr) -> Fut,
) -> Result<T, Option<E>>
where
    Fut: Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    let mut attempts = JoinSet::new();
    let mut waiting = addrs.iter().copied();
    let mut last_err = None;
    loop {
        if let Some(addr) = waiting.next() {
            attempts.spawn(connect(addr));
        } else if attempts.is_empty() {
            return Err(last_err);
        }
        tokio::select! {
            Some(result) = attempts.join_next() => match result {
                Ok(Ok(connected)) => return Ok(connected),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {}
            },
            () = tokio::time::sleep(ATTEMPT_DELAY), if waiting.len() > 0 => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_use_may_come_from_several_runtimes_at_once() {
        // Only one of them can create it; the others discard theirs.
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let rt = Builder::new_current_thread().build().unwrap();
                    rt.block_on(async { block_on(async { Ok(()) }).unwrap() });
                });
            }
        });
    }
}

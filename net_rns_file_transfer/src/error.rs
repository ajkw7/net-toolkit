use thiserror::Error;

/// Errors returned by this crate's public API.
#[derive(Debug, Error)]
pub enum FtError {
    /// An I/O error spawning the bridge or reading/writing its pipes.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// The bridge sent a message that didn't match the expected wire shape.
    #[error("malformed bridge message: {0}")]
    Protocol(String),

    /// A blocking call to the bridge didn't get a response within its deadline.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),

    /// A destination hash argument was not valid hex.
    #[error("destination hash '{0}' is not valid hex")]
    BadDestinationHash(String),
}

/// This crate's result type, aliasing [`FtError`] as the error type.
pub type Result<T> = std::result::Result<T, FtError>;

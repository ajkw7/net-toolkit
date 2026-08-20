//! Opening a real OS serial port, shared by every serial-attached driver
//! (AT/Spinel/EZSP/HCI).

use std::io::{ErrorKind, Read};
use std::time::Duration;

use crate::error::SerialDriverError;

/// [`serialport::SerialPort`] already implements `Read + Write`, so drivers
/// use it directly instead of a redundant wrapper trait.
pub type BoxedPort = Box<dyn serialport::SerialPort>;

/// Opens the serial port at `path` with the given baud rate and read timeout.
pub fn open(path: &str, baud: u32, timeout: Duration) -> Result<BoxedPort, SerialDriverError> {
    serialport::new(path, baud)
        .timeout(timeout)
        .open()
        .map_err(|e| SerialDriverError::PortOpenFailed(e.to_string()))
}

/// Shared by every serial-attached driver's read path: a timed-out or
/// would-block read means the device just has nothing to say yet, not a
/// broken transport, so it maps to `Timeout` rather than `CommandFailed`.
pub(crate) fn map_io_err(e: std::io::Error) -> SerialDriverError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => SerialDriverError::Timeout,
        _ => SerialDriverError::CommandFailed(e.to_string()),
    }
}

/// Reads exactly one byte, treating a zero-byte read (the transport
/// returning EOF/no data without an `io::Error`) as a timeout too.
pub(crate) fn read_byte<T: Read>(io: &mut T) -> Result<u8, SerialDriverError> {
    let mut byte = [0u8; 1];
    let n = io.read(&mut byte).map_err(map_io_err)?;
    if n == 0 {
        return Err(SerialDriverError::Timeout);
    }
    Ok(byte[0])
}

#[cfg(test)]
pub(crate) mod mock {
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};

    pub struct MockTransport {
        pub inbound: VecDeque<u8>,
        pub outbound: Vec<u8>,
    }

    impl MockTransport {
        pub fn new(inbound: &[u8]) -> Self {
            Self {
                inbound: inbound.iter().copied().collect(),
                outbound: Vec::new(),
            }
        }
    }

    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inbound.len().min(buf.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.inbound.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.outbound.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

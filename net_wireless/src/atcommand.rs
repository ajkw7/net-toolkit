//! 3GPP TS 27.007-style AT command transport: send a command line, collect
//! intermediate response lines up to the final result code (`OK`/`ERROR`/
//! `+CME ERROR`/`+CMS ERROR`). Shared by [`cellular`](crate::cellular) and
//! [`satellite`](crate::satellite) — virtually every cellular and Iridium
//! SBD modem speaks this same line-oriented control protocol regardless of
//! radio generation.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::serial_transport::read_byte;

/// Bounds on one response so a chatty/faulty/malicious device can't grow
/// `buf`/`lines` without bound instead of ever reaching a final result code.
const MAX_LINE_LEN: usize = 4096;
const MAX_RESPONSE_LINES: usize = 256;

/// A fixed, statically-provable upper bound on how many bytes
/// `read_response` will ever read for one response, independent of which
/// branch each byte takes (a stream of nothing but `\r` hits neither the
/// line-length nor line-count check, so the loop itself needs its own cap).
const MAX_RESPONSE_BYTES: u32 = 65536;

/// A line-oriented AT command session over a `Read + Write` transport.
pub struct AtCommand<T> {
    io: T,
}

impl<T: Read + Write> AtCommand<T> {
    /// Wraps an already-open transport in an AT command session.
    pub fn new(io: T) -> Self {
        Self { io }
    }

    /// Sends `cmd` and returns its intermediate response lines, once the
    /// final result code (`OK`) is seen.
    pub fn send(&mut self, cmd: &str) -> Result<Vec<String>, SerialDriverError> {
        if cmd.contains(['\r', '\n']) {
            return Err(SerialDriverError::Malformed(
                "AT command must not contain embedded CR/LF".into(),
            ));
        }
        write!(self.io, "{cmd}\r\n")
            .map_err(|e| SerialDriverError::CommandFailed(e.to_string()))?;
        self.io
            .flush()
            .map_err(|e| SerialDriverError::CommandFailed(e.to_string()))?;
        self.read_response()
    }

    fn read_response(&mut self) -> Result<Vec<String>, SerialDriverError> {
        let mut lines = Vec::new();
        let mut buf = Vec::new();
        for _ in 0..MAX_RESPONSE_BYTES {
            match read_byte(&mut self.io)? {
                b'\r' => {}
                b'\n' => {
                    let line = String::from_utf8_lossy(&buf).trim().to_string();
                    buf.clear();
                    if line.is_empty() {
                        continue;
                    }
                    if line == "OK" {
                        return Ok(lines);
                    }
                    if line == "ERROR"
                        || line.starts_with("+CME ERROR")
                        || line.starts_with("+CMS ERROR")
                    {
                        return Err(SerialDriverError::CommandFailed(line));
                    }
                    if lines.len() >= MAX_RESPONSE_LINES {
                        return Err(SerialDriverError::Malformed(
                            "response exceeded maximum line count".into(),
                        ));
                    }
                    lines.push(line);
                }
                b => {
                    if buf.len() >= MAX_LINE_LEN {
                        return Err(SerialDriverError::Malformed(
                            "response line exceeded maximum length".into(),
                        ));
                    }
                    buf.push(b);
                }
            }
        }
        Err(SerialDriverError::Malformed(
            "response exceeded maximum total size".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    #[test]
    fn parses_intermediate_lines_up_to_ok() {
        let mut at = AtCommand::new(MockTransport::new(b"+CSQ: 20,99\r\nOK\r\n"));
        let lines = at.send("AT+CSQ").unwrap();
        assert_eq!(lines, vec!["+CSQ: 20,99".to_string()]);
    }

    #[test]
    fn plain_ok_with_no_intermediate_lines() {
        let mut at = AtCommand::new(MockTransport::new(b"OK\r\n"));
        assert_eq!(at.send("AT").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn error_result_code_is_an_error() {
        let mut at = AtCommand::new(MockTransport::new(b"ERROR\r\n"));
        assert!(matches!(
            at.send("AT+BOGUS"),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn cme_error_is_an_error() {
        let mut at = AtCommand::new(MockTransport::new(b"+CME ERROR: 10\r\n"));
        let err = at.send("AT+COPS?").unwrap_err();
        assert!(
            matches!(err, SerialDriverError::CommandFailed(msg) if msg.contains("+CME ERROR: 10"))
        );
    }

    #[test]
    fn incomplete_response_times_out() {
        let mut at = AtCommand::new(MockTransport::new(b"+CSQ: 20,99\r\n"));
        assert!(matches!(at.send("AT+CSQ"), Err(SerialDriverError::Timeout)));
    }

    #[test]
    fn writes_the_command_line_with_cr_lf() {
        let mut transport = MockTransport::new(b"OK\r\n");
        let mut at = AtCommand::new(&mut transport);
        at.send("AT+CGMI").unwrap();
        assert_eq!(transport.outbound, b"AT+CGMI\r\n");
    }

    #[test]
    fn rejects_command_with_embedded_crlf() {
        let mut at = AtCommand::new(MockTransport::new(b"OK\r\n"));
        assert!(matches!(
            at.send("AT+SBDWT=hi\r\nAT+INJECTED"),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn overlong_line_is_rejected_instead_of_growing_unbounded() {
        let mut garbage = vec![b'a'; MAX_LINE_LEN + 1];
        garbage.extend_from_slice(b"\r\nOK\r\n");
        let mut at = AtCommand::new(MockTransport::new(&garbage));
        assert!(matches!(
            at.send("AT"),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn cr_flood_with_no_line_terminator_does_not_loop_forever() {
        let garbage = vec![b'\r'; (MAX_RESPONSE_BYTES + 10) as usize];
        let mut at = AtCommand::new(MockTransport::new(&garbage));
        assert!(matches!(
            at.send("AT"),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn too_many_lines_is_rejected_instead_of_growing_unbounded() {
        let mut garbage = Vec::new();
        for _ in 0..=MAX_RESPONSE_LINES {
            garbage.extend_from_slice(b"+URC: noise\r\n");
        }
        garbage.extend_from_slice(b"OK\r\n");
        let mut at = AtCommand::new(MockTransport::new(&garbage));
        assert!(matches!(
            at.send("AT"),
            Err(SerialDriverError::Malformed(_))
        ));
    }
}

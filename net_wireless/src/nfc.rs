//! NFC and RFID via PC/SC — the same host-side reader interface (WinSCard
//! on Windows, the PCSC framework on macOS, pcsclite/pcscd on Linux) covers
//! both: a contactless smart-card reader (ACR122U, PN532-over-CCID, ...)
//! looks identical to PC/SC whether the tag on it is an NFC tag or an RFID
//! card, so one real backend serves both modes.

use std::ffi::CString;

use pcsc::{Card, Context, MAX_BUFFER_SIZE, Protocols, Scope, ShareMode};

use crate::error::ShortRangeError;

fn backend_err(e: pcsc::Error) -> ShortRangeError {
    ShortRangeError::Backend(e.to_string())
}

/// A PC/SC-backed handle for enumerating and talking to contactless readers.
pub struct ContactlessReader {
    ctx: Context,
}

impl ContactlessReader {
    /// Connects to the host's PC/SC resource manager. Fails with
    /// [`ShortRangeError::Unavailable`] if it isn't running (e.g. pcscd
    /// isn't installed/started on Linux) — the honest outcome, not a panic.
    pub fn new() -> Result<Self, ShortRangeError> {
        let ctx = Context::establish(Scope::User).map_err(|_| ShortRangeError::Unavailable)?;
        Ok(Self { ctx })
    }

    /// Lists the names of PC/SC readers currently attached to the host.
    pub fn list_readers(&self) -> Result<Vec<String>, ShortRangeError> {
        let names = self.ctx.list_readers_owned().map_err(backend_err)?;
        Ok(names
            .into_iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect())
    }

    fn connect(&self, reader_name: &str) -> Result<Card, ShortRangeError> {
        let name = CString::new(reader_name).map_err(|_| ShortRangeError::DeviceNotFound)?;
        self.ctx
            .connect(&name, ShareMode::Shared, Protocols::ANY)
            .map_err(|_| ShortRangeError::DeviceNotFound)
    }

    /// Sends a raw APDU to the card/tag on `reader_name` and returns the
    /// full response, status word included.
    pub fn transceive(&self, reader_name: &str, apdu: &[u8]) -> Result<Vec<u8>, ShortRangeError> {
        let card = self.connect(reader_name)?;
        let mut recv = [0u8; MAX_BUFFER_SIZE];
        let resp = card.transmit(apdu, &mut recv).map_err(backend_err)?;
        Ok(resp.to_vec())
    }

    /// Reads the tag/card's UID via the standard PC/SC "Get Data" pseudo-APDU
    /// (`FF CA 00 00 00`) used for contactless UID retrieval.
    pub fn read_uid(&self, reader_name: &str) -> Result<Vec<u8>, ShortRangeError> {
        let resp = self.transceive(reader_name, &[0xFF, 0xCA, 0x00, 0x00, 0x00])?;
        if resp.len() < 2 {
            return Err(ShortRangeError::Backend("short APDU response".into()));
        }
        let (uid, status) = resp.split_at(resp.len() - 2);
        if status != [0x90, 0x00] {
            let &[s0, s1] = status else {
                unreachable!("split_at(resp.len() - 2) guarantees status.len() == 2")
            };
            return Err(ShortRangeError::Backend(format!(
                "card status {s0:02X}{s1:02X}"
            )));
        }
        Ok(uid.to_vec())
    }
}

//! Writes captured frames to a classic libpcap (`.pcap`) file — the
//! format `tcpdump`/`Wireshark`/`tshark` all read natively, so a
//! capture from this tool can be handed to those for deeper analysis
//! instead of being locked into netsniffer's own text output. See
//! [`crate::pcapng`] for the newer container format modern Wireshark
//! prefers; both are real, independent writers/readers, not one
//! emulating the other.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

/// LINKTYPE_ETHERNET — every frame this tool captures starts with an
/// Ethernet header (see `ethernet.rs`), so this is the one link-layer
/// type a `.pcap`/`.pcapng` from this tool ever needs to declare.
/// `pub(crate)`: shared with `pcapng`, which writes/expects the same value.
pub(crate) const LINKTYPE_ETHERNET: u32 = 1;

/// Frames longer than this are truncated before being written, mirroring
/// libpcap's own `snaplen` concept — keeps a capture on a busy link
/// from growing unboundedly on jumbo frames while still recording every
/// packet's header. `pub(crate)`: shared with `pcapng`.
pub(crate) const SNAPLEN: u32 = 65_535;

/// Writer for a classic libpcap-format capture file.
pub struct PcapWriter {
    file: BufWriter<File>,
}

impl PcapWriter {
    /// Creates `path` (truncating if it already exists) and writes the
    /// 24-byte global header. Runs before privileges are dropped, so on
    /// Unix a pre-planted symlink at `path` is refused rather than
    /// followed.
    pub fn create(path: &Path) -> Result<Self> {
        let file =
            open_new(path).with_context(|| format!("creating pcap file {}", path.display()))?;
        let mut file = BufWriter::new(file);

        // Classic pcap global header, all little-endian — 0xa1b2c3d4
        // (not byte-swapped 0xd4c3b2a1) is the magic readers use to detect that.
        file.write_all(&0xa1b2c3d4u32.to_le_bytes())?;
        file.write_all(&2u16.to_le_bytes())?; // version_major
        file.write_all(&4u16.to_le_bytes())?; // version_minor
        file.write_all(&0i32.to_le_bytes())?; // thiszone (UTC)
        file.write_all(&0u32.to_le_bytes())?; // sigfigs (unused, always 0)
        file.write_all(&SNAPLEN.to_le_bytes())?;
        file.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;

        Ok(Self { file })
    }

    /// Appends one captured frame's record: a 16-byte per-packet header
    /// (timestamp, captured length, original length) followed by the
    /// (possibly snaplen-truncated) frame bytes.
    pub fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        let captured = frame
            .get(..frame.len().min(SNAPLEN as usize))
            .expect("min(_, frame.len()) is always <= frame.len()");
        debug_assert!(
            captured.len() <= SNAPLEN as usize && captured.len() <= frame.len(),
            "captured length must never exceed snaplen or the original frame length"
        );

        self.file.write_all(&(now.as_secs() as u32).to_le_bytes())?;
        self.file.write_all(&now.subsec_micros().to_le_bytes())?;
        self.file
            .write_all(&(captured.len() as u32).to_le_bytes())?;
        self.file.write_all(&(frame.len() as u32).to_le_bytes())?;
        self.file.write_all(captured)?;

        Ok(())
    }

    /// Flushes buffered writes to disk. Called explicitly at shutdown
    /// rather than relying solely on `Drop`, since `BufWriter::drop`
    /// discards any flush error instead of surfacing it — silently
    /// losing the tail of a capture on a full disk would defeat the
    /// entire point of writing one.
    pub fn flush(&mut self) -> Result<()> {
        self.file.flush().context("flushing pcap file")
    }
}

/// One record read back from a `.pcap` file, with its original
/// per-packet header fields (capture timestamp, and original length in
/// case the frame was snaplen-truncated when written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapRecord {
    /// Capture timestamp, seconds since the Unix epoch.
    pub ts_secs: u32,
    /// Capture timestamp, microseconds component.
    pub ts_micros: u32,
    /// The frame bytes as actually captured (may be shorter than `original_len`).
    pub captured: Vec<u8>,
    /// The frame's length before any snaplen truncation.
    pub original_len: u32,
}

/// Reader for a classic libpcap-format capture file — the counterpart
/// to [`PcapWriter`], for dissecting a previously-written (or
/// externally supplied) `.pcap` instead of only a live interface.
/// Generic over any [`Read`] (not just a file) so it can be pointed at
/// an in-memory buffer — e.g. `&[u8]` — as well as [`PcapReader::open`]'s
/// file path.
pub struct PcapReader<R> {
    reader: R,
    /// File was written big-endian (magic read byte-swapped).
    big_endian: bool,
    /// Timestamps carry nanoseconds (magic `0xa1b23c4d`) rather than micros.
    nanos: bool,
    /// Largest per-record captured length accepted: the file's own
    /// declared snaplen (tcpdump's default is 262144, above this tool's
    /// own `SNAPLEN`), clamped to a hard cap so a corrupt length can't
    /// force a huge allocation.
    max_incl_len: u32,
}

/// Hard cap on a single record's captured length (16 MiB).
pub(crate) const MAX_RECORD_LEN: u32 = 1 << 24;

impl PcapReader<BufReader<File>> {
    /// Opens `path` and validates its 24-byte global header (see
    /// [`PcapReader::from_reader`] for the accepted variants).
    pub fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening pcap file {}", path.display()))?;
        Self::from_reader(BufReader::new(file))
            .with_context(|| format!("reading pcap file {}", path.display()))
    }
}

impl<R: Read> PcapReader<R> {
    /// Validates `reader`'s 24-byte global header the same way
    /// [`PcapReader::open`] does, for a source that isn't a file (a
    /// network stream, an in-memory buffer, fuzzer input, ...). Accepts
    /// classic pcap in either byte order, with microsecond or
    /// nanosecond timestamps; only `LINKTYPE_ETHERNET` is supported.
    pub fn from_reader(mut reader: R) -> Result<Self> {
        let mut header = [0u8; 24];
        reader
            .read_exact(&mut header)
            .context("reading pcap global header")?;

        let (big_endian, nanos) = match u32_le_at(&header, 0) {
            0xa1b2_c3d4 => (false, false),
            0xa1b2_3c4d => (false, true),
            0xd4c3_b2a1 => (true, false),
            0x4d3c_b2a1 => (true, true),
            magic => bail!("not a classic pcap stream (magic {magic:#010x})"),
        };
        let field = |offset: usize| {
            let raw = u32_le_at(&header, offset);
            if big_endian { raw.swap_bytes() } else { raw }
        };

        let linktype = field(20);
        if linktype != LINKTYPE_ETHERNET {
            bail!(
                "stream uses linktype {linktype}; only LINKTYPE_ETHERNET ({LINKTYPE_ETHERNET}) is supported"
            );
        }
        let max_incl_len = field(16).clamp(SNAPLEN, MAX_RECORD_LEN);

        Ok(Self {
            reader,
            big_endian,
            nanos,
            max_incl_len,
        })
    }

    /// Reads the next record, or `None` at a clean end-of-file (no
    /// partial record header pending). A header cut off partway is an
    /// error, not a silent end of the capture.
    pub fn next_record(&mut self) -> Result<Option<PcapRecord>> {
        let mut header = [0u8; 16];
        let mut filled = 0;
        while filled < header.len() {
            let slice = header.get_mut(filled..).unwrap_or_default();
            match self.reader.read(slice) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("reading pcap record header"),
            }
        }
        if filled == 0 {
            return Ok(None);
        }
        if filled < header.len() {
            bail!("truncated pcap record header ({filled} of 16 bytes)");
        }

        let field = |offset: usize| {
            let raw = u32_le_at(&header, offset);
            if self.big_endian {
                raw.swap_bytes()
            } else {
                raw
            }
        };
        let ts_secs = field(0);
        let ts_sub = field(4);
        let ts_micros = if self.nanos { ts_sub / 1000 } else { ts_sub };
        let incl_len = field(8);
        let original_len = field(12);

        if incl_len > self.max_incl_len {
            bail!(
                "pcap record captured length {incl_len} exceeds the limit {}; file may be corrupt",
                self.max_incl_len
            );
        }

        let mut captured = Vec::with_capacity((incl_len as usize).min(65_536));
        self.reader
            .by_ref()
            .take(u64::from(incl_len))
            .read_to_end(&mut captured)
            .context("reading pcap record data (truncated stream?)")?;
        if captured.len() != incl_len as usize {
            bail!(
                "truncated pcap record data ({} of {incl_len} bytes)",
                captured.len()
            );
        }

        Ok(Some(PcapRecord {
            ts_secs,
            ts_micros,
            captured,
            original_len,
        }))
    }
}

/// Reads a little-endian `u32` from `header[offset..offset+4]`. `header`
/// is always one of this module's (or `pcapng`'s, which shares this
/// helper) fixed-size record/global-header arrays and `offset` a
/// compile-time-constant field position, so the range is provably in
/// bounds — the `expect` documents that instead of threading
/// `Option`/`?` through callers that can never see `None`.
pub(crate) fn u32_le_at(header: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        header
            .get(offset..offset + 4)
            .and_then(|s| s.try_into().ok())
            .expect("offset is a valid field position within a fixed-size header"),
    )
}

impl<R: Read> Iterator for PcapReader<R> {
    type Item = Result<PcapRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().transpose()
    }
}

/// Creates `path` (truncating if it already exists), refusing to follow
/// a pre-planted symlink on Unix. `pub(crate)`: shared with `pcapng`,
/// which needs the same guarantee.
#[cfg(unix)]
pub(crate) fn open_new(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_new(path: &Path) -> std::io::Result<File> {
    File::create(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_well_formed_global_header_and_one_record() {
        let path =
            std::env::temp_dir().join(format!("net_sniffer_pcap_test_{}.pcap", std::process::id()));

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
            writer.flush().unwrap();
        }

        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(data.len(), 24 + 16 + 4);
        assert_eq!(data.get(0..4).unwrap(), &0xa1b2c3d4u32.to_le_bytes());
        assert_eq!(data.get(20..24).unwrap(), &LINKTYPE_ETHERNET.to_le_bytes());

        let incl_len = u32::from_le_bytes(data.get(32..36).unwrap().try_into().unwrap());
        let orig_len = u32::from_le_bytes(data.get(36..40).unwrap().try_into().unwrap());
        assert_eq!(incl_len, 4);
        assert_eq!(orig_len, 4);
        assert_eq!(data.get(40..44).unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn truncates_frames_longer_than_snaplen() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_snaplen_test_{}.pcap",
            std::process::id()
        ));

        let oversized = vec![0xaa; SNAPLEN as usize + 100];

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&oversized).unwrap();
            writer.flush().unwrap();
        }

        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let incl_len = u32::from_le_bytes(data.get(32..36).unwrap().try_into().unwrap());
        let orig_len = u32::from_le_bytes(data.get(36..40).unwrap().try_into().unwrap());
        assert_eq!(incl_len, SNAPLEN);
        assert_eq!(orig_len, oversized.len() as u32);
    }

    #[test]
    fn reader_round_trips_every_record_a_writer_wrote() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_roundtrip_test_{}.pcap",
            std::process::id()
        ));

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
            writer.write_frame(&[0x01, 0x02, 0x03]).unwrap();
            writer.flush().unwrap();
        }

        let mut reader = PcapReader::open(&path).unwrap();
        let first = reader.next_record().unwrap().unwrap();
        let second = reader.next_record().unwrap().unwrap();
        let end = reader.next_record().unwrap();

        std::fs::remove_file(&path).ok();

        assert_eq!(first.captured, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(first.original_len, 4);
        assert_eq!(second.captured, vec![0x01, 0x02, 0x03]);
        assert_eq!(second.original_len, 3);
        assert!(end.is_none());
    }

    #[test]
    fn reader_iterates_records_in_order() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_iter_test_{}.pcap",
            std::process::id()
        ));

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&[1]).unwrap();
            writer.write_frame(&[2]).unwrap();
            writer.write_frame(&[3]).unwrap();
            writer.flush().unwrap();
        }

        let reader = PcapReader::open(&path).unwrap();
        let records: Vec<Vec<u8>> = reader.map(|r| r.unwrap().captured).collect();

        std::fs::remove_file(&path).ok();

        assert_eq!(records, vec![vec![1], vec![2], vec![3]]);
    }

    /// A one-record pcap stream built by hand in the requested byte order
    /// and timestamp resolution (as other tools — and big-endian hosts —
    /// write them).
    fn foreign_pcap(big_endian: bool, nanos: bool, snaplen: u32, frame: &[u8]) -> Vec<u8> {
        let w = |v: u32| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let w16 = |v: u16| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let magic: u32 = if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 };
        let mut out = Vec::new();
        out.extend_from_slice(&w(magic));
        out.extend_from_slice(&w16(2));
        out.extend_from_slice(&w16(4));
        out.extend_from_slice(&w(0));
        out.extend_from_slice(&w(0));
        out.extend_from_slice(&w(snaplen));
        out.extend_from_slice(&w(LINKTYPE_ETHERNET));
        out.extend_from_slice(&w(1_700_000_000)); // ts_sec
        out.extend_from_slice(&w(if nanos { 123_456_789 } else { 123_456 }));
        out.extend_from_slice(&w(frame.len() as u32));
        out.extend_from_slice(&w(frame.len() as u32));
        out.extend_from_slice(frame);
        out
    }

    #[test]
    fn reader_accepts_big_endian_and_nanosecond_pcaps() {
        for (be, ns) in [(false, false), (false, true), (true, false), (true, true)] {
            let bytes = foreign_pcap(be, ns, 262_144, &[1, 2, 3]);
            let mut reader = PcapReader::from_reader(bytes.as_slice()).unwrap();
            let rec = reader.next_record().unwrap().unwrap();
            assert_eq!(rec.captured, vec![1, 2, 3], "be={be} ns={ns}");
            assert_eq!(rec.ts_secs, 1_700_000_000);
            assert_eq!(rec.ts_micros, 123_456, "be={be} ns={ns}");
            assert!(reader.next_record().unwrap().is_none());
        }
    }

    #[test]
    fn reader_accepts_records_up_to_the_files_own_snaplen() {
        let frame = vec![0u8; SNAPLEN as usize + 1000];
        let bytes = foreign_pcap(false, false, 262_144, &frame);
        let mut reader = PcapReader::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(
            reader.next_record().unwrap().unwrap().captured.len(),
            frame.len()
        );
    }

    #[test]
    fn reader_rejects_a_record_longer_than_the_declared_snaplen_floor() {
        // Default floor is SNAPLEN even if the header claims a smaller one.
        let frame = vec![0u8; SNAPLEN as usize + 1];
        let bytes = foreign_pcap(false, false, 100, &frame);
        let mut reader = PcapReader::from_reader(bytes.as_slice()).unwrap();
        assert!(reader.next_record().is_err());
    }

    #[test]
    fn reader_errors_on_a_partial_record_header_instead_of_ending_quietly() {
        let mut bytes = foreign_pcap(false, false, 65_535, &[1]);
        bytes.truncate(24 + 7); // 7 of the record's 16 header bytes
        let mut reader = PcapReader::from_reader(bytes.as_slice()).unwrap();
        assert!(reader.next_record().is_err());
    }

    #[test]
    fn reader_rejects_a_file_with_the_wrong_magic_number() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_badmagic_test_{}.pcap",
            std::process::id()
        ));

        std::fs::write(&path, [0u8; 24]).unwrap();

        let result = PcapReader::open(&path);
        std::fs::remove_file(&path).ok();

        assert!(result.is_err());
    }

    #[test]
    fn from_reader_reads_records_off_an_in_memory_buffer() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_from_reader_test_{}.pcap",
            std::process::id()
        ));

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&[7, 8, 9]).unwrap();
            writer.flush().unwrap();
        }

        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let mut reader = PcapReader::from_reader(bytes.as_slice()).unwrap();
        let record = reader.next_record().unwrap().unwrap();

        assert_eq!(record.captured, vec![7, 8, 9]);
    }

    #[test]
    fn reader_errors_instead_of_panicking_on_a_truncated_record() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcap_truncated_test_{}.pcap",
            std::process::id()
        ));

        {
            let mut writer = PcapWriter::create(&path).unwrap();
            writer.write_frame(&[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
            writer.flush().unwrap();
        }
        // Chop off the last 2 bytes of the (4-byte) captured data.
        let mut data = std::fs::read(&path).unwrap();
        data.truncate(data.len() - 2);
        std::fs::write(&path, &data).unwrap();

        let mut reader = PcapReader::open(&path).unwrap();
        let result = reader.next_record();

        std::fs::remove_file(&path).ok();

        assert!(result.is_err());
    }
}

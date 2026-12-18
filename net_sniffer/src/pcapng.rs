//! Writes/reads pcapng (Next Generation) capture files — the format
//! modern Wireshark/tshark prefer over classic pcap (see [`crate::pcap`]).
//! Minimal but interoperable: a Section Header Block, one Interface
//! Description Block, and Enhanced Packet Blocks — no Name Resolution,
//! Interface Statistics, or other optional block types this tool has
//! nothing to put in. Field layout, magic numbers, and the options TLV
//! format follow the pcapng spec (draft-ietf-opsawg-pcapng) directly,
//! verified bidirectionally against a real third-party implementation
//! (Scapy): [`PcapNgWriter`] output dissected correctly as `Ether/IP/UDP`
//! by `scapy.rdpcap`, and [`PcapNgReader`] correctly parsed a file
//! `scapy.utils.PcapNgWriter` wrote — not just this module's own
//! round-trip tests, which can't catch a bug both sides of a pair share.
//!
//! Scope, matching [`crate::pcap::PcapReader`]'s own stance: only
//! little-endian pcapng is read (the byte-order magic also defines a
//! *big*-endian variant, unhandled here). Multi-section little-endian
//! files reset interface IDs at each new Section Header Block as
//! specified by pcapng, and each Interface Description Block's own
//! `SnapLen` (clamped to `MAX_RECORD_LEN`, 16 MiB) is honored.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::pcap::{LINKTYPE_ETHERNET, MAX_RECORD_LEN, PcapRecord, SNAPLEN, open_new, u32_le_at};

const SHB_TYPE: u32 = 0x0A0D_0D0A;
const SHB_BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const IDB_TYPE: u32 = 0x0000_0001;
const EPB_TYPE: u32 = 0x0000_0006;

/// `opt_endofopt` (type 0, length 0): the empty options list every block
/// ends with, per the spec's requirement that writers always terminate
/// an option list this way.
const OPT_ENDOFOPT: [u8; 4] = [0, 0, 0, 0];

/// Writer for a pcapng-format capture file: a Section Header Block and
/// one Interface Description Block (`LINKTYPE_ETHERNET`) up front, then
/// one Enhanced Packet Block per [`PcapNgWriter::write_frame`] call.
pub struct PcapNgWriter {
    file: BufWriter<File>,
}

impl PcapNgWriter {
    /// Creates `path` (truncating if it already exists) and writes the
    /// Section Header and Interface Description blocks. Runs before
    /// privileges are dropped, so on Unix a pre-planted symlink at
    /// `path` is refused rather than followed (see `open_new`).
    pub fn create(path: &Path) -> Result<Self> {
        let file =
            open_new(path).with_context(|| format!("creating pcapng file {}", path.display()))?;
        let mut file = BufWriter::new(file);

        write_block(&mut file, SHB_TYPE, &section_header_block_body())?;
        write_block(&mut file, IDB_TYPE, &interface_description_block_body())?;

        Ok(Self { file })
    }

    /// Appends one captured frame as an Enhanced Packet Block, on
    /// interface 0 (the one Interface Description Block this writer
    /// emits), (possibly snaplen-truncated) the same way
    /// [`crate::pcap::PcapWriter::write_frame`] is.
    pub fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        write_block(&mut self.file, EPB_TYPE, &enhanced_packet_block_body(frame))
    }

    /// Flushes buffered writes to disk. Called explicitly at shutdown
    /// rather than relying solely on `Drop`, for the same reason as
    /// [`crate::pcap::PcapWriter::flush`]: `BufWriter::drop` discards a
    /// flush error instead of surfacing it.
    pub fn flush(&mut self) -> Result<()> {
        self.file.flush().context("flushing pcapng file")
    }
}

fn section_header_block_body() -> Vec<u8> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&SHB_BYTE_ORDER_MAGIC.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // major version
    body.extend_from_slice(&0u16.to_le_bytes()); // minor version
    body.extend_from_slice(&(-1i64).to_le_bytes()); // section length: unknown
    body.extend_from_slice(&OPT_ENDOFOPT);
    debug_assert_eq!(body.len() % 4, 0, "block body must be 4-byte aligned");
    body
}

fn interface_description_block_body() -> Vec<u8> {
    let mut body = Vec::with_capacity(12);
    let linktype = u16::try_from(LINKTYPE_ETHERNET)
        .expect("LINKTYPE_ETHERNET (1) always fits in the IDB's 16-bit LinkType field");
    body.extend_from_slice(&linktype.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&SNAPLEN.to_le_bytes());
    body.extend_from_slice(&OPT_ENDOFOPT);
    debug_assert_eq!(body.len() % 4, 0, "block body must be 4-byte aligned");
    body
}

fn enhanced_packet_block_body(frame: &[u8]) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // No if_tsresol option on the IDB: default resolution is microseconds.
    let ts_micros = now.as_secs() * 1_000_000 + u64::from(now.subsec_micros());
    let ts_high = (ts_micros >> 32) as u32;
    let ts_low = (ts_micros & 0xFFFF_FFFF) as u32;

    let captured = frame
        .get(..frame.len().min(SNAPLEN as usize))
        .expect("min(_, frame.len()) is always <= frame.len()");

    let mut body = Vec::with_capacity(20 + captured.len().div_ceil(4) * 4 + 4);
    body.extend_from_slice(&0u32.to_le_bytes()); // interface_id: the one IDB this writer emits
    body.extend_from_slice(&ts_high.to_le_bytes());
    body.extend_from_slice(&ts_low.to_le_bytes());
    body.extend_from_slice(&(captured.len() as u32).to_le_bytes());
    body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    body.extend_from_slice(captured);
    let padding = captured.len().div_ceil(4) * 4 - captured.len();
    body.resize(body.len() + padding, 0);
    body.extend_from_slice(&OPT_ENDOFOPT);
    debug_assert_eq!(body.len() % 4, 0, "block body must be 4-byte aligned");
    body
}

/// Wraps `body` (already 4-byte aligned) in a block's type/length header
/// and length trailer and writes the whole thing.
fn write_block<W: Write>(writer: &mut W, block_type: u32, body: &[u8]) -> Result<()> {
    debug_assert_eq!(
        body.len() % 4,
        0,
        "block body must already be padded to a 4-byte boundary"
    );
    let total_len = 4 + 4 + body.len() as u32 + 4;
    writer.write_all(&block_type.to_le_bytes())?;
    writer.write_all(&total_len.to_le_bytes())?;
    writer.write_all(body)?;
    writer.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

/// Bounds a single block's declared length before allocating a buffer
/// for its body, so a corrupt/malicious file claiming a multi-gigabyte
/// block can't force an unbounded allocation before any content is
/// validated. Generous enough for a full-`MAX_RECORD_LEN` Enhanced
/// Packet Block with headroom to spare.
const MAX_BLOCK_LEN: u32 = MAX_RECORD_LEN + 4096;

struct RawBlock {
    block_type: u32,
    /// Everything between the block's length header and its length
    /// trailer — i.e. the block type and both length fields are
    /// already stripped.
    body: Vec<u8>,
}

fn read_block<R: Read>(reader: &mut R) -> Result<Option<RawBlock>> {
    let mut header = [0u8; 8];
    let mut filled = 0;
    while filled < header.len() {
        let slice = header.get_mut(filled..).unwrap_or_default();
        match reader.read(slice) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("reading pcapng block header"),
        }
    }
    if filled == 0 {
        return Ok(None);
    }
    if filled < header.len() {
        bail!("truncated pcapng block header ({filled} of 8 bytes)");
    }
    let block_type = u32_le_at(&header, 0);
    let total_len = u32_le_at(&header, 4);
    if total_len < 12 || !total_len.is_multiple_of(4) {
        bail!("invalid pcapng block length {total_len} (type {block_type:#010x})");
    }
    if total_len > MAX_BLOCK_LEN {
        bail!(
            "pcapng block length {total_len} exceeds the {MAX_BLOCK_LEN}-byte cap (type {block_type:#010x}); file may be corrupt"
        );
    }

    let body_len = total_len - 12; // exclude type(4) + length(4) + trailer(4)
    let mut body = Vec::with_capacity((body_len as usize).min(65_536));
    reader
        .by_ref()
        .take(u64::from(body_len))
        .read_to_end(&mut body)
        .context("reading pcapng block body (truncated file?)")?;
    if body.len() != body_len as usize {
        bail!(
            "truncated pcapng block body ({} of {body_len} bytes)",
            body.len()
        );
    }

    let mut trailer = [0u8; 4];
    reader
        .read_exact(&mut trailer)
        .context("reading pcapng block length trailer")?;
    let trailer_len = u32::from_le_bytes(trailer);
    if trailer_len != total_len {
        bail!("pcapng block length mismatch: header said {total_len}, trailer said {trailer_len}");
    }

    Ok(Some(RawBlock { block_type, body }))
}

const MAX_INTERFACES_PER_SECTION: usize = 4096;
const OPT_CODE_ENDOFOPT: u16 = 0;
const OPT_CODE_IF_TSRESOL: u16 = 9;
const OPT_CODE_IF_TSOFFSET: u16 = 14;

#[derive(Debug, Clone, Copy)]
struct InterfaceInfo {
    linktype: u32,
    max_captured_len: u32,
    ts_resol: u8,
    ts_offset: i64,
}

/// Reads a little-endian pcapng file's `LINKTYPE_ETHERNET` frames as a
/// stream of [`PcapRecord`] — the same record type
/// [`crate::pcap::PcapReader`] produces, so callers don't need a
/// separate type per container format. See the module docs for scope.
pub struct PcapNgReader<R> {
    reader: R,
    /// Interface Description Blocks seen in the current section, in order.
    /// Reset at each Section Header Block because pcapng re-numbers
    /// interface IDs from 0 per section.
    interfaces: Vec<InterfaceInfo>,
}

impl PcapNgReader<BufReader<File>> {
    /// Opens `path` and validates that it starts with a little-endian
    /// Section Header Block.
    pub fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening pcapng file {}", path.display()))?;
        Self::from_reader(BufReader::new(file))
            .with_context(|| format!("reading pcapng file {}", path.display()))
    }
}

impl<R: Read> PcapNgReader<R> {
    /// Validates `reader`'s leading Section Header Block the same way
    /// [`PcapNgReader::open`] does, for a source that isn't a file (a
    /// network stream, an in-memory buffer, fuzzer input, ...).
    pub fn from_reader(mut reader: R) -> Result<Self> {
        let block = read_block(&mut reader)?
            .ok_or_else(|| anyhow::anyhow!("empty pcapng stream (no Section Header Block)"))?;
        if block.block_type != SHB_TYPE {
            bail!(
                "pcapng stream must start with a Section Header Block, found type {:#010x}",
                block.block_type
            );
        }
        let magic = block
            .body
            .get(0..4)
            .map(|s| u32_le_at(s, 0))
            .ok_or_else(|| {
                anyhow::anyhow!("Section Header Block shorter than its byte-order magic field")
            })?;
        if magic != SHB_BYTE_ORDER_MAGIC {
            bail!(
                "not a little-endian pcapng section (byte-order magic {magic:#010x}) — see the module docs' scope note"
            );
        }

        Ok(Self {
            reader,
            interfaces: Vec::new(),
        })
    }

    /// Reads the next `LINKTYPE_ETHERNET` Enhanced Packet Block, skipping
    /// any other block type (Section Header, Interface Description, or
    /// anything this reader doesn't otherwise recognize — the pcapng
    /// spec itself requires readers to tolerate unknown block types).
    /// Returns `None` at a clean end-of-file.
    pub fn next_record(&mut self) -> Result<Option<PcapRecord>> {
        loop {
            let Some(block) = read_block(&mut self.reader)? else {
                return Ok(None);
            };
            match block.block_type {
                SHB_TYPE => {
                    let magic = block
                        .body
                        .get(0..4)
                        .map(|s| u32_le_at(s, 0))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Section Header Block shorter than its byte-order magic field"
                            )
                        })?;
                    if magic != SHB_BYTE_ORDER_MAGIC {
                        bail!(
                            "not a little-endian pcapng section (byte-order magic {magic:#010x})"
                        );
                    }
                    self.interfaces.clear();
                }
                IDB_TYPE => {
                    if block.body.len() < 8 {
                        bail!("Interface Description Block shorter than its 8-byte fixed fields");
                    }
                    if self.interfaces.len() >= MAX_INTERFACES_PER_SECTION {
                        bail!(
                            "too many Interface Description Blocks in section (max {MAX_INTERFACES_PER_SECTION})"
                        );
                    }
                    let linktype = block
                        .body
                        .get(0..2)
                        .map(u16_le_at)
                        .map(u32::from)
                        .expect("block.body.len() >= 8 checked above");
                    let raw_snaplen = u32_le_at(&block.body, 4);
                    // Per pcapng spec, SnapLen == 0 means "no limit".
                    let max_captured_len = if raw_snaplen == 0 {
                        MAX_RECORD_LEN
                    } else {
                        raw_snaplen.clamp(SNAPLEN, MAX_RECORD_LEN)
                    };
                    let (ts_resol, ts_offset) =
                        parse_idb_options(block.body.get(8..).unwrap_or(&[]));
                    self.interfaces.push(InterfaceInfo {
                        linktype,
                        max_captured_len,
                        ts_resol,
                        ts_offset,
                    });
                }
                EPB_TYPE => {
                    return self.parse_enhanced_packet_block(&block.body).map(Some);
                }
                _ => {} // unknown/uninteresting block type: skip it
            }
        }
    }

    fn parse_enhanced_packet_block(&self, body: &[u8]) -> Result<PcapRecord> {
        let fixed = body.get(0..20).ok_or_else(|| {
            anyhow::anyhow!("Enhanced Packet Block shorter than its fixed fields")
        })?;
        let interface_id = u32_le_at(fixed, 0);
        let ts_high = u32_le_at(fixed, 4);
        let ts_low = u32_le_at(fixed, 8);
        let captured_len = u32_le_at(fixed, 12);
        let original_len = u32_le_at(fixed, 16);

        let iface = self.interfaces.get(interface_id as usize).copied();
        let linktype = iface.map(|i| i.linktype);
        if linktype != Some(LINKTYPE_ETHERNET) {
            bail!(
                "Enhanced Packet Block references interface {interface_id} with linktype {linktype:?}; only LINKTYPE_ETHERNET is supported"
            );
        }
        let iface = iface.expect("linktype == Some(...) checked above");
        if captured_len > iface.max_captured_len {
            bail!(
                "Enhanced Packet Block captured length {captured_len} exceeds limit {}; file may be corrupt",
                iface.max_captured_len
            );
        }

        let captured = body
            .get(20..20 + captured_len as usize)
            .ok_or_else(|| {
                anyhow::anyhow!("Enhanced Packet Block's declared captured length exceeds its body")
            })?
            .to_vec();

        let raw_ts = (u64::from(ts_high) << 32) | u64::from(ts_low);
        let (ts_secs, ts_micros) = convert_epb_timestamp(raw_ts, iface.ts_resol, iface.ts_offset);
        Ok(PcapRecord {
            ts_secs,
            ts_micros,
            captured,
            original_len,
        })
    }
}

fn parse_idb_options(mut opts: &[u8]) -> (u8, i64) {
    let mut ts_resol = 6u8;
    let mut ts_offset = 0i64;
    while opts.len() >= 4 {
        let code = u16_le_at(opts.get(0..2).unwrap_or(&[]));
        let len = usize::from(u16_le_at(opts.get(2..4).unwrap_or(&[])));
        opts = opts.get(4..).unwrap_or(&[]);
        if code == OPT_CODE_ENDOFOPT {
            break;
        }
        let padded_len = (len + 3) & !3;
        let Some(val) = opts.get(..len) else {
            break;
        };
        match code {
            OPT_CODE_IF_TSRESOL if len >= 1 => {
                if let Some(&b) = val.first() {
                    ts_resol = b;
                }
            }
            OPT_CODE_IF_TSOFFSET if len >= 8 => {
                if let Ok(arr) = <[u8; 8]>::try_from(val.get(..8).unwrap_or(&[])) {
                    ts_offset = i64::from_le_bytes(arr);
                }
            }
            _ => {}
        }
        opts = opts.get(padded_len..).unwrap_or(&[]);
    }
    (ts_resol, ts_offset)
}

fn convert_epb_timestamp(raw_ts: u64, ts_resol: u8, ts_offset: i64) -> (u32, u32) {
    let ts = u128::from(raw_ts);
    let (secs, micros) = if ts_resol & 0x80 != 0 {
        let shift = u32::from(ts_resol & 0x7f);
        if shift >= 64 {
            (0u128, 0u128)
        } else {
            let denom = 1u128 << shift;
            let s = ts / denom;
            let rem = ts % denom;
            let us = (rem * 1_000_000) / denom;
            (s, us)
        }
    } else {
        let exp = u32::from(ts_resol);
        if exp > 18 {
            (0u128, 0u128)
        } else {
            let denom = 10u128.pow(exp);
            let s = ts / denom;
            let rem = ts % denom;
            let us = (rem * 1_000_000) / denom;
            (s, us)
        }
    };
    let adjusted_secs = if ts_offset >= 0 {
        secs.saturating_add(ts_offset as u128)
    } else {
        secs.saturating_sub(ts_offset.unsigned_abs() as u128)
    };
    let secs_u32 = u32::try_from(adjusted_secs).unwrap_or(u32::MAX);
    let micros_u32 = u32::try_from(micros).unwrap_or(0);
    (secs_u32, micros_u32)
}

impl<R: Read> Iterator for PcapNgReader<R> {
    type Item = Result<PcapRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().transpose()
    }
}

fn u16_le_at(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(
        bytes
            .get(0..2)
            .and_then(|s| s.try_into().ok())
            .expect("bytes is a 2-byte slice checked by the caller"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_well_formed_section_header_and_interface_description_block() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcapng_header_test_{}.pcapng",
            std::process::id()
        ));

        {
            PcapNgWriter::create(&path).unwrap().flush().unwrap();
        }

        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(u32_le_at(&data, 0), SHB_TYPE);
        let shb_len = u32_le_at(&data, 4);
        assert_eq!(u32_le_at(&data, 8), SHB_BYTE_ORDER_MAGIC);
        // The trailing length must match the leading one.
        assert_eq!(u32_le_at(&data, shb_len as usize - 4), shb_len);

        let idb_offset = shb_len as usize;
        assert_eq!(u32_le_at(&data, idb_offset), IDB_TYPE);
        let idb_len = u32_le_at(&data, idb_offset + 4);
        assert_eq!(
            u16_le_at(data.get(idb_offset + 8..idb_offset + 10).unwrap()),
            LINKTYPE_ETHERNET as u16
        );
        assert_eq!(u32_le_at(&data, idb_offset + idb_len as usize - 4), idb_len);
    }

    #[test]
    fn reader_round_trips_every_record_a_writer_wrote() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcapng_roundtrip_test_{}.pcapng",
            std::process::id()
        ));

        {
            let mut writer = PcapNgWriter::create(&path).unwrap();
            writer.write_frame(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
            writer.write_frame(&[0x01, 0x02, 0x03]).unwrap();
            writer.flush().unwrap();
        }

        let mut reader = PcapNgReader::open(&path).unwrap();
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
            "net_sniffer_pcapng_iter_test_{}.pcapng",
            std::process::id()
        ));

        {
            let mut writer = PcapNgWriter::create(&path).unwrap();
            writer.write_frame(&[1]).unwrap();
            writer.write_frame(&[2, 2]).unwrap(); // odd captured length, exercises padding
            writer.write_frame(&[3]).unwrap();
            writer.flush().unwrap();
        }

        let reader = PcapNgReader::open(&path).unwrap();
        let records: Vec<Vec<u8>> = reader.map(|r| r.unwrap().captured).collect();

        std::fs::remove_file(&path).ok();

        assert_eq!(records, vec![vec![1], vec![2, 2], vec![3]]);
    }

    #[test]
    fn truncates_frames_longer_than_snaplen() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcapng_snaplen_test_{}.pcapng",
            std::process::id()
        ));
        let oversized = vec![0xaa; SNAPLEN as usize + 100];

        {
            let mut writer = PcapNgWriter::create(&path).unwrap();
            writer.write_frame(&oversized).unwrap();
            writer.flush().unwrap();
        }

        let mut reader = PcapNgReader::open(&path).unwrap();
        let record = reader.next_record().unwrap().unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(record.captured.len(), SNAPLEN as usize);
        assert_eq!(record.original_len, oversized.len() as u32);
    }

    #[test]
    fn from_reader_reads_records_off_an_in_memory_buffer() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcapng_from_reader_test_{}.pcapng",
            std::process::id()
        ));

        {
            let mut writer = PcapNgWriter::create(&path).unwrap();
            writer.write_frame(&[7, 8, 9]).unwrap();
            writer.flush().unwrap();
        }

        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let mut reader = PcapNgReader::from_reader(bytes.as_slice()).unwrap();
        let record = reader.next_record().unwrap().unwrap();

        assert_eq!(record.captured, vec![7, 8, 9]);
    }

    #[test]
    fn reader_rejects_a_stream_not_starting_with_a_section_header_block() {
        // A bare Interface Description Block with no SHB in front of it.
        let mut body = Vec::new();
        body.extend_from_slice(&(LINKTYPE_ETHERNET as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&SNAPLEN.to_le_bytes());
        body.extend_from_slice(&OPT_ENDOFOPT);
        let mut bytes = Vec::new();
        write_block(&mut bytes, IDB_TYPE, &body).unwrap();

        assert!(PcapNgReader::from_reader(bytes.as_slice()).is_err());
    }

    #[test]
    fn reader_rejects_a_big_endian_byte_order_magic() {
        let mut body = section_header_block_body();
        body.get_mut(0..4) // byte-swap the magic to corrupt it
            .expect("section_header_block_body always starts with a 4-byte magic")
            .reverse();
        let mut bytes = Vec::new();
        write_block(&mut bytes, SHB_TYPE, &body).unwrap();

        assert!(PcapNgReader::from_reader(bytes.as_slice()).is_err());
    }

    #[test]
    fn reader_errors_instead_of_panicking_on_a_truncated_block() {
        let path = std::env::temp_dir().join(format!(
            "net_sniffer_pcapng_truncated_test_{}.pcapng",
            std::process::id()
        ));

        {
            let mut writer = PcapNgWriter::create(&path).unwrap();
            writer.write_frame(&[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
            writer.flush().unwrap();
        }
        let mut data = std::fs::read(&path).unwrap();
        data.truncate(data.len() - 2); // chop into the EPB's trailer

        let mut reader = PcapNgReader::from_reader(data.as_slice()).unwrap();
        // The IDB still reads fine; the truncated EPB after it must error.
        let result = loop {
            match reader.next_record() {
                Ok(Some(_)) => continue,
                other => break other,
            }
        };
        std::fs::remove_file(&path).ok();

        assert!(result.is_err());
    }

    #[test]
    fn read_block_rejects_a_length_over_the_cap_without_allocating_it() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&EPB_TYPE.to_le_bytes());
        bytes.extend_from_slice(&(MAX_BLOCK_LEN + 4).to_le_bytes());
        // No body/trailer follows — must fail on the length check itself,
        // not by allocating first and hitting EOF further down.
        let mut cursor = std::io::Cursor::new(bytes);

        assert!(read_block(&mut cursor).is_err());
    }

    #[test]
    fn read_block_round_trips_a_hand_built_block() {
        let mut bytes = Vec::new();
        write_block(&mut bytes, EPB_TYPE, &[1, 2, 3, 4]).unwrap();
        let mut cursor = std::io::Cursor::new(bytes);

        let block = read_block(&mut cursor).unwrap().unwrap();
        assert_eq!(block.block_type, EPB_TYPE);
        assert_eq!(block.body, vec![1, 2, 3, 4]);
        assert!(read_block(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn reader_errors_on_a_partial_block_header_instead_of_ending_quietly() {
        let mut bytes = Vec::new();
        write_block(&mut bytes, SHB_TYPE, &section_header_block_body()).unwrap();
        write_block(&mut bytes, IDB_TYPE, &interface_description_block_body()).unwrap();
        bytes.extend_from_slice(&[1, 2, 3, 4, 5]); // 5 of 8 block-header bytes

        let mut reader = PcapNgReader::from_reader(bytes.as_slice()).unwrap();
        assert!(reader.next_record().is_err());
    }

    #[test]
    fn reader_resets_interface_table_at_a_new_section_header_block() {
        let mut bytes = Vec::new();
        // Section 1: non-Ethernet interface 0 (linktype 101 = Raw IP)
        write_block(&mut bytes, SHB_TYPE, &section_header_block_body()).unwrap();
        let mut non_eth_idb = Vec::new();
        non_eth_idb.extend_from_slice(&101u16.to_le_bytes());
        non_eth_idb.extend_from_slice(&0u16.to_le_bytes());
        non_eth_idb.extend_from_slice(&SNAPLEN.to_le_bytes());
        non_eth_idb.extend_from_slice(&OPT_ENDOFOPT);
        write_block(&mut bytes, IDB_TYPE, &non_eth_idb).unwrap();

        // Section 2: new SHB resets interface IDs, followed by Ethernet IDB 0 and an EPB on 0.
        write_block(&mut bytes, SHB_TYPE, &section_header_block_body()).unwrap();
        write_block(&mut bytes, IDB_TYPE, &interface_description_block_body()).unwrap();
        write_block(
            &mut bytes,
            EPB_TYPE,
            &enhanced_packet_block_body(&[0xaa, 0xbb]),
        )
        .unwrap();

        let mut reader = PcapNgReader::from_reader(bytes.as_slice()).unwrap();
        let rec = reader.next_record().unwrap().unwrap();
        assert_eq!(rec.captured, vec![0xaa, 0xbb]);
        assert!(reader.next_record().unwrap().is_none());
    }

    #[test]
    fn reader_honors_idb_tsresol_and_tsoffset() {
        let mut bytes = Vec::new();
        write_block(&mut bytes, SHB_TYPE, &section_header_block_body()).unwrap();

        let mut idb = Vec::new();
        idb.extend_from_slice(&1u16.to_le_bytes()); // LINKTYPE_ETHERNET
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&SNAPLEN.to_le_bytes());
        // if_tsresol = 9 (nanoseconds), padded to 4 bytes
        idb.extend_from_slice(&OPT_CODE_IF_TSRESOL.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&[9, 0, 0, 0]);
        // if_tsoffset = +100 seconds
        idb.extend_from_slice(&OPT_CODE_IF_TSOFFSET.to_le_bytes());
        idb.extend_from_slice(&8u16.to_le_bytes());
        idb.extend_from_slice(&100i64.to_le_bytes());
        idb.extend_from_slice(&OPT_ENDOFOPT);
        write_block(&mut bytes, IDB_TYPE, &idb).unwrap();

        // Timestamp = 1_500_000_000 ns (1.5s) -> with offset +100s => 101s, 500_000us.
        let ts: u64 = 1_500_000_000;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ts as u32).to_le_bytes());
        epb.extend_from_slice(&2u32.to_le_bytes());
        epb.extend_from_slice(&2u32.to_le_bytes());
        epb.extend_from_slice(&[0xaa, 0xbb, 0, 0]);
        write_block(&mut bytes, EPB_TYPE, &epb).unwrap();

        let mut reader = PcapNgReader::from_reader(bytes.as_slice()).unwrap();
        let rec = reader.next_record().unwrap().unwrap();
        assert_eq!(rec.ts_secs, 101);
        assert_eq!(rec.ts_micros, 500_000);
    }
}

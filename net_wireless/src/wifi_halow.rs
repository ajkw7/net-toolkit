//! Wi-Fi `HaLow` (IEEE 802.11ah / S1G) support:
//! - Regulatory domain channel plans (US, EU, JP, KR, AU, NZ, CN, SG) with
//!   0.5 MHz (kHz-precision) channel spacing.
//! - Hierarchical 13-bit S1G Association Identifiers (Page/Block/Sub-block/STA).
//! - IEEE 802.11ah Information Element codecs (`213` Beacon Compatibility,
//!   `214` Short Beacon Interval, `216` TWT, `217` S1G Capabilities,
//!   `232` S1G Operation).
//! - S1G Beacon extension-frame parser and encoder.
//! - Linux `iw` band detection via [`interface_band`].

use crate::error::{CodecError, LinkError};

/// Element ID for S1G Beacon Compatibility (IEEE 802.11ah).
pub const EID_S1G_BCN_COMPAT: u8 = 213;
/// Element ID for S1G Short Beacon Interval.
pub const EID_S1G_SHORT_BCN_INTERVAL: u8 = 214;
/// Element ID for S1G Target Wake Time (TWT).
pub const EID_S1G_TWT: u8 = 216;
/// Element ID for S1G Capabilities.
pub const EID_S1G_CAPABILITIES: u8 = 217;
/// Element ID for S1G Operation.
pub const EID_S1G_OPERATION: u8 = 232;

/// A wireless interface's current operating frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    /// Center frequency of the interface's current channel, in MHz.
    pub center_freq_mhz: u32,
}

impl Band {
    /// `HaLow` occupies national sub-1GHz ISM allocations (roughly
    /// 750-950 MHz depending on region), well below 2.4/5/6 GHz Wi-Fi.
    #[must_use]
    pub fn is_halow(&self) -> bool {
        (750..=950).contains(&self.center_freq_mhz)
    }
}

/// Supported IEEE 802.11ah regulatory domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegulatoryDomain {
    /// United States (902-928 MHz).
    Us,
    /// European Union (863-868 MHz).
    Eu,
    /// Japan (916.5-927.5 MHz).
    Jp,
    /// South Korea (917.5-923.5 MHz).
    Kr,
    /// Australia (915-928 MHz).
    Au,
    /// New Zealand (915-928 MHz).
    Nz,
    /// China (755-787 MHz).
    Cn,
    /// Singapore (866-869 MHz, 920-925 MHz).
    Sg,
}

/// S1G channel bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelWidth {
    /// 1 MHz channel.
    Mhz1,
    /// 2 MHz channel.
    Mhz2,
    /// 4 MHz channel.
    Mhz4,
    /// 8 MHz channel.
    Mhz8,
    /// 16 MHz channel.
    Mhz16,
}

impl ChannelWidth {
    /// Bandwidth in kHz.
    #[must_use]
    pub const fn khz(self) -> u32 {
        match self {
            Self::Mhz1 => 1_000,
            Self::Mhz2 => 2_000,
            Self::Mhz4 => 4_000,
            Self::Mhz8 => 8_000,
            Self::Mhz16 => 16_000,
        }
    }

    /// 3-bit S1G Operation element encoding.
    #[must_use]
    pub const fn to_code(self) -> u8 {
        match self {
            Self::Mhz1 => 0,
            Self::Mhz2 => 1,
            Self::Mhz4 => 2,
            Self::Mhz8 => 3,
            Self::Mhz16 => 4,
        }
    }

    /// Decodes from S1G Operation element encoding.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Mhz1),
            1 => Some(Self::Mhz2),
            2 => Some(Self::Mhz4),
            3 => Some(Self::Mhz8),
            4 => Some(Self::Mhz16),
            _ => None,
        }
    }
}

/// One IEEE 802.11ah S1G channel plan entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1gChannel {
    /// Regulatory domain.
    pub domain: RegulatoryDomain,
    /// Operating class number.
    pub operating_class: u8,
    /// Channel index.
    pub channel: u8,
    /// Channel bandwidth.
    pub width: ChannelWidth,
    /// Center frequency in kHz (handles 0.5 MHz steps without floating point).
    pub center_freq_khz: u32,
}

fn domain_band_params(domain: RegulatoryDomain) -> (u32, u8, u8) {
    // (starting_freq_khz, first_channel, last_1mhz_channel)
    match domain {
        RegulatoryDomain::Us => (902_000, 1, 51),
        RegulatoryDomain::Eu => (863_000, 1, 9),
        RegulatoryDomain::Jp => (916_000, 1, 21),
        RegulatoryDomain::Kr => (917_000, 1, 11),
        RegulatoryDomain::Au | RegulatoryDomain::Nz => (915_000, 1, 25),
        RegulatoryDomain::Cn => (755_000, 1, 63),
        RegulatoryDomain::Sg => (866_000, 1, 5),
    }
}

/// Computes center frequency in kHz for a 1 MHz-grid S1G channel in `domain`.
#[must_use]
pub fn center_freq_khz(domain: RegulatoryDomain, channel: u8) -> Option<u32> {
    let (start_khz, first, last) = domain_band_params(domain);
    if channel < first || channel > last {
        return None;
    }
    Some(start_khz + u32::from(channel) * 500)
}

/// Returns the 1 MHz primary channel plan for `domain`.
#[must_use]
pub fn channels_for_domain(domain: RegulatoryDomain) -> Vec<S1gChannel> {
    let (start_khz, first, last) = domain_band_params(domain);
    let mut out = Vec::new();
    let mut ch = first;
    while ch <= last {
        out.push(S1gChannel {
            domain,
            operating_class: 68,
            channel: ch,
            width: ChannelWidth::Mhz1,
            center_freq_khz: start_khz + u32::from(ch) * 500,
        });
        ch = ch.saturating_add(2);
    }
    out
}

/// Looks up the S1G channel matching `(domain, freq_khz, width)`.
#[must_use]
pub fn channel_from_freq_khz(
    domain: RegulatoryDomain,
    freq_khz: u32,
    width: ChannelWidth,
) -> Option<S1gChannel> {
    let (start_khz, first, last) = domain_band_params(domain);
    let diff = freq_khz.checked_sub(start_khz)?;
    if !diff.is_multiple_of(500) {
        return None;
    }
    let ch = u8::try_from(diff / 500).ok()?;
    if ch < first || ch > last {
        return None;
    }
    Some(S1gChannel {
        domain,
        operating_class: match width {
            ChannelWidth::Mhz1 => 68,
            ChannelWidth::Mhz2 => 69,
            ChannelWidth::Mhz4 => 70,
            ChannelWidth::Mhz8 => 71,
            ChannelWidth::Mhz16 => 72,
        },
        channel: ch,
        width,
        center_freq_khz: freq_khz,
    })
}

/// Hierarchical 13-bit IEEE 802.11ah Association ID (`1..=8191`):
/// `[page: 2][block: 5][sub_block: 3][sta_index: 3]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1gAid {
    /// Page index (0..=3).
    pub page: u8,
    /// Block index within the page (0..=31).
    pub block: u8,
    /// Sub-block index within the block (0..=7).
    pub sub_block: u8,
    /// Station bit index within the sub-block (0..=7).
    pub sta_index: u8,
}

impl S1gAid {
    /// Decodes a raw 13-bit AID (`1..=8191`).
    ///
    /// # Errors
    /// Returns [`CodecError::InvalidHeader`] if `raw == 0 || raw > 8191`.
    pub fn from_raw(raw: u16) -> Result<Self, CodecError> {
        if raw == 0 || raw > 8191 {
            return Err(CodecError::InvalidHeader(format!(
                "invalid S1G AID {raw}; must be 1..=8191"
            )));
        }
        Ok(Self {
            page: ((raw >> 11) & 0x03) as u8,
            block: ((raw >> 6) & 0x1F) as u8,
            sub_block: ((raw >> 3) & 0x07) as u8,
            sta_index: (raw & 0x07) as u8,
        })
    }

    /// Encodes back to the 13-bit raw AID value.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        ((self.page as u16 & 0x03) << 11)
            | ((self.block as u16 & 0x1F) << 6)
            | ((self.sub_block as u16 & 0x07) << 3)
            | (self.sta_index as u16 & 0x07)
    }
}

/// S1G Beacon Compatibility IE (`EID = 213`, 8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1gBeaconCompat {
    /// Compatibility info bitfield.
    pub compatibility_info: u16,
    /// Legacy beacon interval in TU.
    pub beacon_interval: u16,
    /// Upper 32 bits of TSF completion.
    pub tsf_completion: u32,
}

/// S1G Target Wake Time IE (`EID = 216`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwtElement {
    /// TWT Control byte.
    pub control: u8,
    /// Request Type field (16-bit LE).
    pub request_type: u16,
    /// Target Wake Time value (64-bit LE).
    pub target_wake_time: u64,
    /// Nominal minimum TWT wake duration (256 us units).
    pub nominal_min_wake_duration: u8,
    /// Wake interval mantissa (16-bit LE).
    pub wake_interval_mantissa: u16,
    /// TWT channel byte.
    pub channel: u8,
}

/// S1G Capabilities IE (`EID = 217`, 15 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1gCapabilities {
    /// 10-byte S1G Capabilities Information field.
    pub cap_info: [u8; 10],
    /// 5-byte Supported S1G-MCS and NSS Set field.
    pub supported_mcs_nss: [u8; 5],
}

/// S1G Operation IE (`EID = 232`, 6 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1gOperation {
    /// Channel width code byte.
    pub channel_width: u8,
    /// Operating class.
    pub operating_class: u8,
    /// Primary channel number.
    pub primary_channel: u8,
    /// Center frequency channel index.
    pub center_freq_index: u8,
    /// Basic S1G-MCS and NSS set (16-bit LE).
    pub basic_mcs_nss: u16,
}

/// Parsed IEEE 802.11ah Information Element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S1gElement {
    /// S1G Beacon Compatibility (`EID = 213`).
    BeaconCompat(S1gBeaconCompat),
    /// S1G Short Beacon Interval (`EID = 214`).
    ShortBeaconInterval(u16),
    /// S1G TWT (`EID = 216`).
    Twt(TwtElement),
    /// S1G Capabilities (`EID = 217`).
    Capabilities(S1gCapabilities),
    /// S1G Operation (`EID = 232`).
    Operation(S1gOperation),
    /// Any other IE preserved verbatim.
    Unknown {
        /// Element ID.
        eid: u8,
        /// Element payload bytes.
        data: Vec<u8>,
    },
}

fn parse_one_element(eid: u8, body: &[u8]) -> Result<S1gElement, CodecError> {
    match eid {
        EID_S1G_BCN_COMPAT => {
            let [b0, b1, b2, b3, b4, b5, b6, b7] = *body else {
                return Err(CodecError::InvalidHeader(
                    "S1G Beacon Compat IE must be 8 bytes".into(),
                ));
            };
            Ok(S1gElement::BeaconCompat(S1gBeaconCompat {
                compatibility_info: u16::from_le_bytes([b0, b1]),
                beacon_interval: u16::from_le_bytes([b2, b3]),
                tsf_completion: u32::from_le_bytes([b4, b5, b6, b7]),
            }))
        }
        EID_S1G_SHORT_BCN_INTERVAL => {
            let [b0, b1] = *body else {
                return Err(CodecError::InvalidHeader(
                    "S1G Short Beacon Interval IE must be 2 bytes".into(),
                ));
            };
            Ok(S1gElement::ShortBeaconInterval(u16::from_le_bytes([
                b0, b1,
            ])))
        }
        EID_S1G_TWT => {
            let [
                ctrl,
                rt0,
                rt1,
                t0,
                t1,
                t2,
                t3,
                t4,
                t5,
                t6,
                t7,
                dur,
                m0,
                m1,
                ch,
            ] = *body
            else {
                return Err(CodecError::InvalidHeader(
                    "S1G TWT IE must be 15 bytes".into(),
                ));
            };
            Ok(S1gElement::Twt(TwtElement {
                control: ctrl,
                request_type: u16::from_le_bytes([rt0, rt1]),
                target_wake_time: u64::from_le_bytes([t0, t1, t2, t3, t4, t5, t6, t7]),
                nominal_min_wake_duration: dur,
                wake_interval_mantissa: u16::from_le_bytes([m0, m1]),
                channel: ch,
            }))
        }
        EID_S1G_CAPABILITIES => {
            if body.len() != 15 {
                return Err(CodecError::InvalidHeader(
                    "S1G Capabilities IE must be 15 bytes".into(),
                ));
            }
            let cap_info: [u8; 10] = body
                .get(0..10)
                .and_then(|s| s.try_into().ok())
                .ok_or(CodecError::Truncated)?;
            let supported_mcs_nss: [u8; 5] = body
                .get(10..15)
                .and_then(|s| s.try_into().ok())
                .ok_or(CodecError::Truncated)?;
            Ok(S1gElement::Capabilities(S1gCapabilities {
                cap_info,
                supported_mcs_nss,
            }))
        }
        EID_S1G_OPERATION => {
            let [cw, oc, pc, cfi, m0, m1] = *body else {
                return Err(CodecError::InvalidHeader(
                    "S1G Operation IE must be 6 bytes".into(),
                ));
            };
            Ok(S1gElement::Operation(S1gOperation {
                channel_width: cw,
                operating_class: oc,
                primary_channel: pc,
                center_freq_index: cfi,
                basic_mcs_nss: u16::from_le_bytes([m0, m1]),
            }))
        }
        _ => Ok(S1gElement::Unknown {
            eid,
            data: body.to_vec(),
        }),
    }
}

/// Parses a sequence of TLV-encoded IEEE 802.11 Information Elements.
///
/// # Errors
/// Returns [`CodecError::Truncated`] or [`CodecError::InvalidHeader`].
pub fn parse_elements(bytes: &[u8]) -> Result<Vec<S1gElement>, CodecError> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let &eid = bytes.get(idx).ok_or(CodecError::Truncated)?;
        let &len = bytes.get(idx + 1).ok_or(CodecError::Truncated)?;
        let start = idx + 2;
        let end = start
            .checked_add(usize::from(len))
            .ok_or(CodecError::Truncated)?;
        let body = bytes.get(start..end).ok_or(CodecError::Truncated)?;
        out.push(parse_one_element(eid, body)?);
        idx = end;
    }
    Ok(out)
}

/// Encodes a slice of [`S1gElement`] values into TLV wire format.
#[must_use]
pub fn encode_elements(elements: &[S1gElement]) -> Vec<u8> {
    let mut out = Vec::new();
    for el in elements {
        match el {
            S1gElement::BeaconCompat(bc) => {
                out.extend_from_slice(&[EID_S1G_BCN_COMPAT, 8]);
                out.extend_from_slice(&bc.compatibility_info.to_le_bytes());
                out.extend_from_slice(&bc.beacon_interval.to_le_bytes());
                out.extend_from_slice(&bc.tsf_completion.to_le_bytes());
            }
            S1gElement::ShortBeaconInterval(interval) => {
                out.extend_from_slice(&[EID_S1G_SHORT_BCN_INTERVAL, 2]);
                out.extend_from_slice(&interval.to_le_bytes());
            }
            S1gElement::Twt(twt) => {
                out.extend_from_slice(&[EID_S1G_TWT, 15, twt.control]);
                out.extend_from_slice(&twt.request_type.to_le_bytes());
                out.extend_from_slice(&twt.target_wake_time.to_le_bytes());
                out.push(twt.nominal_min_wake_duration);
                out.extend_from_slice(&twt.wake_interval_mantissa.to_le_bytes());
                out.push(twt.channel);
            }
            S1gElement::Capabilities(cap) => {
                out.extend_from_slice(&[EID_S1G_CAPABILITIES, 15]);
                out.extend_from_slice(&cap.cap_info);
                out.extend_from_slice(&cap.supported_mcs_nss);
            }
            S1gElement::Operation(op) => {
                out.extend_from_slice(&[
                    EID_S1G_OPERATION,
                    6,
                    op.channel_width,
                    op.operating_class,
                    op.primary_channel,
                    op.center_freq_index,
                ]);
                out.extend_from_slice(&op.basic_mcs_nss.to_le_bytes());
            }
            S1gElement::Unknown { eid, data } => {
                if let Ok(len) = u8::try_from(data.len()) {
                    out.push(*eid);
                    out.push(len);
                    out.extend_from_slice(data);
                }
            }
        }
    }
    out
}

/// Decoded IEEE 802.11ah S1G Beacon extension frame (type `3`, subtype `1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1gBeacon {
    /// Duration field (LE).
    pub duration: u16,
    /// Transmitter/source MAC address.
    pub source_addr: [u8; 6],
    /// Lower 32 bits of the TSF timestamp.
    pub timestamp: u32,
    /// BSS parameter change sequence number.
    pub change_seq: u8,
    /// Optional Next TBTT (3 bytes).
    pub next_tbtt: Option<[u8; 3]>,
    /// Optional compressed SSID (4 bytes).
    pub compressed_ssid: Option<[u8; 4]>,
    /// Optional Access Network Options byte.
    pub access_network_options: Option<u8>,
    /// Trailing TLV Information Elements.
    pub elements: Vec<S1gElement>,
}

const S1G_BEACON_FC: u16 = 0x001C; // Protocol=0, Type=3 (Extension), Subtype=1 (S1G Beacon)
const FC_NEXT_TBTT: u16 = 1 << 8;
const FC_COMPRESSED_SSID: u16 = 1 << 9;
const FC_ANO: u16 = 1 << 10;

impl S1gBeacon {
    /// Encodes the S1G Beacon frame into raw bytes (without FCS).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut fc = S1G_BEACON_FC;
        if self.next_tbtt.is_some() {
            fc |= FC_NEXT_TBTT;
        }
        if self.compressed_ssid.is_some() {
            fc |= FC_COMPRESSED_SSID;
        }
        if self.access_network_options.is_some() {
            fc |= FC_ANO;
        }
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&fc.to_le_bytes());
        out.extend_from_slice(&self.duration.to_le_bytes());
        out.extend_from_slice(&self.source_addr);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.push(self.change_seq);
        if let Some(tbtt) = self.next_tbtt {
            out.extend_from_slice(&tbtt);
        }
        if let Some(ssid) = self.compressed_ssid {
            out.extend_from_slice(&ssid);
        }
        if let Some(ano) = self.access_network_options {
            out.push(ano);
        }
        out.extend_from_slice(&encode_elements(&self.elements));
        out
    }

    /// Parses an S1G Beacon extension frame from raw bytes (without FCS).
    ///
    /// # Errors
    /// Returns [`CodecError::Truncated`] or [`CodecError::InvalidHeader`].
    pub fn parse(bytes: &[u8]) -> Result<Self, CodecError> {
        let fc_bytes: [u8; 2] = bytes
            .get(0..2)
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        let fc = u16::from_le_bytes(fc_bytes);
        if (fc & 0x00FF) != S1G_BEACON_FC {
            return Err(CodecError::InvalidHeader(
                "not an IEEE 802.11ah S1G Beacon frame".into(),
            ));
        }
        let dur_bytes: [u8; 2] = bytes
            .get(2..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        let source_addr: [u8; 6] = bytes
            .get(4..10)
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        let ts_bytes: [u8; 4] = bytes
            .get(10..14)
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        let &change_seq = bytes.get(14).ok_or(CodecError::Truncated)?;
        let mut idx = 15usize;

        let next_tbtt = if fc & FC_NEXT_TBTT != 0 {
            let v: [u8; 3] = bytes
                .get(idx..idx + 3)
                .and_then(|s| s.try_into().ok())
                .ok_or(CodecError::Truncated)?;
            idx += 3;
            Some(v)
        } else {
            None
        };
        let compressed_ssid = if fc & FC_COMPRESSED_SSID != 0 {
            let v: [u8; 4] = bytes
                .get(idx..idx + 4)
                .and_then(|s| s.try_into().ok())
                .ok_or(CodecError::Truncated)?;
            idx += 4;
            Some(v)
        } else {
            None
        };
        let access_network_options = if fc & FC_ANO != 0 {
            let &v = bytes.get(idx).ok_or(CodecError::Truncated)?;
            idx += 1;
            Some(v)
        } else {
            None
        };

        let tail = bytes.get(idx..).ok_or(CodecError::Truncated)?;
        let elements = parse_elements(tail)?;
        Ok(Self {
            duration: u16::from_le_bytes(dur_bytes),
            source_addr,
            timestamp: u32::from_le_bytes(ts_bytes),
            change_seq,
            next_tbtt,
            compressed_ssid,
            access_network_options,
            elements,
        })
    }
}

/// Parses the `channel N (FREQ MHz), width: ...` line from `iw dev <if> info`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_channel_freq(iw_info_output: &str) -> Option<u32> {
    iw_info_output.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("channel ")?;
        let (_, after_paren) = rest.split_once('(')?;
        let (freq_str, _) = after_paren.split_once(" MHz")?;
        if let Some((int_part, frac_part)) = freq_str.split_once('.') {
            if frac_part.is_empty() || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let int_mhz = int_part.parse::<u32>().ok()?;
            let round_up = frac_part.bytes().next().is_some_and(|b| b >= b'5');
            Some(if round_up {
                int_mhz.saturating_add(1)
            } else {
                int_mhz
            })
        } else {
            freq_str.parse().ok()
        }
    })
}

/// Looks up `ifname`'s current operating band via `iw dev <ifname> info`.
#[cfg(target_os = "linux")]
pub fn interface_band(ifname: &str) -> Result<Band, LinkError> {
    let output = std::process::Command::new("iw")
        .args(["dev", ifname, "info"])
        .output()
        .map_err(|e| LinkError::ReadFailed(e.to_string()))?;
    if !output.status.success() {
        return Err(LinkError::Unavailable);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_channel_freq(&text)
        .map(|center_freq_mhz| Band { center_freq_mhz })
        .ok_or_else(|| LinkError::ReadFailed("could not parse `iw dev info` output".into()))
}

/// Looks up `ifname`'s current operating band. Linux only; other platforms
/// return [`LinkError::Unavailable`].
#[cfg(not(target_os = "linux"))]
pub fn interface_band(_ifname: &str) -> Result<Band, LinkError> {
    Err(LinkError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_IW_OUTPUT: &str = "Interface wlan0\n\
        \tifindex 3\n\
        \twdev 0x1\n\
        \taddr 02:00:00:00:00:01\n\
        \ttype managed\n\
        \twiphy 0\n\
        \tchannel 1 (916 MHz), width: 1 MHz, center1: 916 MHz\n\
        \ttxpower 20.00 dBm\n";

    #[test]
    fn parses_channel_frequency_from_iw_output() {
        assert_eq!(parse_channel_freq(SAMPLE_IW_OUTPUT), Some(916));
    }

    #[test]
    fn parses_fractional_mhz_halow_channel_from_iw_output() {
        let iw_out = "\tchannel 1 (902.5 MHz), width: 1 MHz, center1: 902.5 MHz\n";
        let freq = parse_channel_freq(iw_out).unwrap();
        assert_eq!(freq, 903);
        assert!(
            Band {
                center_freq_mhz: freq
            }
            .is_halow()
        );
    }

    #[test]
    fn missing_channel_line_parses_to_none() {
        assert_eq!(
            parse_channel_freq("Interface wlan0\n\ttype managed\n"),
            None
        );
    }

    #[test]
    fn a_mhz_marker_before_the_paren_does_not_panic() {
        assert_eq!(parse_channel_freq("channel  MHz (\n"), None);
    }

    #[test]
    fn halow_band_classification() {
        assert!(
            Band {
                center_freq_mhz: 916
            }
            .is_halow()
        );
        assert!(
            !Band {
                center_freq_mhz: 2412
            }
            .is_halow()
        );
        assert!(
            !Band {
                center_freq_mhz: 5180
            }
            .is_halow()
        );
    }

    #[test]
    fn regulatory_channel_plans_handle_half_mhz_steps() {
        assert_eq!(center_freq_khz(RegulatoryDomain::Us, 1), Some(902_500));
        assert_eq!(center_freq_khz(RegulatoryDomain::Eu, 1), Some(863_500));
        assert_eq!(center_freq_khz(RegulatoryDomain::Jp, 1), Some(916_500));
        assert_eq!(center_freq_khz(RegulatoryDomain::Us, 99), None);
        let ch = channel_from_freq_khz(RegulatoryDomain::Us, 902_500, ChannelWidth::Mhz1).unwrap();
        assert_eq!(ch.channel, 1);
        assert!(!channels_for_domain(RegulatoryDomain::Au).is_empty());
    }

    #[test]
    fn s1g_aid_hierarchy_round_trips_and_validates_bounds() {
        let aid = S1gAid::from_raw(0x1A55).unwrap();
        assert_eq!(aid.to_raw(), 0x1A55);
        assert!(S1gAid::from_raw(0).is_err());
        assert!(S1gAid::from_raw(8192).is_err());
    }

    #[test]
    fn s1g_beacon_and_elements_round_trip() {
        let beacon = S1gBeacon {
            duration: 0,
            source_addr: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            timestamp: 0xDEADBEEF,
            change_seq: 7,
            next_tbtt: Some([1, 2, 3]),
            compressed_ssid: Some([0xAA, 0xBB, 0xCC, 0xDD]),
            access_network_options: Some(0x04),
            elements: vec![
                S1gElement::BeaconCompat(S1gBeaconCompat {
                    compatibility_info: 0x0011,
                    beacon_interval: 100,
                    tsf_completion: 42,
                }),
                S1gElement::ShortBeaconInterval(10),
                S1gElement::Twt(TwtElement {
                    control: 1,
                    request_type: 0x0204,
                    target_wake_time: 123_456,
                    nominal_min_wake_duration: 16,
                    wake_interval_mantissa: 500,
                    channel: 0,
                }),
                S1gElement::Capabilities(S1gCapabilities {
                    cap_info: [0x12; 10],
                    supported_mcs_nss: [0x34; 5],
                }),
                S1gElement::Operation(S1gOperation {
                    channel_width: ChannelWidth::Mhz2.to_code(),
                    operating_class: 69,
                    primary_channel: 1,
                    center_freq_index: 2,
                    basic_mcs_nss: 0x0003,
                }),
            ],
        };
        let wire = beacon.encode();
        let parsed = S1gBeacon::parse(&wire).unwrap();
        assert_eq!(parsed, beacon);
        assert!(S1gBeacon::parse(&[0x00; 4]).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_reports_unavailable() {
        assert!(matches!(
            interface_band("wlan0"),
            Err(LinkError::Unavailable)
        ));
    }
}

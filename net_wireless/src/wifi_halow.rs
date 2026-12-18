//! Wi-Fi `HaLow` (802.11ah) is, to applications, ordinary Wi-Fi: once a
//! vendor driver associates, it's just a network interface carrying normal
//! IP traffic — there's no separate "`HaLow` protocol" transport for this
//! crate to implement, the same way `net_sniffer`/`net_ssh_guard` don't
//! distinguish `HaLow` from any other 802.11 band at the socket layer. What
//! *is* real and worth exposing here: which of the host's wireless
//! interfaces are actually operating in the `HaLow` sub-1GHz band, queried
//! via `iw` on Linux. Windows/macOS report [`LinkError::Unavailable`]
//! rather than guess, since neither exposes PHY band over a stable
//! CLI/API this crate can rely on.

use crate::error::LinkError;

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

/// Looks up `ifname`'s current operating band. Linux only (via `iw dev
/// <ifname> info`); other platforms always return
/// [`LinkError::Unavailable`].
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

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_reports_unavailable() {
        assert!(matches!(
            interface_band("wlan0"),
            Err(LinkError::Unavailable)
        ));
    }
}

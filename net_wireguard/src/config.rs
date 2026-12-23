//! Parser for `wg-quick`-compatible INI configuration files (`[Interface]` and `[Peer]`).

use crate::error::WireGuardError;
use ipnetwork::IpNetwork;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Parsed `[Interface]` section from a `wg-quick` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Static X25519 private key (32 bytes).
    pub private_key: [u8; 32],
    /// Local UDP listen port, if specified.
    pub listen_port: Option<u16>,
    /// IPv4/IPv6 CIDR addresses assigned to the tunnel interface.
    pub addresses: Vec<IpNetwork>,
    /// Optional interface MTU override.
    pub mtu: Option<u16>,
    /// Optional DNS server addresses.
    pub dns: Vec<IpAddr>,
}

/// Parsed `[Peer]` section from a `wg-quick` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    /// Peer static X25519 public key (32 bytes).
    pub public_key: [u8; 32],
    /// Optional pre-shared key (`[0u8; 32]` when omitted).
    pub preshared_key: [u8; 32],
    /// Allowed source/destination IPv4/IPv6 CIDRs.
    pub allowed_ips: Vec<IpNetwork>,
    /// Optional peer UDP endpoint (IPv4 or bracketed IPv6).
    pub endpoint: Option<SocketAddr>,
    /// Optional persistent keepalive interval.
    pub persistent_keepalive: Option<Duration>,
}

/// Complete parsed `wg-quick` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgQuickConfig {
    /// The `[Interface]` section.
    pub interface: InterfaceConfig,
    /// Zero or more `[Peer]` sections.
    pub peers: Vec<PeerConfig>,
}

/// Decodes a standard RFC 4648 Base64-encoded 32-byte WireGuard key.
///
/// # Errors
/// Returns [`WireGuardError::InvalidConfig`] on invalid characters, padding, or length.
pub fn decode_base64_key(input: &str) -> Result<[u8; 32], WireGuardError> {
    let bytes = decode_base64(input.trim())?;
    bytes.try_into().map_err(|_| {
        WireGuardError::InvalidConfig("WireGuard key must decode to exactly 32 bytes".to_string())
    })
}

fn b64_val(b: u8) -> Result<u8, WireGuardError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(WireGuardError::InvalidConfig(format!(
            "invalid base64 character '{}'",
            b as char
        ))),
    }
}

fn decode_base64(s: &str) -> Result<Vec<u8>, WireGuardError> {
    let raw = s.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(WireGuardError::InvalidConfig(
            "base64 string length must be a non-zero multiple of 4".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let (chunks, _) = raw.as_chunks::<4>();
    let total_chunks = chunks.len();
    for (idx, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || idx + 1 != total_chunks {
                return Err(WireGuardError::InvalidConfig(
                    "invalid base64 padding".to_string(),
                ));
            }
            continue;
        }
        let v2 = b64_val(c2)?;
        out.push((v1 << 4) | (v2 >> 2));
        if c3 == b'=' {
            if idx + 1 != total_chunks {
                return Err(WireGuardError::InvalidConfig(
                    "invalid base64 padding".to_string(),
                ));
            }
            continue;
        }
        let v3 = b64_val(c3)?;
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

#[derive(Default)]
struct InterfaceBuilder {
    private_key: Option<[u8; 32]>,
    listen_port: Option<u16>,
    addresses: Vec<IpNetwork>,
    mtu: Option<u16>,
    dns: Vec<IpAddr>,
}

impl InterfaceBuilder {
    fn build(self) -> Result<InterfaceConfig, WireGuardError> {
        let private_key = self.private_key.ok_or_else(|| {
            WireGuardError::InvalidConfig("missing PrivateKey in [Interface]".to_string())
        })?;
        Ok(InterfaceConfig {
            private_key,
            listen_port: self.listen_port,
            addresses: self.addresses,
            mtu: self.mtu,
            dns: self.dns,
        })
    }
}

#[derive(Default)]
struct PeerBuilder {
    public_key: Option<[u8; 32]>,
    preshared_key: [u8; 32],
    allowed_ips: Vec<IpNetwork>,
    endpoint: Option<SocketAddr>,
    persistent_keepalive: Option<Duration>,
}

impl PeerBuilder {
    fn build(self) -> Result<PeerConfig, WireGuardError> {
        let public_key = self.public_key.ok_or_else(|| {
            WireGuardError::InvalidConfig("missing PublicKey in [Peer]".to_string())
        })?;
        Ok(PeerConfig {
            public_key,
            preshared_key: self.preshared_key,
            allowed_ips: self.allowed_ips,
            endpoint: self.endpoint,
            persistent_keepalive: self.persistent_keepalive,
        })
    }
}

enum Section {
    None,
    Interface(InterfaceBuilder),
    Peer(PeerBuilder),
}

fn strip_comment(line: &str) -> &str {
    let idx = line.find(['#', ';']).unwrap_or(line.len());
    line.get(..idx).unwrap_or("").trim()
}

fn parse_cidr_list(value: &str) -> Result<Vec<IpNetwork>, WireGuardError> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let net = item
            .parse::<IpNetwork>()
            .map_err(|e| WireGuardError::InvalidConfig(format!("invalid CIDR '{item}': {e}")))?;
        out.push(net);
    }
    Ok(out)
}

/// Parses a `wg-quick`-compatible configuration text.
///
/// # Errors
/// Returns [`WireGuardError::InvalidConfig`] on syntax errors or missing required fields.
pub fn parse_wg_quick(text: &str) -> Result<WgQuickConfig, WireGuardError> {
    let mut interface: Option<InterfaceConfig> = None;
    let mut peers = Vec::new();
    let mut current = Section::None;

    let flush = |sec: Section,
                 iface: &mut Option<InterfaceConfig>,
                 ps: &mut Vec<PeerConfig>|
     -> Result<(), WireGuardError> {
        match sec {
            Section::None => Ok(()),
            Section::Interface(b) => {
                if iface.is_some() {
                    return Err(WireGuardError::InvalidConfig(
                        "duplicate [Interface] section".to_string(),
                    ));
                }
                *iface = Some(b.build()?);
                Ok(())
            }
            Section::Peer(b) => {
                ps.push(b.build()?);
                Ok(())
            }
        }
    };

    for raw_line in text.lines() {
        let line = strip_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            flush(current, &mut interface, &mut peers)?;
            current = Section::Interface(InterfaceBuilder::default());
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            flush(current, &mut interface, &mut peers)?;
            current = Section::Peer(PeerBuilder::default());
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(WireGuardError::InvalidConfig(format!(
                "expected key=value, got '{line}'"
            )));
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match &mut current {
            Section::None => {
                return Err(WireGuardError::InvalidConfig(format!(
                    "key '{key}' outside section"
                )));
            }
            Section::Interface(b) => apply_interface_key(b, &key, val)?,
            Section::Peer(b) => apply_peer_key(b, &key, val)?,
        }
    }
    flush(current, &mut interface, &mut peers)?;
    let interface = interface
        .ok_or_else(|| WireGuardError::InvalidConfig("missing [Interface] section".to_string()))?;
    Ok(WgQuickConfig { interface, peers })
}

fn apply_interface_key(
    b: &mut InterfaceBuilder,
    key: &str,
    val: &str,
) -> Result<(), WireGuardError> {
    match key {
        "privatekey" => b.private_key = Some(decode_base64_key(val)?),
        "listenport" => {
            b.listen_port = Some(val.parse::<u16>().map_err(|e| {
                WireGuardError::InvalidConfig(format!("invalid ListenPort '{val}': {e}"))
            })?);
        }
        "address" => b.addresses.extend(parse_cidr_list(val)?),
        "mtu" => {
            b.mtu =
                Some(val.parse::<u16>().map_err(|e| {
                    WireGuardError::InvalidConfig(format!("invalid MTU '{val}': {e}"))
                })?);
        }
        "dns" => {
            for part in val.split(',') {
                let s = part.trim();
                if s.is_empty() {
                    continue;
                }
                if let Ok(ip) = s.parse::<IpAddr>() {
                    b.dns.push(ip);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_peer_key(b: &mut PeerBuilder, key: &str, val: &str) -> Result<(), WireGuardError> {
    match key {
        "publickey" => b.public_key = Some(decode_base64_key(val)?),
        "presharedkey" => b.preshared_key = decode_base64_key(val)?,
        "allowedips" => b.allowed_ips.extend(parse_cidr_list(val)?),
        "endpoint" => {
            b.endpoint = Some(val.parse::<SocketAddr>().map_err(|e| {
                WireGuardError::InvalidConfig(format!("invalid Endpoint '{val}': {e}"))
            })?);
        }
        "persistentkeepalive" => {
            let secs = val.parse::<u64>().map_err(|e| {
                WireGuardError::InvalidConfig(format!("invalid PersistentKeepalive '{val}': {e}"))
            })?;
            b.persistent_keepalive = (secs > 0).then(|| Duration::from_secs(secs));
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = u32::from(*chunk.first().unwrap_or(&0));
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            let idx = [
                ((n >> 18) & 0x3F) as usize,
                ((n >> 12) & 0x3F) as usize,
                ((n >> 6) & 0x3F) as usize,
                (n & 0x3F) as usize,
            ];
            for (pos, &i) in idx.iter().enumerate() {
                if pos > chunk.len() {
                    out.push('=');
                } else if let Some(&ch) = TABLE.get(i) {
                    out.push(ch as char);
                }
            }
        }
        out
    }

    #[test]
    fn parse_dual_stack_wg_quick_config() {
        let priv_key = [0x11u8; 32];
        let pub_key = [0x22u8; 32];
        let psk = [0x33u8; 32];
        let cfg_text = format!(
            "# sample wg-quick config\n\
             [Interface]\n\
             PrivateKey = {}\n\
             Address = 10.0.0.2/24, fd00::2/64\n\
             ListenPort = 51820\n\
             MTU = 1420\n\
             DNS = 1.1.1.1, 2606:4700:4700::1111\n\
             \n\
             [Peer]\n\
             PublicKey = {}\n\
             PresharedKey = {}\n\
             AllowedIPs = 10.0.0.0/24, fd00::/64\n\
             Endpoint = [2001:db8::1]:51820\n\
             PersistentKeepalive = 25\n",
            encode_base64(&priv_key),
            encode_base64(&pub_key),
            encode_base64(&psk),
        );

        let parsed = parse_wg_quick(&cfg_text).unwrap();
        assert_eq!(parsed.interface.private_key, priv_key);
        assert_eq!(parsed.interface.listen_port, Some(51820));
        assert_eq!(parsed.interface.addresses.len(), 2);
        assert_eq!(parsed.interface.mtu, Some(1420));
        assert_eq!(parsed.interface.dns.len(), 2);
        assert_eq!(parsed.peers.len(), 1);
        let peer = parsed.peers.first().unwrap();
        assert_eq!(peer.public_key, pub_key);
        assert_eq!(peer.preshared_key, psk);
        assert_eq!(peer.allowed_ips.len(), 2);
        assert_eq!(peer.endpoint, Some("[2001:db8::1]:51820".parse().unwrap()));
        assert_eq!(peer.persistent_keepalive, Some(Duration::from_secs(25)));
    }

    #[test]
    fn parse_wg_quick_rejects_missing_private_key() {
        assert!(parse_wg_quick("[Interface]\nListenPort = 51820\n").is_err());
    }

    #[test]
    fn decode_base64_key_rejects_wrong_length() {
        assert!(decode_base64_key(&encode_base64(&[1u8; 16])).is_err());
    }
}

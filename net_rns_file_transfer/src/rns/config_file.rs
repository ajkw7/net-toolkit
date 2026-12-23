//! Reads the `[interfaces]` section of Reticulum's `~/.reticulum/config` and
//! starts the interfaces it describes.

use crate::rns::auto::{AutoConfig, AutoInterface};
use crate::rns::interface::{
    MultiInterface, PacketInterface, TcpClientInterface, TcpListenerInterface, UdpInterface,
};
use crate::rns::{RnsError, RnsResult};
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Parsed interface entry from a Reticulum config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceConfig {
    /// Peer discovery on the local network.
    Auto {
        /// Interface name.
        name: String,
        /// Discovery settings.
        config: AutoConfig,
    },
    /// TCP client connecting to a remote Reticulum node.
    TcpClient {
        /// Interface name.
        name: String,
        /// Target host.
        target_host: String,
        /// Target port.
        target_port: u16,
        /// Whether to use KISS instead of HDLC framing.
        kiss_framing: bool,
    },
    /// TCP server accepting Reticulum clients.
    TcpServer {
        /// Interface name.
        name: String,
        /// Listen IP address.
        listen_ip: String,
        /// Listen port.
        listen_port: u16,
    },
    /// Direct UDP interface.
    Udp {
        /// Interface name.
        name: String,
        /// Listen IP address.
        listen_ip: String,
        /// Listen port.
        listen_port: u16,
        /// Forward IP address.
        forward_ip: String,
        /// Forward port.
        forward_port: u16,
    },
}

/// Resolves the default Reticulum configuration directory
/// (`NETFT_RNS_CONFIG_DIR` or `~/.reticulum`).
pub fn default_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("NETFT_RNS_CONFIG_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".reticulum")
}

/// Loads the enabled interfaces from `<config_dir>/config`, defaulting to a
/// single `AutoInterface` if the file does not exist. A file that enables no
/// interface yields none: the user turned them off.
pub fn load_interfaces(config_dir: &Path) -> RnsResult<Vec<InterfaceConfig>> {
    match std::fs::read_to_string(config_dir.join("config")) {
        Ok(contents) => Ok(parse_interfaces(&contents)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![InterfaceConfig::Auto {
            name: "Default Interface".to_string(),
            config: AutoConfig::default(),
        }]),
        Err(e) => Err(e.into()),
    }
}

/// Starts all interfaces configured in `config_dir`. Ones that fail to start
/// are logged and skipped, but at least one has to work.
pub fn start_interfaces(config_dir: &Path) -> RnsResult<Arc<dyn PacketInterface>> {
    let configs = load_interfaces(config_dir)?;
    let mut started = Vec::new();
    let mut last_err = RnsError::NotFound(format!(
        "no supported interface is enabled in {}",
        config_dir.join("config").display()
    ));
    for config in &configs {
        match start_interface(config) {
            Ok(iface) => started.push(iface),
            Err(e) => {
                log::error!("could not start interface {}: {e}", config.name());
                last_err = e;
            }
        }
    }
    match started.pop() {
        None => Err(last_err),
        Some(only) if started.is_empty() => Ok(only),
        Some(last) => {
            started.push(last);
            Ok(Arc::new(MultiInterface::new(started)))
        }
    }
}

impl InterfaceConfig {
    /// The interface's name in the config file.
    pub fn name(&self) -> &str {
        match self {
            Self::Auto { name, .. }
            | Self::TcpClient { name, .. }
            | Self::TcpServer { name, .. }
            | Self::Udp { name, .. } => name,
        }
    }
}

fn resolve(host: &str, port: u16) -> RnsResult<SocketAddr> {
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| RnsError::NotFound(format!("{host} has no address")))
}

fn start_interface(config: &InterfaceConfig) -> RnsResult<Arc<dyn PacketInterface>> {
    Ok(match config {
        InterfaceConfig::Auto { config, .. } => Arc::new(AutoInterface::new(config.clone())?),
        InterfaceConfig::TcpClient {
            target_host,
            target_port,
            kiss_framing,
            ..
        } => Arc::new(TcpClientInterface::persistent(
            target_host,
            *target_port,
            *kiss_framing,
        )),
        InterfaceConfig::TcpServer {
            listen_ip,
            listen_port,
            ..
        } => Arc::new(TcpListenerInterface::bind(resolve(
            listen_ip,
            *listen_port,
        )?)?),
        InterfaceConfig::Udp {
            listen_ip,
            listen_port,
            forward_ip,
            forward_port,
            ..
        } => Arc::new(UdpInterface::bind(
            resolve(listen_ip, *listen_port)?,
            resolve(forward_ip, *forward_port)?,
        )?),
    })
}

/// Strips quotes, or an unquoted trailing comment, from a config value.
fn clean_value(raw: &str) -> String {
    let raw = raw.trim();
    for quote in ['"', '\''] {
        if let Some(rest) = raw.strip_prefix(quote)
            && let Some((inner, _)) = rest.split_once(quote)
        {
            return inner.to_string();
        }
    }
    raw.split('#').next().unwrap_or("").trim().to_string()
}

/// Parses the enabled interfaces out of Reticulum config file text.
pub fn parse_interfaces(text: &str) -> Vec<InterfaceConfig> {
    let mut in_interfaces = false;
    let mut blocks: Vec<(String, HashMap<String, String>)> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[[") {
            if in_interfaces && let Some((name, _)) = rest.split_once("]]") {
                blocks.push((name.trim().to_string(), HashMap::new()));
            }
        } else if let Some(rest) = line.strip_prefix('[') {
            let section = rest.split(']').next().unwrap_or("").trim();
            in_interfaces = section.eq_ignore_ascii_case("interfaces");
        } else if in_interfaces
            && let Some((key, value)) = line.split_once('=')
            && let Some((_, block)) = blocks.last_mut()
        {
            block.insert(key.trim().to_ascii_lowercase(), clean_value(value));
        }
    }
    blocks
        .into_iter()
        .filter_map(|(name, block)| build_interface(name, &block))
        .collect()
}

fn is_true(block: &HashMap<String, String>, key: &str) -> bool {
    block
        .get(key)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1"))
}

fn build_interface(name: String, block: &HashMap<String, String>) -> Option<InterfaceConfig> {
    if !is_true(block, "enabled") && !is_true(block, "interface_enabled") {
        return None;
    }
    // Such networks authenticate every packet. Joining one without that would
    // not work, and would put our traffic on it in the clear.
    let access_keys = ["networkname", "network_name", "passphrase", "pass_phrase"];
    if access_keys
        .iter()
        .any(|k| block.get(*k).is_some_and(|v| !v.is_empty()))
    {
        log::error!("skipping interface {name}: network_name/passphrase are not supported");
        return None;
    }
    let kind = block.get("type").map_or("", String::as_str);
    let built = match kind {
        "AutoInterface" => Some(InterfaceConfig::Auto {
            name: name.clone(),
            config: auto_config(block),
        }),
        "TCPClientInterface" => tcp_client(&name, block),
        "TCPServerInterface" => tcp_server(&name, block),
        "UDPInterface" => udp(&name, block),
        _ => {
            log::warn!("skipping interface {name}: type {kind:?} is not supported");
            return None;
        }
    };
    if built.is_none() {
        log::error!("skipping interface {name}: incomplete or invalid settings");
    }
    built
}

fn port(block: &HashMap<String, String>, keys: &[&str]) -> Option<u16> {
    keys.iter().find_map(|k| block.get(*k))?.parse().ok()
}

fn tcp_client(name: &str, block: &HashMap<String, String>) -> Option<InterfaceConfig> {
    Some(InterfaceConfig::TcpClient {
        name: name.to_string(),
        target_host: block.get("target_host")?.clone(),
        target_port: port(block, &["target_port"])?,
        kiss_framing: is_true(block, "kiss_framing"),
    })
}

/// `device` binds to a system interface, which is not supported; listening on
/// every address instead would expose more than was asked for.
fn listen_ip(block: &HashMap<String, String>) -> Option<String> {
    match block.get("listen_ip") {
        Some(ip) => Some(ip.clone()),
        None if block.contains_key("device") => None,
        None => Some("0.0.0.0".to_string()),
    }
}

fn tcp_server(name: &str, block: &HashMap<String, String>) -> Option<InterfaceConfig> {
    Some(InterfaceConfig::TcpServer {
        name: name.to_string(),
        listen_ip: listen_ip(block)?,
        listen_port: port(block, &["port", "listen_port"])?,
    })
}

fn udp(name: &str, block: &HashMap<String, String>) -> Option<InterfaceConfig> {
    Some(InterfaceConfig::Udp {
        name: name.to_string(),
        listen_ip: listen_ip(block)?,
        listen_port: port(block, &["listen_port", "port"])?,
        forward_ip: block.get("forward_ip")?.clone(),
        forward_port: port(block, &["forward_port", "port"])?,
    })
}

fn auto_config(block: &HashMap<String, String>) -> AutoConfig {
    let defaults = AutoConfig::default();
    let list = |key: &str| {
        block.get(key).map_or_else(Vec::new, |v| {
            v.split(',')
                .map(clean_value)
                .filter(|item| !item.is_empty())
                .collect()
        })
    };
    let scope = match block
        .get("discovery_scope")
        .map(|v| v.to_ascii_lowercase())
        .as_deref()
    {
        Some("admin") => 0x4,
        Some("site") => 0x5,
        Some("organisation") => 0x8,
        Some("global") => 0xE,
        _ => defaults.scope,
    };
    AutoConfig {
        group_id: block.get("group_id").cloned().unwrap_or(defaults.group_id),
        scope,
        permanent_address: block
            .get("multicast_address_type")
            .is_some_and(|v| v.eq_ignore_ascii_case("permanent")),
        discovery_port: port(block, &["discovery_port"]).unwrap_or(defaults.discovery_port),
        data_port: port(block, &["data_port"]).unwrap_or(defaults.data_port),
        devices: list("devices"),
        ignored_devices: list("ignored_devices"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const EXAMPLE: &str = r#"
[reticulum]
  enable_transport = No

[interfaces]
  # A comment
  [[Default Interface]]
    type = AutoInterface
    enabled = Yes
    group_id = "my group"  # inline comment
    discovery_scope = admin
    devices = eth0, wlan0

  [[Remote TCP]]
    type = TCPClientInterface
    interface_enabled = true
    target_host = 127.0.0.1 # home
    target_port = 4242

  [[Disabled]]
    type = TCPServerInterface
    enabled = No
    listen_port = 5000

  [[Never enabled]]
    type = TCPServerInterface
    listen_port = 5001

  [[Private]]
    type = TCPServerInterface
    enabled = yes
    listen_port = 5002
    passphrase = secret

  [[LAN]]
    type = UDPInterface
    enabled = yes
    port = 4243
    forward_ip = 255.255.255.255

[logging]
  [[Not an interface]]
    type = TCPServerInterface
    enabled = yes
    listen_port = 5003
"#;

    #[test]
    fn parses_only_enabled_supported_interfaces() {
        let parsed = parse_interfaces(EXAMPLE);
        assert_eq!(
            parsed,
            vec![
                InterfaceConfig::Auto {
                    name: "Default Interface".into(),
                    config: AutoConfig {
                        group_id: "my group".into(),
                        scope: 4,
                        devices: vec!["eth0".into(), "wlan0".into()],
                        ..AutoConfig::default()
                    },
                },
                InterfaceConfig::TcpClient {
                    name: "Remote TCP".into(),
                    target_host: "127.0.0.1".into(),
                    target_port: 4242,
                    kiss_framing: false,
                },
                InterfaceConfig::Udp {
                    name: "LAN".into(),
                    listen_ip: "0.0.0.0".into(),
                    listen_port: 4243,
                    forward_ip: "255.255.255.255".into(),
                    forward_port: 4243,
                },
            ]
        );
    }

    #[test]
    fn missing_config_defaults_to_auto_but_an_empty_one_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let parsed = load_interfaces(dir.path()).unwrap();
        assert!(matches!(parsed.as_slice(), [InterfaceConfig::Auto { .. }]));
        std::fs::write(dir.path().join("config"), "[interfaces]\n").unwrap();
        assert!(load_interfaces(dir.path()).unwrap().is_empty());
        assert!(start_interfaces(dir.path()).is_err());
    }

    #[test]
    fn configured_interfaces_are_started_and_exchange_packets() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let server_dir = tempfile::tempdir().unwrap();
        let client_dir = tempfile::tempdir().unwrap();
        let server_cfg = format!(
            "[interfaces]\n[[S]]\ntype = TCPServerInterface\nenabled = yes\n\
             listen_ip = 127.0.0.1\nlisten_port = {port}\n"
        );
        let client_cfg = format!(
            "[interfaces]\n[[C]]\ntype = TCPClientInterface\nenabled = yes\n\
             target_host = localhost\ntarget_port = {port}\n"
        );
        std::fs::write(server_dir.path().join("config"), server_cfg).unwrap();
        std::fs::write(client_dir.path().join("config"), client_cfg).unwrap();
        let server = start_interfaces(server_dir.path()).unwrap();
        let client = start_interfaces(client_dir.path()).unwrap();
        assert_eq!(
            client.recv_timeout(Duration::from_millis(20)).unwrap(),
            None
        );
        client.send(b"hello").unwrap();
        let (pkt, route) = server.recv_from(Duration::from_secs(3)).unwrap().unwrap();
        assert_eq!(pkt, b"hello");
        server.send_to(b"hi", route).unwrap();
        assert_eq!(
            client.recv_timeout(Duration::from_secs(3)).unwrap(),
            Some(b"hi".to_vec())
        );
    }
}

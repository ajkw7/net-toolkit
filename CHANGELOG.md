# Changelog

All notable changes to this workspace are documented here. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and each crate is versioned independently (though they currently all
sit at the same `0.1.0`) per [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Workspace

### net_sniffer
- Packet sniffer with protocol dissection (Ethernet, ARP, IPv4/IPv6
  with fragment handling, TCP, UDP, ICMP/ICMPv6, DNS, HTTP), flow
  tracking, and `.pcap` export. Live capture is available on
  `cfg(not(target_os = "windows"))` only; the crate still builds and
  its platform-independent modules still test on Windows.

### net_ssh_guard
- SSH brute-force guard: tails an sshd auth log, applies threshold /
  allowlist / subnet-escalation / GeoIP policy, and enforces bans
  through nftables or, on Linux, an eBPF/XDP backend.

### net_rf_mapper
- Renders a sparse 3D grid of RF signal-strength readings as a
  colored voxel cube (`wgpu` + `winit`), with JSON and CSV
  persistence for voxel maps and an extension point (`Sensor`) for
  live hardware.

### net_wireless
- Protocol logic and host-driver bindings for a dozen wireless modes:
  BLE, LoRaWAN, 6LoWPAN, Zigbee/EZSP, Thread/Spinel, NFC, cellular AT
  commands, and more — see the crate's README for the full list and
  what's real vs. a documented extension point per mode.

### net_rns_file_transfer
- Reticulum (RNS) file transfer client (`netft`), driving the RNS
  Python library over a line-delimited JSON bridge subprocess
  (`rns_bridge/`) since RNS has no Rust implementation.

# net_wireless

Twelve wireless communication modes, each handled the way it can honestly
be handled — real protocol logic or a real host-side driver where one
exists, a narrowly-scoped real capability where only part of the picture
is implementable, or a documented extension point (never a fake one)
where a full implementation would mean reimplementing a certified
multi-year stack this crate has no business claiming to provide.

## Modes

| Mode | Module | What's real |
|---|---|---|
| 6LoWPAN | [`sixlowpan`](src/sixlowpan.rs) | RFC 6282 header compression/fragmentation — pure logic over an [`ieee802154::Ieee802154Radio`](src/ieee802154.rs) |
| LoRaWAN | [`lorawan`](src/lorawan.rs) | MAC frame build/parse, AES-CMAC MIC, payload cipher — pure logic over a `LoraRadio` |
| Thread | [`spinel`](src/spinel.rs) / [`thread`](src/thread.rs) | Real Spinel protocol driver talking to a Thread radio co-processor (RCP) |
| Zigbee | [`ezsp`](src/ezsp.rs) / [`zigbee`](src/zigbee.rs) | Real EZSP protocol driver talking to a Zigbee network co-processor (NCP) |
| Bluetooth (classic) | [`hci`](src/hci.rs) / [`bluetooth_classic`](src/bluetooth_classic.rs) | Real HCI-over-H4 driver over a UART-attached controller |
| BLE | [`ble`](src/ble.rs) | Real scan/connect/read/write/notify via `btleplug`, using the host OS's own BLE stack |
| NFC + RFID | [`nfc`](src/nfc.rs) | Real reader list / APDU transceive via PC/SC — the same host interface covers both |
| Wi-Fi HaLow | [`wifi_halow`](src/wifi_halow.rs) | Real PHY-band detection on Linux (`iw`); HaLow itself is ordinary Wi-Fi to applications, so there's no separate transport to implement |
| Cellular IoT (LTE-M/NB-IoT) + 4G/5G | [`cellular`](src/cellular.rs) | Real AT-command driver (`AT+CSQ`, `AT+CEREG?`, ...) — the actual control interface these modems expose, regardless of generation |
| Satellite IoT | [`satellite`](src/satellite.rs) | Real AT-command driver (`AT+SBDWT`/`AT+SBDIX`/`AT+SBDRT`), Iridium SBD-style |

None of this ships a driver for a specific radio chip — that's always
hardware this crate can't know about. Where the underlying radio has to
be supplied by the caller ([`ieee802154::Ieee802154Radio`](src/ieee802154.rs),
`lorawan::LoraRadio`), the shipped default (`Null*`) honestly reports
"unavailable" rather than faking a connection — same stance
[`net_rf_mapper`](../net_rf_mapper)'s `Sensor` trait takes.

## Quick start

Serial-attached co-processors (Spinel/EZSP/HCI/AT) all follow the same
shape: open a real port, wrap it in the mode's driver.

```rust,no_run
use std::time::Duration;
use net_wireless::cellular;

let mut modem = cellular::open_serial("/dev/ttyUSB0", 115200, Duration::from_secs(2))?;
let signal = modem.signal_quality()?;
println!("RSSI: {:?} dBm", signal.rssi_dbm);
# Ok::<(), net_wireless::SerialDriverError>(())
```

6LoWPAN and LoRaWAN are pure codecs — no I/O of their own, so they work
the same whether the frame ends up on a real radio or a test fixture:

```rust
use net_wireless::sixlowpan::{compress, decompress, Ipv6Header};

let header = Ipv6Header {
    traffic_class: 0,
    flow_label: 0,
    next_header: 17,
    hop_limit: 64,
    src: "2001:db8::1".parse().unwrap(),
    dst: "2001:db8::2".parse().unwrap(),
};
let compressed = compress(&header, b"payload", None, None);
let (decoded, payload) = decompress(&compressed, None, None).unwrap();
assert_eq!(decoded, header);
assert_eq!(payload, b"payload");
```

## Errors

Four typed error enums, one per family of failure mode, so callers don't
need to depend on `anyhow`, `btleplug`, `pcsc`, or `serialport` themselves
just to match on a result:

- [`LinkError`](src/error.rs) — a raw radio trait (802.15.4, LoRa PHY) has
  no hardware attached, or a read/write on it failed.
- [`CodecError`](src/error.rs) — a 6LoWPAN/LoRaWAN frame was truncated,
  malformed, or failed MIC verification.
- [`ShortRangeError`](src/error.rs) — the BLE (`btleplug`) or NFC/RFID
  (`pcsc`) backend has no adapter/reader, or a device operation failed.
- [`SerialDriverError`](src/error.rs) — a serial co-processor driver
  (AT/Spinel/EZSP/HCI) couldn't open its port, timed out, or got a
  malformed/failed response.

## Known gaps

Documented rather than silently missing, following this workspace's own
convention (see [`net_rns_file_transfer`](../net_rns_file_transfer)'s
README):

- **6LoWPAN**: no next-header compression (NHC) or address-context
  extension (stateful compression) — next headers and non-link-local
  addresses are always carried inline, which is always valid, just not
  maximally compressed.
- **Zigbee (EZSP)**: the ASH transport's sequence-numbered ACK/NAK/retransmit
  reliability layer isn't implemented, only EZSP's own frame format. Fine
  for a short direct UART/USB link; not for a long noisy cable run.
- **Bluetooth classic (HCI)**: command/event framing plus `HCI_Reset` only —
  not a full L2CAP/RFCOMM/profile stack. For data transfer, use
  [`ble`](src/ble.rs) instead, which goes through the host OS's complete
  Bluetooth stack.
- **Wi-Fi HaLow**: PHY-band detection only, Linux only (via `iw`) — HaLow
  data traffic is ordinary networking once a vendor driver has associated,
  so there's nothing HaLow-specific left for this crate to carry.
- **Spinel**: only unencoded (non-packed) command/property IDs, which
  covers every foundational Spinel 1.x operation; extended property IDs
  above 127 aren't supported.

## Prerequisites

- **BLE** (`ble`): needs the host's Bluetooth stack running (`bluetoothd`
  on Linux, Bluetooth service on Windows, enabled radio on macOS).
- **NFC/RFID** (`nfc`): needs a PC/SC layer available — built into Windows
  (WinSCard) and macOS, but Linux needs `pcscd` + `libpcsclite` installed
  and running.
- **Serial-attached drivers** (`cellular`, `satellite`, `thread`, `zigbee`,
  `bluetooth_classic`): on Linux/macOS, the user typically needs to be in
  the `dialout` (or equivalent) group to open `/dev/tty*` without root.

## Testing

```sh
cargo test -p net_wireless
```

Codec and framing logic (6LoWPAN, LoRaWAN, HDLC-lite, AT/Spinel/EZSP/HCI
parsing) is tested with real round-trip and mock-transport tests inline
per module (`#[cfg(test)] mod tests`), matching this workspace's
convention. The OS-backed modes (`ble`, `nfc`, `wifi_halow`'s Linux path)
aren't — hardware-in-the-loop testing is out of scope for `cargo test`,
same as `net_rf_mapper`'s live sensor path.

# net_wireless

Protocol codecs and host drivers for eleven wireless modes. No chip-specific radio drivers are included; caller-supplied radio traits (`ieee802154::Ieee802154Radio`, `lorawan::LoraRadio`) default to `Null*` implementations that return "unavailable".

## Modes

| Mode | Module(s) | Implemented Scope |
| --- | --- | --- |
| 6LoWPAN | [`sixlowpan`](src/sixlowpan.rs) | RFC 6282 header compression/fragmentation over `Ieee802154Radio` |
| LoRaWAN | [`lorawan`](src/lorawan.rs) | MAC frame build/parse, AES-CMAC MIC, payload cipher over `LoraRadio` |
| Thread | [`spinel`](src/spinel.rs), [`thread`](src/thread.rs) | Spinel protocol driver for a Thread radio co-processor (RCP) |
| Zigbee | [`ezsp`](src/ezsp.rs), [`zigbee`](src/zigbee.rs) | EZSP protocol driver for a Zigbee network co-processor (NCP) |
| Bluetooth (classic) | [`hci`](src/hci.rs), [`l2cap`](src/l2cap.rs), [`rfcomm`](src/rfcomm.rs) | HCI-over-H4 (incl. ACL setup), L2CAP mux, and RFCOMM data channels |
| BLE | [`ble`](src/ble.rs) | Scan, connect, read, write, notify via `btleplug` (host OS BLE stack) |
| NFC + RFID | [`nfc`](src/nfc.rs) | Reader enumeration and APDU transceive via PC/SC |
| Wi-Fi HaLow | [`wifi_halow`](src/wifi_halow.rs) | Linux PHY-band detection via `iw` (IP traffic uses normal OS networking) |
| Cellular IoT / 4G / 5G | [`cellular`](src/cellular.rs) | AT-command driver (`AT+CSQ`, `AT+CEREG?`, ...) |
| Satellite IoT | [`satellite`](src/satellite.rs) | Iridium SBD-style AT driver (`AT+SBDWT`, `AT+SBDIX`, `AT+SBDRT`) |
| EnOcean | [`enocean`](src/enocean.rs) | EnOcean Serial Protocol 3 (ESP3) UART framing and packet types |

## Quick Start

```rust,no_run
use std::time::Duration;
use net_wireless::cellular;

let mut modem = cellular::open_serial("/dev/ttyUSB0", 115200, Duration::from_secs(2))?;
let signal = modem.signal_quality()?;
println!("RSSI: {:?} dBm", signal.rssi_dbm);
# Ok::<(), net_wireless::SerialDriverError>(())
```

```rust
use net_wireless::sixlowpan::{compress, decompress, AddressContexts, Ipv6Header};

let header = Ipv6Header {
    traffic_class: 0, flow_label: 0, next_header: 6, hop_limit: 64,
    src: "2001:db8::1".parse().unwrap(), dst: "2001:db8::2".parse().unwrap(),
};
let contexts = AddressContexts::new(); // use AddressContexts::set for 0-128 bit prefix contexts
let compressed = compress(&header, b"payload", None, None, &contexts);
let (decoded, payload) = decompress(&compressed, None, None, &contexts).unwrap();
assert_eq!(decoded, header);
assert_eq!(payload.as_ref(), b"payload");
```

Passing `next_header: 17` (UDP) or an IPv6 Extension Header (Hop-by-Hop, Routing, Fragment, Destination Options, Mobility) compresses those headers too (chaining into NHC-UDP when applicable).

```rust,no_run
use std::time::Duration;
use net_wireless::hci::{HciController, BdAddr, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1};
use net_wireless::l2cap::{L2capMux, PSM_RFCOMM};
use net_wireless::rfcomm::RfcommSession;
use net_wireless::serial_transport;

let port = serial_transport::open("/dev/rfcomm0", 115_200, Duration::from_secs(2))?;
let mut hci = HciController::new(port);
hci.reset()?;
let handle = hci.create_connection(
    BdAddr([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]),
    ACL_PACKET_TYPE_ANY,
    PAGE_SCAN_REPETITION_MODE_R1,
)?;
let mut mux = L2capMux::new(&mut hci, handle);
let channel = mux.connect_channel(PSM_RFCOMM)?;
let mut rfcomm = RfcommSession::open(mux, channel, true)?;
rfcomm.open_channel(1)?;
rfcomm.send(1, b"AT\r")?;
let reply = rfcomm.recv(1)?;
# Ok::<(), net_wireless::SerialDriverError>(())
```

## Errors

- [`LinkError`](src/error.rs): missing radio hardware or 802.15.4 / LoRa I/O failure.
- [`CodecError`](src/error.rs): truncated/malformed 6LoWPAN or LoRaWAN frame, or failed MIC check.
- [`ShortRangeError`](src/error.rs): missing BLE/NFC adapter or device operation failure.
- [`SerialDriverError`](src/error.rs): serial port open failure, timeout, or bad AT/Spinel/EZSP/HCI response.

## Limits and Prerequisites

- **6LoWPAN**: supports `LOWPAN_NHC` for UDP (RFC 6282 §4.3.3) and IPv6 Extension Headers (§4.2), 0–128 bit `AddressContext` (§3.1.1), and stateless/unicast-prefix multicast (§3.2.3/§3.2.4, RFC 3306/3956); omits `EID=7` nested IPv6 headers. Encoder always sends the UDP checksum (`C=0`), preserves trailing Pad1/PadN, and chains 1 extension header; `decompress` accepts elided checksums/padding and longer chains.
- **Bluetooth classic**: supports concurrent L2CAP channels in Basic or ERTM (`connect_channel_ertm`/`accept_channel_ertm` with Basic fallback, `TxWindow <= 63`), `RPN`/`RLS`/`FCON`/`FCOFF`/`TEST` MCC commands, and credit-based flow replenishment. Omits Extended Control Field/Window Size, Streaming Mode, and higher profiles (e.g., SPP).
- **Wi-Fi HaLow**: Linux `iw` band detection only.
- **OS setup**: BLE requires the OS Bluetooth service (`bluetoothd` on Linux); NFC requires PC/SC (`pcscd` + `libpcsclite` on Linux); serial drivers require `/dev/tty*` permissions (`dialout` group on Linux/macOS).

## Testing

```sh
cargo test -p net_wireless
```

Covers codecs/framing (6LoWPAN, LoRaWAN, HDLC-lite, AT/Spinel/EZSP/HCI) with mock transports; OS-backed modes (`ble`, `nfc`, Linux `wifi_halow`) are not hardware-tested here. See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.

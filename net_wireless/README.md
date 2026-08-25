# net_wireless

Twelve wireless modes — real protocol logic, a real host-side driver, or
a narrowly-scoped real capability, never a fake one. See "What's real"
below per mode, and "Known gaps" for what's deliberately out of scope.

## Modes

| Mode | Module | What's real |
| --- | --- | --- |
| 6LoWPAN | [`sixlowpan`](src/sixlowpan.rs) | RFC 6282 header compression/fragmentation — pure logic over an [`ieee802154::Ieee802154Radio`](src/ieee802154.rs) |
| LoRaWAN | [`lorawan`](src/lorawan.rs) | MAC frame build/parse, AES-CMAC MIC, payload cipher — pure logic over a `LoraRadio` |
| Thread | [`spinel`](src/spinel.rs) / [`thread`](src/thread.rs) | Real Spinel protocol driver talking to a Thread radio co-processor (RCP) |
| Zigbee | [`ezsp`](src/ezsp.rs) / [`zigbee`](src/zigbee.rs) | Real EZSP protocol driver talking to a Zigbee network co-processor (NCP) |
| Bluetooth (classic) | [`hci`](src/hci.rs) / [`l2cap`](src/l2cap.rs) / [`rfcomm`](src/rfcomm.rs) | Real HCI-over-H4 driver (incl. ACL connection setup) plus a real L2CAP/RFCOMM stack over it — enough for one RFCOMM data channel end to end |
| BLE | [`ble`](src/ble.rs) | Real scan/connect/read/write/notify via `btleplug`, using the host OS's own BLE stack |
| NFC + RFID | [`nfc`](src/nfc.rs) | Real reader list / APDU transceive via PC/SC — the same host interface covers both |
| Wi-Fi HaLow | [`wifi_halow`](src/wifi_halow.rs) | Real PHY-band detection on Linux (`iw`); HaLow itself is ordinary Wi-Fi to applications, so there's no separate transport to implement |
| Cellular IoT (LTE-M/NB-IoT) + 4G/5G | [`cellular`](src/cellular.rs) | Real AT-command driver (`AT+CSQ`, `AT+CEREG?`, ...) — the actual control interface these modems expose, regardless of generation |
| Satellite IoT | [`satellite`](src/satellite.rs) | Real AT-command driver (`AT+SBDWT`/`AT+SBDIX`/`AT+SBDRT`), Iridium SBD-style |

None of this ships a driver for a specific radio chip. Where a radio
must be supplied by the caller ([`ieee802154::Ieee802154Radio`](src/ieee802154.rs),
`lorawan::LoraRadio`), the shipped `Null*` default honestly reports
"unavailable" rather than faking a connection.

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
use net_wireless::sixlowpan::{compress, decompress, AddressContexts, Ipv6Header};

let header = Ipv6Header {
    traffic_class: 0,
    flow_label: 0,
    next_header: 6, // not UDP, so this stays a plain inline payload below
    hop_limit: 64,
    src: "2001:db8::1".parse().unwrap(),
    dst: "2001:db8::2".parse().unwrap(),
};
let contexts = AddressContexts::new(); // empty: stateless compression only
let compressed = compress(&header, b"payload", None, None, &contexts);
let (decoded, payload) = decompress(&compressed, None, None, &contexts).unwrap();
assert_eq!(decoded, header);
assert_eq!(payload.as_ref(), b"payload");
```

Passing `next_header: 17` (UDP) instead compresses the payload's own
8-byte UDP header too (RFC 6282 §4.3.3, ports only — see "Known gaps"),
and an IPv6 Extension Header (Hop-by-Hop, Routing, Fragment, Destination
Options, or Mobility) as `next_header` compresses that too (§4.2),
chaining into NHC-UDP for what follows if applicable.
`AddressContexts::set` registers a prefix of any length (0-128 bits, not
just `/64`) under a 4-bit context ID (RFC 6282 §3.1.2) so addresses
sharing it elide further than the link-local-only case above can.

Bluetooth classic layers on top of `hci`: bring up an ACL connection,
open an L2CAP channel on it via a mux (which can hold any number of
concurrent channels, RFCOMM or otherwise), then an RFCOMM session and
data channel:

```rust,no_run
use std::time::Duration;
use net_wireless::hci::{HciController, BdAddr, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1};
use net_wireless::l2cap::{L2capMux, PSM_RFCOMM};
use net_wireless::rfcomm::RfcommSession;
use net_wireless::serial_transport;

let port = serial_transport::open("/dev/rfcomm0", 115_200, Duration::from_secs(2))?;
let mut hci = HciController::new(port);
hci.reset()?;
let peer = BdAddr([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
let handle = hci.create_connection(peer, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1)?;

let mut mux = L2capMux::new(&mut hci, handle);
let channel = mux.connect_channel(PSM_RFCOMM)?;
let mut rfcomm = RfcommSession::open(mux, channel, true)?;
rfcomm.open_channel(1)?;
rfcomm.send(1, b"AT\r")?;
let reply = rfcomm.recv(1)?;
# Ok::<(), net_wireless::SerialDriverError>(())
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

Documented rather than silently missing:

- **6LoWPAN**: next-header compression (LOWPAN_NHC) covers UDP (RFC 6282
  §4.3.3) and IPv6 Extension Headers (§4.2: Hop-by-Hop Options, Routing,
  Fragment, Destination Options, Mobility) — not EID=7's nested IPv6
  header, which chains to another LOWPAN_IPHC header rather than
  LOWPAN_NHC and is a different, out-of-scope mechanism. The encoder
  never elides a UDP checksum (always sends the real one, RFC 6282's
  `C=0`) or trailing extension-header Pad1/PadN — it's never wrong to
  pass either through unchanged, unlike recomputing/eliding one and
  risking a mismatch — but `decompress` still correctly recomputes an
  elided checksum and restores elided padding from a peer that does
  either. `compress` only ever chains one extension-header layer deep
  before handing off to NHC-UDP or a plain inline tail; `decompress`
  accepts a longer chain from a peer that emits one. Address-context
  compression (`AddressContext`) supports any prefix length (0-128
  bits, RFC 6282 §3.1.1's own bit-merge rule), not just `/64`. Multicast
  addressing covers both stateless (§3.2.3) and context-based
  Unicast-Prefix-based (§3.2.4, RFC 3306/3956) forms.
- **Bluetooth classic (L2CAP/RFCOMM)**: any number of concurrent dynamic
  L2CAP channels (`L2capMux`) and RFCOMM data DLCs are supported, in
  either Basic mode or Enhanced Retransmission Mode (`connect_channel_ertm`/
  `accept_channel_ertm`, with automatic fallback to Basic mode if a peer
  declines) — not the Extended Control Field/Window Size option (`TxWindow`
  capped at 63, the standard control field's limit) or Streaming Mode.
  RFCOMM's `RPN`/`RLS`/`FCON`/`FCOFF`/`TEST` MCC commands are implemented
  (both sending them and auto-answering a peer's unsolicited ones), and
  credit-based flow control replenishes past the initial `PN` grant once
  the low-water mark `rfcomm_process_tx` itself uses is reached. RFCOMM
  works transparently over an ERTM channel too — it just calls
  `L2capMux::send`/`recv`, which dispatch on the channel's negotiated
  mode. A higher-level profile (e.g. SPP) is the caller's responsibility
  on top of this. For a simpler path that doesn't need any of this,
  [`ble`](src/ble.rs) goes through the host OS's complete Bluetooth stack
  instead.
- **Wi-Fi HaLow**: PHY-band detection only, Linux only (via `iw`) — HaLow
  data traffic is ordinary networking once a vendor driver has associated,
  so there's nothing HaLow-specific left for this crate to carry.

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

Codec/framing logic (6LoWPAN, LoRaWAN, HDLC-lite, AT/Spinel/EZSP/HCI
parsing) has round-trip and mock-transport tests inline per module.
OS-backed modes (`ble`, `nfc`, `wifi_halow`'s Linux path) don't —
hardware-in-the-loop testing is out of scope for `cargo test`. See
`fuzz/README.md` for the `cargo-fuzz` targets.

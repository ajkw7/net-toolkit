# net_traceroute

IPv4 ICMP traceroute (RFC 792): sends real Echo Requests with increasing
TTL on a raw socket and reports each hop's Time Exceeded, or once the
destination itself answers, Echo Reply — the same technique Unix
`traceroute` and Windows `tracert` use.

This crate ships as a library only — no `net_traceroute` binary is built
from this repo. `cli::Args` is the `clap` shape an embedding binary would
parse.

## Quick start

```rust,no_run
use net_traceroute::{trace, TraceConfig};
use std::net::Ipv4Addr;

let hops = trace(Ipv4Addr::new(8, 8, 8, 8), &TraceConfig::default(), |hop| {
    println!("{hop:?}");
})?;
# Ok::<(), net_traceroute::TracerouteError>(())
```

## Privileges

Opening a raw ICMP socket needs root or `CAP_NET_RAW` on Unix, or an
elevated/Administrator process on Windows (raw sockets of any protocol
have needed process elevation there since Windows XP SP2) — there's no
separate driver/SDK to install, unlike `net_sniffer`'s `npcap` feature,
just the one privilege check at socket-open time
([`error::TracerouteError::SocketSetup`]).

On Windows specifically, the default Windows Firewall profile commonly
drops unsolicited inbound ICMP (the Time Exceeded/Echo Reply replies this
crate depends on), which looks identical to packet loss from the
`*` output traditional traceroute shows for a non-responsive hop — if
every hop times out, check the firewall before assuming the path is
actually silent.

## Known gaps

- **IPv4 only.** IPv6 traceroute (ICMPv6, RFC 4443) would need its own
  parallel wire-format module — not implemented here.
- **No UDP/TCP probe modes.** Unix `traceroute`'s default probe is UDP
  to a high port, not ICMP Echo — some networks treat the two
  differently (a firewall permitting outbound ping but not UDP, or vice
  versa). Only the ICMP Echo mode (the default on Windows `tracert`,
  and available via `traceroute -I` on Unix) is implemented.

## Testing

```sh
cargo test -p net_traceroute
```

Wire-format tests build and parse real RFC 792 Echo Request/Reply/Time
Exceeded byte layouts (including a Time Exceeded's embedded original
packet) — round-trip and malformed-input coverage, not a live network
probe (that needs the elevated privileges above, and a real network).

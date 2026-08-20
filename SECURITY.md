# Security

This document covers the threat model and hardening knobs for each tool in
this workspace, and how to report a vulnerability.

Everything here parses or reacts to input that is, by design, untrusted:
raw packets off the wire, sshd log lines, files pushed by a remote peer.
Treat "malformed/malicious input causes a crash, a hang, unbounded memory
growth, or a wrong security decision" as a real bug in this repo, not a low
priority one.

## Reporting a vulnerability

Open a GitHub issue on this repository, or contact the maintainer directly
if the issue is sensitive enough that it shouldn't be public before a fix
ships. Please include the affected tool, the input/config that triggers it,
and the observed vs. expected behavior.

## net_ssh_guard

**Threat model:** parses attacker-influenced sshd log lines (usernames are
attacker-controlled and logged verbatim); reacts by blocking source
IPs/subnets via nftables and, optionally, an in-kernel XDP program. Because
this tool *is* a security control, its failure modes matter in both
directions: under-blocking lets an attacker through, over-blocking can lock
out a legitimate admin.

- **`allowlist`** (`config.toml`) — hosts/networks that are never banned,
  individually *or* as part of a subnet-wide escalation ban. Set this to
  your own management IP(s) before enabling `subnet_threshold`.
- **`subnet_threshold`/`subnet_mask`/`subnet_mask_v6`** — bans an entire
  subnet once enough distinct offenders are seen in it (e.g. a
  distributed brute-force). Off by default; a subnet-wide ban that would
  cover an allowlisted address is skipped and logged instead of applied.
- **`[xdp]` section** — optional in-kernel SYN-flood auto-ban, alongside
  the nftables blocking driven by log parsing. Off by default
  (`syn_threshold = 0`); requires Linux + root/CAP_BPF. This is a second,
  independent signal — log parsing and nftables blocking work the same
  with or without it.
- **`ssh.timeout`** — auto-expire bans after a duration instead of
  permanent blocks, if you'd rather bound how long a false positive can
  last.
- **`--dry-run`** — logs every ban/unban decision it *would* make without
  touching nftables/eBPF. Use this when first tuning `threshold`/
  `subnet_threshold` on a new host.

## net_sniffer

**Threat model:** dissects fully attacker-controlled raw packets
(Ethernet/ARP/IPv4/IPv6/ICMP/TCP/UDP/DNS/HTTP) off a live interface, and
needs elevated privileges (root/CAP_NET_RAW) to open the capture socket in
the first place.

- **`--drop-privileges-to <user>`** (Unix only) — drops from root to an
  unprivileged user immediately after the capture socket is opened, before
  a single byte of untrusted packet data is parsed. Recommended for any
  long-running or externally-facing capture. No effect on Windows (no
  privilege model to drop from there); requesting it there is an error,
  not a silent no-op.
- The flow table (`-v`/flow tracking) is capped at a fixed maximum entry
  count in addition to its existing idle-timeout eviction, so a burst of
  packets with many distinct (including spoofed) source addresses — a
  port scan or a flood — can't grow memory usage without bound. Once at
  capacity, already-tracked flows keep updating normally; only brand-new
  flows are (temporarily) not tracked.
- VLAN-tagged (802.1Q/802.1ad, including QinQ) traffic is unwrapped before
  protocol dispatch, so it's inspected/filtered/counted the same as
  untagged traffic rather than being silently invisible to this tool.

## net_rns_file_transfer / rns_bridge

**Threat model:** `netft` pushes/pulls files over Reticulum (RNS) via the
`rns_bridge` Python sidecar. RNS gives you address unforgeability (you know
which destination hash sent something) but **not sender authorization** —
any peer that has seen your destination's announce can open a Link and
offer you a file. There is currently no peer-identity allowlist for
*sending*; this is a known, deliberate scope limit (see below), not an
oversight.

- **Accept policy is your actual access control.** `netft receive`'s
  default requires an interactive `y/N` per incoming transfer (shown the
  size and, once known, the filename). `--auto-accept` removes that human
  gate — only use it when you trust anyone who might know or guess your
  destination hash, or you've deployed the additional controls below.
- **`NETFT_MAX_RESOURCE_SIZE`** (bytes, default 2 GiB) — hard cap on a
  single advertised transfer's size, enforced before anything else
  (including before `--auto-accept` gets a say). `RNS.Resource` buffers a
  transfer in memory as it arrives, so this bounds the worst-case memory
  impact of one accepted transfer regardless of accept policy.
- **`NETFT_MAX_CONCURRENT_LINKS`** (default 32) — hard cap on links tracked
  at once; every incoming link is otherwise accepted automatically at the
  RNS layer with no cap of its own.
- **Fail-closed accept decisions.** If the Rust side doesn't answer an
  accept/reject prompt within `RESOURCE_ACCEPT_TIMEOUT` (10s, e.g. because
  the bridge process is under load), the transfer is now **rejected**, not
  silently accepted.
- **Identity key permissions.** The Reticulum identity private key
  (`NETFT_IDENTITY_PATH`, default `~/.netft/identity`) is written `0600`
  on POSIX systems. If you're upgrading from an older version and the file
  already exists with looser permissions, `chmod 600` it yourself — this
  fix only applies at creation time, it doesn't retroactively tighten an
  existing file.
- **What's *not* covered:** sender identity authentication. If you need to
  restrict who can push files to you beyond "knows your destination hash +
  gets past the accept prompt/size cap," don't run `--auto-accept`, and
  treat your destination hash as something to share only with intended
  senders rather than publish broadly.

## net_rf_mapper

Lower attack surface than the above — it visualizes locally-supplied
sensor/CSV data rather than reacting to live network input, and doesn't run
as a privileged/always-on service. The main hardening here is robustness:
`FileTailSensor` (for polling a file an external scanning process writes
to) falls back to its last good reading rather than erroring out on a
transient torn read, and camera/input state doesn't get stuck in a bad
state on focus loss.

## net_wireless

**Threat model:** this crate itself parses very little — most modules are
either pure codecs (6LoWPAN, LoRaWAN) operating on caller-supplied bytes,
or thin drivers that hand received bytes back to the caller unparsed
beyond their own framing layer. The untrusted-input risk in this space
mostly lands on whoever implements the radio traits
(`Ieee802154Radio`/`LoraRadio`) or feeds bytes into the codecs, and on the
real backends that do talk to hardware/OS services directly:

- **LoRaWAN MIC/decrypt** (`lorawan::parse_join_request`/`parse_data_message`)
  verifies the MIC *before* trusting frame contents, and rejects on
  mismatch rather than decrypting first — a forged or replayed frame with
  a bad MIC never reaches application code.
- **6LoWPAN decompress**/fragment reassembly bounds every read against the
  declared datagram size (`Reassembler::feed`) and the input slice length,
  so a truncated or malicious frame errors out rather than reading past
  the buffer.
- **BLE** (`ble`) and **NFC/RFID** (`nfc`) go through the host's own BLE
  and PC/SC stacks (`btleplug`/`pcsc`) rather than parsing raw radio/APDU
  data themselves — any advertisement or APDU response is bytes handed
  back to the caller, not something this crate interprets beyond UID/status
  extraction in `nfc::read_uid`.
- **Serial-attached drivers** (`cellular`, `satellite`, `spinel`/`thread`,
  `ezsp`/`zigbee`, `hci`/`bluetooth_classic`) all bound their reads against
  a declared/observed length before allocating (`AtCommand`'s line loop,
  `hdlc::read_frame`'s flag-delimited read, HCI's length-prefixed event
  read) — a malformed or malicious device can cause a read error, not
  unbounded memory growth.
- **No real driver ships for a chip-level radio.** `Ieee802154Radio`,
  `LoraRadio`, `ThreadNode`, `ZigbeeNode`, and `ClassicBluetooth` all
  default to `Null*` implementations reporting "unavailable" — same stance
  as `net_rf_mapper`'s `Sensor` trait. Anyone implementing a real driver
  for one of these traits inherits the "untrusted input" threat model
  above for whatever they parse off the air.

## Workspace-wide notes

- No CI is currently configured for this repository. `cargo test
  --workspace` and, for `rns_bridge`, `python -m pytest rns_bridge/tests`
  are the two commands to run before trusting a change.
- `net_ssh_guard`'s eBPF component and `net_sniffer`'s live-capture path
  are Linux-only; they compile to a clear "unsupported on this platform"
  stub elsewhere rather than silently doing nothing. `net_wireless`
  extends the same policy to `wifi_halow` (Linux-only PHY-band detection).

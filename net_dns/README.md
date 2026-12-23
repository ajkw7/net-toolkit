# net_dns

Dependency-free DNS message (RFC 1035) and mDNS (RFC 6762) parser shared by `net_mdns`, `net_resolver`, and `net_sniffer`. A record of an unknown type or class, or with malformed rdata, is returned as `RData::Unknown`; only a structurally broken message (truncated section, bad label, or non-backward compression pointer) fails to parse.

```sh
cargo test -p net_dns
```

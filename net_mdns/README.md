# net_mdns

mDNS (RFC 6762) and DNS-SD (RFC 6763) service discovery over real multicast.

## Quick start

```rust,no_run
use net_mdns::{ServiceRecord, TxtEntry, Responder, browse};
use std::net::Ipv4Addr;
use std::time::Duration;

let found = browse("_http._tcp", "local", Duration::from_secs(2))?;
for instance in &found {
    println!("{}: {:?}:{:?}", instance.instance_name, instance.host, instance.port);
}

let record = ServiceRecord {
    instance_name: "My Server".into(),
    service_type: "_http._tcp".into(),
    domain: "local".into(),
    host: "myhost.local".into(),
    port: 8080,
    txt: vec![TxtEntry::new("path", "/")],
    addresses_v4: vec![Ipv4Addr::new(192, 168, 1, 50)],
    addresses_v6: vec![],
};
let responder = Responder::new(vec![record])?;
// responder.run(&running) announces (RFC 6762 §8.3) and answers queries until `running` is cleared.
# Ok::<(), net_mdns::MdnsError>(())
```

## Details

- `Browser`: continuous counterpart to `browse()` that re-queries on the RFC 6762 §5.2 schedule and expires stale entries.
- `Responder::new`: probes for name conflicts (RFC 6762 §8.1) and errors on collision; use `Responder::new_with_auto_rename` for `"name (2)"` auto-renaming.
- Memory bounds: tracked instances and per-instance addresses are capped (`MAX_TRACKED_INSTANCES`, `MAX_ADDRESSES_PER_INSTANCE` in `record.rs`).

## Testing

```sh
cargo test -p net_mdns
```

See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.

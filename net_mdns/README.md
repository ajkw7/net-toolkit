# net_mdns

mDNS (RFC 6762) and DNS-SD (RFC 6763) service discovery over real
multicast — no simulated network, no fake responses.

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
// responder.run(&running) announces (RFC 6762 §8.3), then answers
// queries until `running` is cleared.
# Ok::<(), net_mdns::MdnsError>(())
```

`Browser` is the continuous counterpart to `browse()`: instead of one
fixed-timeout snapshot, it keeps re-querying (RFC 6762 §5.2 schedule)
and maintains a live, self-expiring view until told to stop.

`Responder::new` probes for name conflicts (RFC 6762 §8.1) and fails
outright on one rather than auto-renaming; `Responder::new_with_auto_rename`
opts into a `"name (2)"`-style retry instead.

## Design notes

- Tracked instances/addresses are capped (`MAX_TRACKED_INSTANCES`,
  `MAX_ADDRESSES_PER_INSTANCE` in `record.rs`) so a flood of responses
  can't grow memory without bound.

## Testing

```sh
cargo test -p net_mdns
```

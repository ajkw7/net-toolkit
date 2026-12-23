# net_ssh_guard

SSH log watcher, as a program and a library (`guard::run(config_path, dry_run)`), that tails `sshd` auth logs and bans offending IPs or subnets via `nftables`, with optional Linux Aya eBPF/XDP SYN-flood blocking (`bpf.rs`, requires root/`CAP_BPF`; falls back to `nftables` log blocking with a warning if unavailable). Configured via `config.toml`.

## Setup

Create the `nftables` table, set, and rule matching `config.toml`'s `[nft]` section:

```sh
sudo nft add table inet filter
sudo nft 'add set inet filter ssh_blacklist { type ipv4_addr; flags interval,timeout; auto-merge; timeout 1h; }'
sudo nft 'add set inet filter ssh_blacklist_v6 { type ipv6_addr; flags interval,timeout; auto-merge; timeout 1h; }'
sudo nft 'add chain inet filter input { type filter hook input priority 0; }'
sudo nft add rule inet filter input ip saddr @ssh_blacklist drop
sudo nft add rule inet filter input ip6 saddr @ssh_blacklist_v6 drop
```

`firewall.rs` inserts bare elements without per-element timeouts, so set the nftables `timeout` equal to `config.toml`'s `[ssh] timeout` (which `guard.rs` enforces while running) so bans expire cleanly if the process stops. Every 30 seconds the guard compares its bans with the live set and forgets those that are gone (e.g. after a firewall reload), so those hosts are banned again on their next failures.

At startup the guard takes over the bans that an earlier run left in its sets and lifts them when their time is up (counted from the start if an element has no timeout to tell its age by). Use the sets for the guard alone: it can't tell your own entries from its bans.

## Quick start

The program needs the feature `cli`. It reads `config.toml` unless `--config` names another file:

```sh
cargo build --release -p net_ssh_guard --features cli
sudo target/release/net_ssh_guard run --dry-run   # only logs what it would ban
sudo target/release/net_ssh_guard run
sudo target/release/net_ssh_guard list
sudo target/release/net_ssh_guard unban 203.0.113.5
```

## Listing and lifting bans

```rust,no_run
for ban in net_ssh_guard::list("config.toml")? {
    println!("{ban}, expires in {:?}", ban.expires_in());
}
let lifted = net_ssh_guard::unban("config.toml", "203.0.113.5")?; // or a network
# Ok::<(), anyhow::Error>(())
```

Both work on the nftables sets directly (as root), with or without a guard running; a running guard notices an unban within 30 seconds. `unban` lifts every ban inside the given network, and fails if the address is still in the set afterwards. Lifting only a part of a wider ban (e.g. one address of a banned `/64`) needs `auto-merge` and nftables 1.0.3 or newer.

## What counts

Each rejected attempt counts, including rsyslog's `message repeated N times` lines. Rejected public keys count once per connection, since clients offer every key they hold. A successful login resets the count of its source. IPv6 is counted and banned by `/64` unless `ipv6_mask` says otherwise; if a `/64` contains an allowlisted address, only the single offending address is banned.

## Testing

```sh
cargo test -p net_ssh_guard
sudo nft list set inet filter ssh_blacklist   # inspect active bans
```

`cargo test` runs the packet filter as ordinary code. `tests/xdp_kernel.rs` loads the real XDP program into the running Linux kernel and sends it packets over a veth pair, in a network namespace that goes away with the test. It needs root and `ip`, so it only runs on request (and in `scripts/ci.sh`):

```sh
cargo --config "target.'cfg(target_os = \"linux\")'.runner = 'sudo'" \
    test -p net_ssh_guard --test xdp_kernel -- --ignored
```

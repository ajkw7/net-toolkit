# net_ssh_guard

Library-only SSH log watcher (`guard::run(config_path, dry_run)`) that tails `sshd` auth logs and bans offending IPs or subnets via `nftables`, with optional Linux eBPF/XDP SYN-flood blocking (`bpf.rs`, requires root/`CAP_BPF`; falls back to `nftables` log blocking with a warning if unavailable). Configured via `config.toml`.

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

`firewall.rs` inserts bare elements without per-element timeouts, so set the nftables `timeout` equal to `config.toml`'s `[ssh] timeout` (which `guard.rs` enforces while running) so bans expire cleanly if the process stops.

## Testing

```sh
cargo test -p net_ssh_guard
sudo nft list set inet filter ssh_blacklist   # inspect active bans
```

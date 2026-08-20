# net_ssh_guard

Watches an sshd auth log and bans offending IPs (or, on repeat offenses
from the same one, whole subnets) via nftables, with an optional
in-kernel eBPF/XDP SYN-flood auto-ban on Linux. See `config.toml` for
every setting.

This crate ships as a library only — no `net_ssh_guard` binary is built
from this repo; `guard::run(config_path, dry_run)` is the entry point an
embedding binary would call.

## nftables setup

One-time setup for the table/set/rule bans are added to and removed
from (name these to match `config.toml`'s `[nft]` section):

```sh
sudo nft add table inet filter
sudo nft 'add set inet filter ssh_blacklist { type ipv4_addr; flags interval,timeout; timeout 24h; }'
sudo nft 'add chain inet filter input { type filter hook input priority 0; }'
sudo nft add rule inet filter input ip saddr @ssh_blacklist drop
```

The set's own `timeout 24h` is a safety-net expiry inside nftables
itself; `config.toml`'s `[ssh] timeout` is what actually controls ban
duration during normal operation (`guard.rs` proactively removes an
entry once it elapses) — set both to the same value to avoid surprises
if the guard process is ever down. `firewall.rs` adds/removes bare
elements (`nft add element <family> <table> <set> { <cidr> }`); no
per-element timeout is ever passed.

In-kernel XDP/eBPF enforcement (`bpf.rs`) only exists on Linux and needs
root/`CAP_BPF`. If it can't attach, a warning is logged and nftables
blocking from log parsing continues in degraded mode.

## Testing

```sh
cargo test -p net_ssh_guard
```

To verify a ban landed after a threshold trip:

```sh
sudo nft list set inet filter ssh_blacklist
```

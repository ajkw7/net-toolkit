# netSshGuard

## To setup blacklist

    1. Create nftables table
    $ sudo nft add table inet filter

    2. Create blacklist set
    $ sudo nft 'add set inet filter ssh_blacklist { type ipv4_addr; flags interval,timeout; timeout 24h; }'

    3. Create input chain
    $ sudo nft 'add chain inet filter input { type filter hook input priority 0; }'

    4. Attach blacklist set to firewall rule
    $ sudo nft add rule inet filter input ip saddr @ssh_blacklist drop

    5. Rust configuration
    Nft {
        family: "inet",
        table: "filter",
        set: "ssh_blacklist",
    }

    nft.rs runs:
    $ sudo nft add element inet filter ssh_blacklist { 192.168.1.20 timeout 24h }

## Running

    Build:

    $ cargo build -p net_ssh_guard --release

    Run (reads config.toml in the current directory by default; requires
    root for nftables and, on Linux, for attaching the XDP program):

    $ sudo ./target/release/net_ssh_guard --config config.toml

    Set RUST_LOG=info (or debug) for verbose output. Ctrl+C stops the
    watcher cleanly.

    In-kernel XDP/eBPF enforcement (bpf.rs) only exists on Linux, and
    even there needs root/CAP_BPF. If it can't attach, a warning is
    logged and the watcher continues in degraded mode: nftables
    blocking driven purely by parsing the sshd log still runs.
    
## For testing

    sudo nft list ruleset

    should show:

    set ssh_blacklist {
        type ipv4_addr
        flags interval,timeout
    }

    Then after a failed SSH threshold:

    sudo nft list set inet filter ssh_blacklist

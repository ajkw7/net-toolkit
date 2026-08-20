#include "vmlinux.h"
#include "include/ssh_guard_shared.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

/*
 * Per-source connection-attempt counters.
 *
 * LRU keeps frequently-seen addresses resident while preventing an
 * attacker from exhausting kernel memory simply by rotating through
 * many unique source IPs.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_key);
    __type(value, struct attempt_info);
} ip_map SEC(".maps");

/*
 * Explicitly banned addresses.
 *
 * Checked before touching any other map so already-banned traffic is
 * discarded with the least amount of work.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_key);
    __type(value, __u8);
} banned_map SEC(".maps");

/*
 * Runtime configuration.
 *
 * Key:
 *   u32 index (always 0)
 *
 * Value:
 *   struct guard_config
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct guard_config);
} config_map SEC(".maps");

/*
 * Convert an IPv4 address into the shared IPv4-mapped-IPv6 key format.
 */
static __always_inline struct ip_key make_key(__u32 saddr_be)
{
    struct ip_key key = {};

    key.addr[10] = 0xff;
    key.addr[11] = 0xff;

    __builtin_memcpy(&key.addr[12], &saddr_be, sizeof(saddr_be));

    return key;
}

/*
 * Returns non-zero if the destination TCP port should be monitored.
 */
static __always_inline int monitored_port(
    const struct guard_config *cfg,
    __be16 dest_port)
{
    if (!cfg || cfg->port_count == 0)
        return dest_port == __bpf_htons(DEFAULT_SSH_PORT);

#pragma unroll
    for (int i = 0; i < MAX_MONITORED_PORTS; i++) {

        if (i >= cfg->port_count)
            break;

        if (dest_port == __bpf_htons(cfg->ports[i]))
            return 1;
    }

    return 0;
}

/*
 * Safely advance past the Ethernet header.
 */
static __always_inline struct iphdr *
parse_ipv4(void *data, void *data_end)
{
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return NULL;

    if (eth->h_proto != __bpf_htons(ETH_P_IP))
        return NULL;

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return NULL;

    if (ip->ihl < 5)
        return NULL;

    return ip;
}

/*
 * Safely locate the TCP header.
 */
static __always_inline struct tcphdr *
parse_tcp(struct iphdr *ip, void *data_end)
{
    if (ip->protocol != IPPROTO_TCP)
        return NULL;

    struct tcphdr *tcp = (void *)ip + ip->ihl * 4;

    if ((void *)(tcp + 1) > data_end)
        return NULL;

    return tcp;
}

SEC("xdp")
int xdp_ssh_filter(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct iphdr *ip = parse_ipv4(data, data_end);
    if (!ip)
        return XDP_PASS;

    struct tcphdr *tcp = parse_tcp(ip, data_end);
    if (!tcp)
        return XDP_PASS;

    /*
     * Only count initial connection attempts.
     *
     * Ignore:
     *   - ACKs from established connections
     *   - SYN+ACK replies from the server
     */
    if (!tcp->syn || tcp->ack)
        return XDP_PASS;

    __u32 cfg_key = 0;
    struct guard_config *cfg =
        bpf_map_lookup_elem(&config_map, &cfg_key);

    if (!monitored_port(cfg, tcp->dest))
        return XDP_PASS;

    struct ip_key key = make_key(ip->saddr);

    /*
     * Fast path:
     * already banned.
     */
    if (bpf_map_lookup_elem(&banned_map, &key))
        return XDP_DROP;

    __u64 now = bpf_ktime_get_ns();

    __u64 window_ns =
        cfg ? cfg->window_ns : 10000000000ULL;

    struct attempt_info updated = {
        .count = 1,
        .last_seen_ns = now,
    };

    struct attempt_info *existing =
        bpf_map_lookup_elem(&ip_map, &key);

    if (existing) {
        if ((now - existing->last_seen_ns) <= window_ns)
            updated.count = existing->count + 1;
    }

    /*
     * Counting only: whether a count crosses a ban threshold is a
     * userspace policy decision (net_ssh_guard/src/guard.rs polls
     * ip_map and drives bans through the same ban/expiry path used
     * for log-based detections). Keeping that decision out of the
     * kernel program means there is exactly one place — safe Rust —
     * that decides to ban and later unban an address.
     */
    bpf_map_update_elem(
        &ip_map,
        &key,
        &updated,
        BPF_ANY);

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
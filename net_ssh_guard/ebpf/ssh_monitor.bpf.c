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
 * Per-source connection-attempt counters. LRU bounds kernel memory even
 * if an attacker rotates through many source IPs.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_key);
    __type(value, struct attempt_info);
} ip_map SEC(".maps");

/*
 * Explicitly banned addresses; checked first so already-banned traffic
 * is dropped with the least work.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_key);
    __type(value, __u8);
} banned_map SEC(".maps");

/* Runtime configuration; single entry at key 0. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct guard_config);
} config_map SEC(".maps");

/* Builds the shared IPv4-mapped-IPv6 key (see ssh_guard_shared.h). */
static __always_inline struct ip_key make_key(__u32 saddr_be)
{
    struct ip_key key = {};

    key.addr[10] = 0xff;
    key.addr[11] = 0xff;

    __builtin_memcpy(&key.addr[12], &saddr_be, sizeof(saddr_be));

    return key;
}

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

/* Bounds-checks each header before dereferencing, as the BPF verifier
 * requires. Unwraps up to 2 IEEE 802.1Q / 802.1ad VLAN tags. */
static __always_inline struct iphdr *
parse_ipv4(void *data, void *data_end)
{
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return NULL;

    __be16 proto = eth->h_proto;
    void *cursor = (void *)(eth + 1);

    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto == __bpf_htons(0x8100) || proto == __bpf_htons(0x88A8)) {
            if (cursor + 4 > data_end)
                return NULL;
            proto = *(__be16 *)(cursor + 2);
            cursor += 4;
        }
    }

    if (proto != __bpf_htons(ETH_P_IP))
        return NULL;

    struct iphdr *ip = cursor;

    if ((void *)(ip + 1) > data_end)
        return NULL;

    if (ip->ihl < 5)
        return NULL;

    /* Skip non-initial IPv4 fragments; only offset 0 carries a TCP header. */
    if ((ip->frag_off & __bpf_htons(0x1fff)) != 0)
        return NULL;

    return ip;
}

/* Bounds-checks before dereferencing, as the BPF verifier requires. */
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

    __u32 cfg_key = 0;
    struct guard_config *cfg =
        bpf_map_lookup_elem(&config_map, &cfg_key);

    if (!monitored_port(cfg, tcp->dest))
        return XDP_PASS;

    struct ip_key key = make_key(ip->saddr);

    /* Drop already-banned sources on all packets (including established
     * connections), not just initial SYNs. */
    if (bpf_map_lookup_elem(&banned_map, &key))
        return XDP_DROP;

    /* Count only initial SYNs — skip ACKs from established connections
     * and SYN+ACK server replies. */
    if (!tcp->syn || tcp->ack)
        return XDP_PASS;

    __u64 now = bpf_ktime_get_ns();

    __u64 window_ns =
        (cfg && cfg->window_ns > 0) ? cfg->window_ns : 10000000000ULL;

    struct attempt_info *existing =
        bpf_map_lookup_elem(&ip_map, &key);

    if (existing) {
        if (now >= existing->last_seen_ns && (now - existing->last_seen_ns) <= window_ns) {
            __sync_fetch_and_add(&existing->count, 1);
            return XDP_PASS;
        }
    }

    struct attempt_info updated = {
        .count = 1,
        .last_seen_ns = now,
    };

    /*
     * Counting only — ban/unban decisions stay in userspace (guard.rs
     * polls ip_map via the same path used for log-based bans), so
     * there's exactly one place that decides to ban an address.
     */
    bpf_map_update_elem(
        &ip_map,
        &key,
        &updated,
        BPF_ANY);

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
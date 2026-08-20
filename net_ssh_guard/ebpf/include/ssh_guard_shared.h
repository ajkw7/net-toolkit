#ifndef SSH_GUARD_SHARED_H
#define SSH_GUARD_SHARED_H

#define MAX_MONITORED_PORTS 16
#define DEFAULT_SSH_PORT 22

/*
 * IPv4 stored as an IPv4-mapped IPv6 address (::ffff:a.b.c.d): keeps the
 * key size fixed at 16 bytes and leaves room for native IPv6 later
 * without redesigning every map.
 */
struct ip_key {
    __u8 addr[16];
};

struct attempt_info {
    __u64 count;
    __u64 last_seen_ns;
};

struct guard_config {
    /* Rolling window, ns. */
    __u64 window_ns;

    __u16 ports[MAX_MONITORED_PORTS];

    /* Valid entries in ports[]. */
    __u8 port_count;

    /* Reserved for future expansion; pads the struct to an 8-byte
     * boundary so future additions are less likely to need ABI changes. */
    __u8 reserved[7];
};

/* Compile-time ABI verification. */

_Static_assert(sizeof(struct ip_key) == 16,
               "ip_key ABI changed");

_Static_assert(sizeof(struct attempt_info) == 16,
               "attempt_info ABI changed");

_Static_assert(sizeof(struct guard_config) == 48,
               "guard_config ABI changed");

_Static_assert(__alignof__(struct ip_key) == 1,
               "ip_key alignment changed");

_Static_assert(__alignof__(struct attempt_info) == 8,
               "attempt_info alignment changed");

_Static_assert(__alignof__(struct guard_config) == 8,
               "guard_config alignment changed");

#endif /* SSH_GUARD_SHARED_H */
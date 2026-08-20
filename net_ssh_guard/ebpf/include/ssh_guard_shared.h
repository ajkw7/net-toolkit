#ifndef SSH_GUARD_SHARED_H
#define SSH_GUARD_SHARED_H

#define MAX_MONITORED_PORTS 16
#define DEFAULT_SSH_PORT 22

/*
 * IPv4 stored as an IPv4-mapped IPv6 address:
 *
 *   ::ffff:a.b.c.d
 *
 * This keeps the key size fixed at 16 bytes while allowing an easy
 * migration to native IPv6 support later without redesigning every map.
 */
struct ip_key {
    __u8 addr[16];
};

struct attempt_info {
    __u64 count;
    __u64 last_seen_ns;
};

struct guard_config {
    /* Rolling window in nanoseconds. */
    __u64 window_ns;

    /* TCP ports to monitor. */
    __u16 ports[MAX_MONITORED_PORTS];

    /* Number of valid entries in ports[]. */
    __u8 port_count;

    /*
     * Reserved for future expansion.
     *
     * This deliberately pads the structure to an 8-byte boundary,
     * making future additions less likely to require ABI changes.
     */
    __u8 reserved[7];
};

/*--------------------------------------------------------------------*/
/* Compile-time ABI verification                                      */
/*--------------------------------------------------------------------*/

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
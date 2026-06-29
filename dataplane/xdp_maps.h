#ifndef __XDP_MAPS_H__
#define __XDP_MAPS_H__

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* Data Structures */

struct lpm_key_v4 {
    __u32 prefixlen;   /* CIDR prefix length (e.g. 24 for /24) */
    __u32 ip;          /* IPv4 Address in Network Byte Order */
};

struct blacklist_value {
    __u8 source_type;  /* 1 = Manual, 2 = Threat Feed */
    __u64 expiry_time; /* Expiration timestamp in nanoseconds */
};

struct custom_rule {
    __u8 enabled;
    __u8 protocol;              /* 6 = TCP, 17 = UDP, 0 = ANY */
    __u32 src_ip;
    __u32 src_mask;
    __u32 dst_ip;
    __u32 dst_mask;
    __u16 src_port_min;
    __u16 src_port_max;
    __u16 dst_port_min;
    __u16 dst_port_max;
    __u8 tcp_flags_mask;
    __u8 tcp_flags_match;
    __u32 rate_limit_pps;
    __u64 rate_limit_bps;
    __u8 action;                /* 0 = Drop, 1 = Accept, 2 = Redirect */
    __u32 redirect_ifindex;     /* Network interface index for redirection */
    unsigned char dest_mac[6];  /* Destination MAC address for next-hop */
};

struct rate_limit_entry {
    __u64 last_time;   /* Last processed packet timestamp (ns) */
    __u64 tokens_pps;  /* Token bucket count for Packets Per Second */
    __u64 tokens_bps;  /* Token bucket count for Bytes Per Second */
};

struct xdp_drop_event {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u8 drop_reason;  /* 1 = Blacklist, 2 = UDP Port Block, 3 = Rule Drop, 4 = Rate Limit Drop */
    __u32 rule_id;     /* Rule ID/priority index if dropped by a custom rule */
};

/* Map Definitions (Double-buffered config maps have _0 and _1 variants) */

/* active_slot_map: Array map containing the currently active buffer slot (0 or 1) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} active_slot_map SEC(".maps");

/* whitelist_map_0 & whitelist_map_1: LPM Trie maps containing whitelisted networks */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v4);
	__type(value, __u8);
	__uint(max_entries, 10000);
} whitelist_map_0 SEC(".maps"), whitelist_map_1 SEC(".maps");

/* blacklist_map_0 & blacklist_map_1: LPM Trie maps containing blacklisted networks */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v4);
	__type(value, struct blacklist_value);
	__uint(max_entries, 100000);
} blacklist_map_0 SEC(".maps"), blacklist_map_1 SEC(".maps");

/* udp_ports_map_0 & udp_ports_map_1: Hash maps containing blocked UDP source ports */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u16);
	__type(value, __u8);
	__uint(max_entries, 1000);
} udp_ports_map_0 SEC(".maps"), udp_ports_map_1 SEC(".maps");

/* custom_rules_map_0 & custom_rules_map_1: Array maps containing custom packet filtering rules */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct custom_rule);
	__uint(max_entries, 256);
} custom_rules_map_0 SEC(".maps"), custom_rules_map_1 SEC(".maps");

/* rate_limit_stats: Hash map containing token bucket state for rate-limited rules */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct rate_limit_entry);
	__uint(max_entries, 256);
} rate_limit_stats SEC(".maps");

/* tx_devmap: Devmap used for packet forwarding/redirection via XDP_REDIRECT */
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 16);
} tx_devmap SEC(".maps");

/* xdp_events_map: Perf event array to send drop events to user-space agent */
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(max_entries, 0);
} xdp_events_map SEC(".maps");

/* tail_call_map: Program array map containing tail-called eBPF subprograms */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 8);
} tail_call_map SEC(".maps");

#endif /* __XDP_MAPS_H__ */

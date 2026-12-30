/*
 * tul_xdp_drop.c - Linux eBPF/XDP IPv4 LPM-trie prefix drop filter.
 *
 * Complements RFC 5635 S-RTBH / RFC 8955 BGP FlowSpec prefix policies on Linux
 * edge hosts by dropping packets matching configured IPv4 prefixes at XDP wire
 * speed and counting XDP_PASS / XDP_DROP in a per-CPU array map.
 *
 * Build:
 *   clang -O2 -g -target bpf -Wall -Wextra -Werror -c ebpf/tul_xdp_drop.c -o build/tul_xdp_drop.o
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct tul_lpm_v4_key {
    __u32 prefixlen; /* bits: 0..32 */
    __u32 addr;      /* IPv4 address in network byte order */
};

struct tul_xdp_stats {
    __u64 passed;
    __u64 dropped;
};

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct tul_lpm_v4_key);
    __type(value, __u8);
} tul_drop_prefixes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tul_xdp_stats);
} tul_stats SEC(".maps");

SEC("xdp")
int tul_xdp_prefix_filter(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u32 stat_key = 0;
    struct tul_xdp_stats *st = bpf_map_lookup_elem(&tul_stats, &stat_key);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    __u16 proto = bpf_ntohs(eth->h_proto);
    void *nh = (void *)(eth + 1);

    /* Unwrap up to two 802.1Q / QinQ VLAN headers. */
#pragma unroll
    for (int i = 0; i < 2; ++i) {
        if (proto == ETH_P_8021Q || proto == ETH_P_8021AD) {
            struct vlan_hdr *vh = nh;
            if ((void *)(vh + 1) > data_end) {
                return XDP_PASS;
            }
            proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
            nh = (void *)(vh + 1);
        }
    }

    if (proto != ETH_P_IP) {
        if (st) st->passed++;
        return XDP_PASS;
    }

    struct iphdr *ip = nh;
    if ((void *)(ip + 1) > data_end) {
        return XDP_PASS;
    }
    if (ip->version != 4 || ip->ihl < 5) {
        if (st) st->passed++;
        return XDP_PASS;
    }

    struct tul_lpm_v4_key key = {
        .prefixlen = 32,
        .addr = ip->saddr,
    };
    if (bpf_map_lookup_elem(&tul_drop_prefixes, &key) != (void *)0) {
        if (st) st->dropped++;
        return XDP_DROP;
    }

    key.addr = ip->daddr;
    if (bpf_map_lookup_elem(&tul_drop_prefixes, &key) != (void *)0) {
        if (st) st->dropped++;
        return XDP_DROP;
    }

    if (st) st->passed++;
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";


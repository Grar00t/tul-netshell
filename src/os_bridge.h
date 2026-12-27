#ifndef TUL_OS_BRIDGE_H
#define TUL_OS_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_IFACES 32
#define TUL_MAX_ROUTES 64
#define TUL_MAX_SOCKETS 128
#define TUL_MAX_ARP 64
#define TUL_MAX_CPUS 128

typedef struct {
    char name[32];
    char ipv4[32];
    int up;
    uint64_t rx_bytes;
    uint64_t rx_packets;
    uint64_t rx_errors;
    uint64_t rx_dropped;
    uint64_t tx_bytes;
    uint64_t tx_packets;
    uint64_t tx_errors;
    uint64_t tx_dropped;
} tul_iface_t;

typedef struct {
    char iface[32];
    char dest[32];
    char gateway[32];
    char mask[32];
    int is_default;
} tul_route_t;

typedef struct {
    char proto[8];
    char local_addr[48];
    char remote_addr[48];
    char state[24];
} tul_socket_t;

typedef struct {
    char ip[32];
    char mac[32];
    char iface[32];
} tul_arp_t;

typedef struct {
    int found;
    char source[16]; /* "netlink" or "proc" */
    char dst_ip[32];
    char gateway[32];
    char pref_src[32];
    char oif_name[32];
    uint32_t table_id;
    int rpf_ok;
} tul_route_hop_t;

typedef struct {
    uint64_t ip_in_receives;
    uint64_t ip_in_hdr_errors;
    uint64_t ip_in_addr_errors;
    uint64_t ip_forw_datagrams;
    uint64_t ip_in_discards;
    uint64_t ip_out_discards;
    uint64_t ip_out_no_routes;
    uint64_t icmp_in_msgs;
    uint64_t icmp_in_errors;
    uint64_t icmp_out_msgs;
    uint64_t tcp_active_opens;
    uint64_t tcp_passive_opens;
    uint64_t tcp_attempt_fails;
    uint64_t tcp_estab_resets;
    uint64_t tcp_curr_estab;
    uint64_t tcp_in_segs;
    uint64_t tcp_out_segs;
    uint64_t tcp_retrans_segs;
    uint64_t tcp_in_errs;
    uint64_t tcp_out_rsts;
    uint64_t udp_in_datagrams;
    uint64_t udp_no_ports;
    uint64_t udp_in_errors;
    uint64_t udp_out_datagrams;
    uint64_t udp_rcvbuf_errors;
    uint64_t udp_sndbuf_errors;
} tul_snmp_stats_t;

typedef struct {
    uint64_t syncookies_sent;
    uint64_t syncookies_recv;
    uint64_t syncookies_failed;
    uint64_t listen_overflows;
    uint64_t listen_drops;
    uint64_t tcp_timeouts;
    uint64_t tcp_retrans_fail;
    uint64_t tcp_syn_retrans;
    uint64_t tcp_abort_on_timeout;
    uint64_t tcp_backlog_drop;
    uint64_t ip_in_no_routes;
    uint64_t ip_in_truncated_pkts;
    uint64_t ip_in_csum_errors;
    uint64_t ip_in_octets;
    uint64_t ip_out_octets;
} tul_netstat_ext_t;

typedef struct {
    int cpu_id;
    uint64_t processed;
    uint64_t dropped;
    uint64_t time_squeeze;
    uint64_t cpu_collision;
    uint64_t received_rps;
    uint64_t flow_limit_count;
} tul_softnet_cpu_t;

typedef struct {
    char ifname[32];
    int ifindex;
    int up;
    uint8_t xdp_attached; /* XDP_ATTACHED_NONE / DRV / SKB / HW / MULTI */
    char xdp_mode[16];
    uint32_t prog_id;
    char prog_name[32];
    int bpf_info_ok;
    uint64_t bpf_run_cnt;
    uint64_t bpf_run_time_ns;
    uint64_t rx_packets;
    uint64_t rx_errors;
    uint64_t rx_dropped;
    uint64_t tx_packets;
    uint64_t tx_dropped;
} tul_xdp_status_t;

int tul_get_ifaces(tul_iface_t *out, int max_count, int *out_count);
int tul_get_routes(tul_route_t *out, int max_count, int *out_count);
int tul_get_sockets(tul_socket_t *out, int max_count, int *out_count);
int tul_get_arp(tul_arp_t *out, int max_count, int *out_count);
int tul_get_summary(char *buf, size_t cap, int as_json);

int tul_route_lookup_v4(const char *dst_ip, tul_route_hop_t *out);

int tul_parse_snmp_buf(const char *buf, tul_snmp_stats_t *out);
int tul_get_snmp_stats(tul_snmp_stats_t *out);
int tul_parse_netstat_buf(const char *buf, tul_netstat_ext_t *out);
int tul_get_netstat_ext(tul_netstat_ext_t *out);
int tul_parse_softnet_buf(const char *buf, tul_softnet_cpu_t *out, int max_cpus, int *out_count);
int tul_get_softnet_stats(tul_softnet_cpu_t *out, int max_cpus, int *out_count);
int tul_get_xdp_all(tul_xdp_status_t *out, int max_count, int *out_count);
int tul_get_xdp_status(const char *ifname, tul_xdp_status_t *out);

#endif /* TUL_OS_BRIDGE_H */


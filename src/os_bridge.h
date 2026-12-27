#ifndef TUL_OS_BRIDGE_H
#define TUL_OS_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_IFACES 32
#define TUL_MAX_ROUTES 64
#define TUL_MAX_SOCKETS 128
#define TUL_MAX_ARP 64

typedef struct {
    char name[32];
    char ipv4[32];
    int up;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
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

int tul_get_ifaces(tul_iface_t *out, int max_count, int *out_count);
int tul_get_routes(tul_route_t *out, int max_count, int *out_count);
int tul_get_sockets(tul_socket_t *out, int max_count, int *out_count);
int tul_get_arp(tul_arp_t *out, int max_count, int *out_count);
int tul_get_summary(char *buf, size_t cap, int as_json);

int tul_route_lookup_v4(const char *dst_ip, tul_route_hop_t *out);

#endif /* TUL_OS_BRIDGE_H */


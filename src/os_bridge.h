#ifndef TUL_OS_BRIDGE_H
#define TUL_OS_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_IFACES  32
#define TUL_MAX_ROUTES  64
#define TUL_MAX_SOCKETS 128
#define TUL_MAX_ARP     128

typedef struct {
    char     name[32];
    char     ipv4[16];
    char     netmask[16];
    int      prefix;
    int      is_up;
    int      is_loopback;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t tx_packets;
} tul_iface_t;

typedef struct {
    char     iface[32];
    char     dest[16];
    char     gateway[16];
    char     mask[16];
    unsigned flags;
    int      metric;
    int      is_default;
} tul_route_t;

typedef struct {
    char     proto[8];
    char     local_ip[16];
    uint16_t local_port;
    char     remote_ip[16];
    uint16_t remote_port;
    char     state[16];
    uint64_t inode;
} tul_socket_t;

typedef struct {
    char     ip[16];
    char     mac[20];
    char     iface[32];
    unsigned flags;
} tul_arp_t;

typedef struct {
    char hostname[64];
    char os_name[64];
    char user[64];
    unsigned uid;
    char primary_iface[32];
    char local_ip[16];
    char default_gw[16];
} tul_telemetry_t;

int tul_os_get_telemetry(tul_telemetry_t *out);
size_t tul_os_list_ifaces(tul_iface_t *out, size_t max_count);
size_t tul_os_list_routes(tul_route_t *out, size_t max_count);
size_t tul_os_list_sockets(tul_socket_t *out, size_t max_count);
size_t tul_os_list_arp(tul_arp_t *out, size_t max_count);

/* Pure parsers exposed for deterministic unit & negative-control tests. */
size_t tul_parse_proc_route_text(const char *text, tul_route_t *out, size_t max_count);
size_t tul_parse_proc_net_text(const char *text, const char *proto, tul_socket_t *out, size_t max_count);
size_t tul_parse_proc_arp_text(const char *text, tul_arp_t *out, size_t max_count);

/* Strict read-only command allowlist -> deterministic JSON output.
 * Allowed cmd_id: "interfaces", "routes", "sockets", "arp", "summary".
 * Returns 0 on success, -1 if rejected or buffer insufficient. */
int tul_os_exec_readonly(const char *cmd_id, char *out, size_t out_cap);

#endif /* TUL_OS_BRIDGE_H */

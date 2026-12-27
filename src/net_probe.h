#ifndef TUL_NET_PROBE_H
#define TUL_NET_PROBE_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_UPNP_SERVICES 8

typedef struct {
    char host[64];
    int  port;
    char location[256];
    char control_url[256];
    char service_urn[128];
} tul_upnp_service_t;

typedef struct {
    char gateway[64];
    char upnp_location[256];
    char upnp_control[128];
    char upnp_urn[128];
    char upnp_wan_ip[64];
    char upnp_conn_status[64];
    unsigned long upnp_uptime;
    char egress_ip[64];
    char nat_verdict[64];
    char sha256[65];
    int  upnp_found;
    int  egress_found;
} tul_nat_report_t;

typedef struct {
    char   host[128];
    char   resolved_ip[64];
    double latency_ms;
    int    ok;
} tul_dns_result_t;

typedef struct {
    char   host[128];
    int    port;
    int    open;
    double latency_ms;
} tul_port_result_t;

/* Pure XML parser for UPnP IGD rootDesc.xml (exposed for unit & negative tests). */
size_t tul_parse_upnp_xml(const char *xml, const char *location_url,
                          tul_upnp_service_t *out, size_t max_count);

/* Live SSDP + UPnP IGD + optional external egress probe. */
int tul_net_probe_nat(const char *target_host, int include_external, tul_nat_report_t *out);
int tul_net_probe_wan(char *json_out, size_t out_cap);
int tul_net_probe_wan_opts(const char *target_host, int include_external, char *json_out, size_t out_cap);

/* Live DNS lookup and TCP port reachability probe. */
int tul_net_probe_dns(const char *hostname, tul_dns_result_t *out);
int tul_net_probe_tcp_port(const char *host, int port, int timeout_ms, tul_port_result_t *out);

#endif /* TUL_NET_PROBE_H */

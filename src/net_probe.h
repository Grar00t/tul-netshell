#ifndef TUL_NET_PROBE_H
#define TUL_NET_PROBE_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_SCAN_PORTS 64

typedef enum {
    TUL_PORT_CLOSED = 0,
    TUL_PORT_OPEN = 1,
    TUL_PORT_FILTERED = 2
} tul_port_state_t;

typedef struct {
    uint16_t port;
    tul_port_state_t state;
    double rtt_ms;
    char banner[129];
} tul_port_result_t;

typedef struct {
    char target[64];
    int port_count;
    int open_count;
    int closed_count;
    int filtered_count;
    tul_port_result_t results[TUL_MAX_SCAN_PORTS];
    char sha256[65];
} tul_scan_report_t;

int tul_probe_dns(const char *hostname, char *ip_out, size_t ip_cap, double *rtt_ms);
int tul_probe_port(const char *host, uint16_t port, int timeout_ms, double *rtt_ms);
int tul_probe_nat(const char *custom_host, int check_ext, char *out, size_t out_cap, int as_json);
int tul_probe_upnp_igd(const char *custom_host, int check_ext, char *out, size_t out_cap, int as_json);
int tul_probe_latency(const char *host, uint16_t port, int count, int timeout_ms,
                      char *out, size_t out_cap, int as_json);
int tul_probe_tls_cert(const char *host, int port, int verify_peer, char *out, size_t out_cap);
int tul_run_target_audit(const char *target, const char *ports_spec, int timeout_ms,
                         char *out, size_t out_cap, int as_json);

int tul_parse_port_list(const char *spec, uint16_t *ports, int max_ports, int *out_count);
int tul_tcp_scan(const char *ipv4, const uint16_t *ports, int port_count,
                 int timeout_ms, int max_concurrency, tul_scan_report_t *report);
int tul_format_scan_report(const tul_scan_report_t *report, char *out, size_t out_cap, int as_json);

#endif /* TUL_NET_PROBE_H */


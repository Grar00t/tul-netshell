#include "net_probe.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    uint16_t parsed[TUL_MAX_SCAN_PORTS];
    int count = 0;
    assert(tul_parse_port_list("22,53,80,443", parsed, TUL_MAX_SCAN_PORTS, &count) == 0);
    assert(count == 4);
    assert(tul_parse_port_list("99999", parsed, TUL_MAX_SCAN_PORTS, &count) != 0);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sa);
    assert(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
    uint16_t open_port = ntohs(sa.sin_port);

    uint16_t scan_ports[1] = { open_port };
    tul_scan_report_t rep;
    assert(tul_tcp_scan("127.0.0.1", scan_ports, 1, 500, 4, &rep) == 0);
    assert(rep.open_count == 1);
    assert(rep.results[0].state == TUL_PORT_OPEN);
    assert(strlen(rep.sha256) == 64);

    char jout[1024];
    assert(tul_format_scan_report(&rep, jout, sizeof(jout), 1) == 0);
    assert(strstr(jout, "\"state\":\"open\"") != NULL);

    /* Real multi-sample TCP latency probe against loopback listener */
    char lat_json[1024];
    assert(tul_probe_latency("127.0.0.1", open_port, 3, 500, lat_json, sizeof(lat_json), 1) == 0);
    assert(strstr(lat_json, "\"sent\":3,\"received\":3") != NULL);
    assert(strstr(lat_json, "\"jitter_ms\":") != NULL);

    close(lfd);

    /* tul_probe_tls_cert error handling & structured JSON diagnostics */
    char tls_out[1024];
    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("", 443, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_HOST\"") != NULL);

    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("example.com", 0, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_PORT\"") != NULL);

    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("example.com", 70000, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_PORT\"") != NULL);

    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("user@127.0.0.1", 443, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_HOST\"") != NULL);

    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("127.0.0.1/admin", 443, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_HOST\"") != NULL);

    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("127.0.0.1:80#frag", 443, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"INVALID_HOST\"") != NULL);

    /* Closed loopback port must fail cleanly with structured TLS_HANDSHAKE_FAILED JSON */
    memset(tls_out, 0xA5, sizeof(tls_out));
    assert(tul_probe_tls_cert("127.0.0.1", (int)open_port, 1, tls_out, sizeof(tls_out)) != 0);
    assert(strstr(tls_out, "\"code\":\"TLS_HANDSHAKE_FAILED\"") != NULL);

    /* Regression: port list empty tokens & trailing garbage rejected */
    assert(tul_parse_port_list("80,,443", parsed, TUL_MAX_SCAN_PORTS, &count) != 0);
    assert(tul_parse_port_list(",80", parsed, TUL_MAX_SCAN_PORTS, &count) != 0);
    assert(tul_parse_port_list("80,", parsed, TUL_MAX_SCAN_PORTS, &count) != 0);
    assert(tul_parse_port_list("80abc", parsed, TUL_MAX_SCAN_PORTS, &count) != 0);

    /* Regression: tiny buffer in tul_format_scan_report fails closed without overflow */
    char tiny_scan[24];
    assert(tul_format_scan_report(&rep, tiny_scan, sizeof(tiny_scan), 1) != 0);

    /* Regression: tul_run_target_audit fails closed with error JSON on empty target */
    char aud_err[512];
    assert(tul_run_target_audit("", NULL, 200, aud_err, sizeof(aud_err), 1) != 0);
    assert(strstr(aud_err, "invalid target") != NULL);

    printf("test_net_probe: OK\n");
    return 0;
}


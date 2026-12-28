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
    printf("test_net_probe: OK\n");
    return 0;
}


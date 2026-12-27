#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "os_bridge.h"

int main(void)
{
    /* Pure /proc/net/route parser test */
    const char *sample_route =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "eth0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n";
    tul_route_t routes[8];
    size_t nr = tul_parse_proc_route_text(sample_route, routes, 8U);
    assert(nr == 2U);
    assert(routes[0].is_default == 1);
    assert(strcmp(routes[0].gateway, "192.168.0.1") == 0);
    assert(routes[1].is_default == 0);
    assert(strcmp(routes[1].dest, "192.168.0.0") == 0);

    /* Pure /proc/net/tcp parser test */
    const char *sample_tcp =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345\n";
    tul_socket_t socks[8];
    size_t ns = tul_parse_proc_net_text(sample_tcp, "TCP", socks, 8U);
    assert(ns == 1U);
    assert(strcmp(socks[0].local_ip, "127.0.0.1") == 0);
    assert(socks[0].local_port == 8081U);
    assert(strcmp(socks[0].state, "LISTEN") == 0);
    assert(socks[0].inode == 12345ULL);

    /* Pure /proc/net/arp parser test */
    const char *sample_arp =
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.0.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
        "malformed line\n";
    tul_arp_t arps[8];
    size_t na = tul_parse_proc_arp_text(sample_arp, arps, 8U);
    assert(na == 1U);
    assert(strcmp(arps[0].ip, "192.168.0.1") == 0);
    assert(strcmp(arps[0].mac, "aa:bb:cc:dd:ee:ff") == 0);

    /* Live read-only allowlist & negative controls */
    char buf[16384];
    assert(tul_os_exec_readonly("summary", buf, sizeof(buf)) == 0);
    assert(strstr(buf, "\"hostname\"") != NULL);
    assert(tul_os_exec_readonly("interfaces", buf, sizeof(buf)) == 0);
    assert(tul_os_exec_readonly("routes", buf, sizeof(buf)) == 0);
    assert(tul_os_exec_readonly("sockets", buf, sizeof(buf)) == 0);
    assert(tul_os_exec_readonly("arp", buf, sizeof(buf)) == 0);

    /* Non-allowlisted / destructive commands MUST fail */
    assert(tul_os_exec_readonly("rm -rf /", buf, sizeof(buf)) != 0);
    assert(tul_os_exec_readonly("conf t", buf, sizeof(buf)) != 0);
    assert(tul_os_exec_readonly("", buf, sizeof(buf)) != 0);

    puts("TEST_OS_BRIDGE=PASS");
    return 0;
}

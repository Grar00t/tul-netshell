#include "os_bridge.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void warmup_loopback_snmp(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return;
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const char msg = 'x';
    (void)sendto(fd, &msg, 1U, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
}

int main(void)
{
    warmup_loopback_snmp();
    tul_iface_t ifs[TUL_MAX_IFACES];
    int n = 0;
    assert(tul_get_ifaces(ifs, TUL_MAX_IFACES, &n) == 0);
    assert(n >= 1);

    tul_route_t rt[TUL_MAX_ROUTES];
    int rn = 0;
    assert(tul_get_routes(rt, TUL_MAX_ROUTES, &rn) == 0);

    tul_route_hop_t hop;
    assert(tul_route_lookup_v4("127.0.0.1", &hop) == 0);
    assert(hop.found == 1);
    assert(tul_route_lookup_v4("not-an-ip", &hop) != 0);

    /* Live /proc/net/{snmp,netstat,softnet_stat} */
    tul_snmp_stats_t snmp;
    assert(tul_get_snmp_stats(&snmp) == 0);
    assert(snmp.ip_in_receives > 0ULL || snmp.tcp_in_segs > 0ULL);

    tul_netstat_ext_t nstat;
    assert(tul_get_netstat_ext(&nstat) == 0);

    tul_softnet_cpu_t cpus[TUL_MAX_CPUS];
    int ccnt = 0;
    assert(tul_get_softnet_stats(cpus, TUL_MAX_CPUS, &ccnt) == 0);
    assert(ccnt >= 1);

    /* Deterministic buffer parsers + negative controls */
    const char *fake_snmp =
        "Ip: InReceives InHdrErrors OutDiscards\n"
        "Ip: 1000 3 7\n"
        "Tcp: CurrEstab RetransSegs InErrs\n"
        "Tcp: 42 19 2\n"
        "Udp: InDatagrams RcvbufErrors\n"
        "Udp: 500 5\n";
    tul_snmp_stats_t ps;
    assert(tul_parse_snmp_buf(fake_snmp, &ps) == 0);
    assert(ps.ip_in_receives == 1000ULL && ps.ip_in_hdr_errors == 3ULL && ps.ip_out_discards == 7ULL);
    assert(ps.tcp_curr_estab == 42ULL && ps.tcp_retrans_segs == 19ULL && ps.tcp_in_errs == 2ULL);
    assert(ps.udp_in_datagrams == 500ULL && ps.udp_rcvbuf_errors == 5ULL);
    assert(tul_parse_snmp_buf("malformed-no-colon", &ps) != 0);

    const char *fake_netstat =
        "TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPTimeouts TCPSynRetrans\n"
        "TcpExt: 11 2 4 99 17\n"
        "IpExt: InNoRoutes InCsumErrors InOctets\n"
        "IpExt: 8 1 65536\n";
    tul_netstat_ext_t pn;
    assert(tul_parse_netstat_buf(fake_netstat, &pn) == 0);
    assert(pn.syncookies_sent == 11ULL && pn.listen_overflows == 2ULL && pn.listen_drops == 4ULL);
    assert(pn.tcp_timeouts == 99ULL && pn.tcp_syn_retrans == 17ULL);
    assert(pn.ip_in_no_routes == 8ULL && pn.ip_in_csum_errors == 1ULL && pn.ip_in_octets == 65536ULL);
    assert(tul_parse_netstat_buf("", &pn) != 0);

    const char *fake_softnet =
        "00000010 00000002 00000001 00000000 00000000 00000000 00000000 00000000 00000003 00000004 00000005\n";
    tul_softnet_cpu_t pcpu[4];
    int pcnt = 0;
    assert(tul_parse_softnet_buf(fake_softnet, pcpu, 4, &pcnt) == 0);
    assert(pcnt == 1 && pcpu[0].processed == 0x10ULL && pcpu[0].dropped == 2ULL && pcpu[0].time_squeeze == 1ULL);
    assert(pcpu[0].cpu_collision == 3ULL && pcpu[0].received_rps == 4ULL && pcpu[0].flow_limit_count == 5ULL);
    assert(tul_parse_softnet_buf("bad", pcpu, 4, &pcnt) != 0);

    /* Live Netlink RTM_GETLINK (IFLA_XDP + IFLA_STATS64) */
    tul_xdp_status_t xlist[TUL_MAX_IFACES];
    int xcnt = 0;
    assert(tul_get_xdp_all(xlist, TUL_MAX_IFACES, &xcnt) == 0);
    assert(xcnt >= 1);

    tul_xdp_status_t xlo;
    assert(tul_get_xdp_status("lo", &xlo) == 0);
    assert(strcmp(xlo.ifname, "lo") == 0);
    assert(tul_get_xdp_status("no_such_iface_xyz", &xlo) != 0);

    /* Regression: stray line before paired /proc section must not desync parser,
     * uint64 > LLONG_MAX parses accurately, negative -1 clamps to 0, trailing garbage rejected */
    const char *desync_netstat =
        "STRAY_GARBAGE_LINE\n"
        "IpExt: InOctets OutOctets InNoRoutes\n"
        "IpExt: 10000000000000000000 -1 42junk\n";
    tul_netstat_ext_t dn;
    assert(tul_parse_netstat_buf(desync_netstat, &dn) == 0);
    assert(dn.ip_in_octets == 10000000000000000000ULL);
    assert(dn.ip_out_octets == 0ULL);
    assert(dn.ip_in_no_routes == 0ULL);

    /* Regression: negative hex in softnet_stat rejected instead of wrapping to UINT64_MAX */
    assert(tul_parse_softnet_buf("-1 0 0\n", pcpu, 4, &pcnt) != 0);

    printf("test_os_bridge: OK\n");
    return 0;
}

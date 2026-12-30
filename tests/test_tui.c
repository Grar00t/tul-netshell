#include "tui.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    char out[8192];
    assert(tul_exec_command("summary; id", out, sizeof(out), 0) != 0);
    assert(strstr(out, "BLOCKED") != NULL);

    assert(tul_exec_command("cidr 10.0.0.1/24", out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"network\":\"10.0.0.0/24\"") != NULL);

    assert(tul_exec_command("acl-check 192.168.1.1 10.0.0.5 tcp 443 permit:tcp:0.0.0.0/0:10.0.0.0/8:443",
                            out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"verdict\":\"permit\"") != NULL);

    /* Help command (text + JSON + cisco subtopic) */
    assert(tul_exec_command("help", out, sizeof(out), 0) == 0);
    assert(strstr(out, "upnp") != NULL && strstr(out, "latency") != NULL);
    assert(tul_exec_command("help", out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"commands\":[") != NULL);
    assert(tul_exec_command("help cisco", out, sizeof(out), 0) == 0);
    assert(strstr(out, "netconf") != NULL);

    /* VRP-style view separation: user-view denies diag-* commands */
    tul_view_t view = TUL_VIEW_USER;
    assert(tul_exec_command_view("view", &view, out, sizeof(out), 0) == 0);
    assert(strcmp(out, "user-view") == 0);
    assert(tul_exec_command_view("diag-snmp", &view, out, sizeof(out), 0) != 0);
    assert(strstr(out, "DENIED") != NULL);
    assert(tul_exec_command_view("diag-xdp", &view, out, sizeof(out), 1) != 0);
    assert(strstr(out, "diagnose-view") != NULL);

    /* Transition into diagnose-view and execute live kernel telemetry */
    assert(tul_exec_command_view("diagnose", &view, out, sizeof(out), 0) == 0);
    assert(view == TUL_VIEW_DIAGNOSE);
    assert(tul_exec_command_view("diag-snmp", &view, out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"retrans_segs\":") != NULL);
    assert(tul_exec_command_view("diag-netstat", &view, out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"listen_drops\":") != NULL);
    assert(tul_exec_command_view("diag-softnet", &view, out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"time_squeeze\":") != NULL);
    assert(tul_exec_command_view("diag-xdp lo", &view, out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"iface\":\"lo\"") != NULL);

    /* Return to user-view restores access gate */
    assert(tul_exec_command_view("return", &view, out, sizeof(out), 0) == 0);
    assert(view == TUL_VIEW_USER);
    assert(tul_exec_command_view("diag-softnet", &view, out, sizeof(out), 0) != 0);

    /* Watch delta formatter test (non-TTY deterministic verification) */
    tul_iface_t prev_if, curr_if;
    memset(&prev_if, 0, sizeof(prev_if));
    memset(&curr_if, 0, sizeof(curr_if));
    snprintf(prev_if.name, sizeof(prev_if.name), "eth0");
    snprintf(curr_if.name, sizeof(curr_if.name), "eth0");
    curr_if.up = 1;
    prev_if.rx_packets = 100; curr_if.rx_packets = 250;
    prev_if.tx_packets = 50;  curr_if.tx_packets = 100;
    prev_if.rx_bytes = 0;     curr_if.rx_bytes = 20480;
    prev_if.tx_bytes = 0;     curr_if.tx_bytes = 10240;
    prev_if.rx_dropped = 1;   curr_if.rx_dropped = 4;
    prev_if.rx_errors = 0;    curr_if.rx_errors = 2;

    assert(tul_format_watch_frame(&prev_if, 1, &curr_if, 1, 2.0,
                                  12, 5, 3, 1, "1.1.1.1", 14.5, 1,
                                  7ULL, 2ULL, out, sizeof(out)) == 0);
    assert(strstr(out, "ESTAB=12 LISTEN=5 TIME_WAIT=3 CLOSE_WAIT=1") != NULL);
    assert(strstr(out, "dTCP_RETRANS=7 dSOFTNET_DROP=2") != NULL);
    assert(strstr(out, "RTT(1.1.1.1): 14.50 ms") != NULL);
    assert(strstr(out, "eth0") != NULL);

    /* Regression: structured ACL error from acl-check & strict port validation */
    assert(tul_exec_command("acl-check 192.168.1.1 10.0.0.5 tcp 443 permit:tcp:0.0.0.0/0:10.0.0.0/8",
                            out, sizeof(out), 1) != 0);
    assert(strstr(out, "\"code\":\"bad_field_count\"") != NULL);
    assert(tul_exec_command("acl-check 192.168.1.1 10.0.0.5 tcp 99999 permit:tcp:0.0.0.0/0:10.0.0.0/8:443",
                            out, sizeof(out), 1) != 0);
    assert(strstr(out, "\"code\":\"invalid_dst_port\"") != NULL);
    assert(tul_exec_command("port 127.0.0.1 99999", out, sizeof(out), 1) != 0);
    assert(strstr(out, "invalid port") != NULL);
    assert(tul_exec_command("tls example.com 0", out, sizeof(out), 1) != 0);
    assert(strstr(out, "invalid TLS port") != NULL);

    /* Regression: tiny output buffer safety on JSON formatting (no snprintf underflow) */
    char tiny_tui[16];
    assert(tul_exec_command("ifaces", tiny_tui, sizeof(tiny_tui), 1) != 0);

    printf("test_tui: OK\n");
    return 0;
}

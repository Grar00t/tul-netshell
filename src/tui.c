#include "tui.h"
#include "cisco_cli_ssh.h"
#include "cisco_cloud.h"
#include "cisco_fmc.h"
#include "cisco_ise.h"
#include "cisco_restconf.h"
#include "cisco_support.h"
#include "net_probe.h"
#include "netconf_ssh.h"
#include "os_bridge.h"
#include "term_raw.h"
#include "tul_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double mono_now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int tul_exec_command(const char *cmd, char *out, size_t out_cap, int as_json)
{
    tul_view_t v = TUL_VIEW_USER;
    return tul_exec_command_view(cmd, &v, out, out_cap, as_json);
}

int tul_exec_command_view(const char *cmd, tul_view_t *view, char *out, size_t out_cap, int as_json)
{
    if (!cmd || !out || out_cap == 0) {
        return -1;
    }
    tul_view_t cur_view = view ? *view : TUL_VIEW_USER;
    if (tul_has_shell_metachar(cmd)) {
        snprintf(out, out_cap, "[BLOCKED] shell metacharacters are forbidden in read-only mode");
        return -1;
    }

    char buf[512];
    if (strlen(cmd) >= sizeof(buf)) {
        snprintf(out, out_cap, "Error: command too long");
        return -1;
    }
    snprintf(buf, sizeof(buf), "%s", cmd);

    char *argv[8];
    int argc = 0;
    char *save = NULL;
    for (char *t = strtok_r(buf, " \t", &save); t != NULL && argc < 8; t = strtok_r(NULL, " \t", &save)) {
        argv[argc++] = t;
    }
    if (argc == 0) {
        snprintf(out, out_cap, "Empty command");
        return -1;
    }

    if (strcmp(argv[0], "view") == 0) {
        const char *vn = (cur_view == TUL_VIEW_DIAGNOSE) ? "diagnose-view" : "user-view";
        snprintf(out, out_cap, as_json ? "{\"view\":\"%s\"}" : "%s", vn);
        return 0;
    }
    if (strcmp(argv[0], "diagnose") == 0 || strcmp(argv[0], "diagnose-view") == 0) {
        if (view) {
            *view = TUL_VIEW_DIAGNOSE;
        }
        snprintf(out, out_cap, as_json ? "{\"view\":\"diagnose-view\"}" : "Entered diagnose-view");
        return 0;
    }
    if (strcmp(argv[0], "return") == 0 || strcmp(argv[0], "user-view") == 0) {
        if (view) {
            *view = TUL_VIEW_USER;
        }
        snprintf(out, out_cap, as_json ? "{\"view\":\"user-view\"}" : "Returned to user-view");
        return 0;
    }

    if (strcmp(argv[0], "summary") == 0) {
        return tul_get_summary(out, out_cap, as_json);
    }
    if (strcmp(argv[0], "ifaces") == 0) {
        tul_iface_t ifs[TUL_MAX_IFACES];
        int n = 0;
        if (tul_get_ifaces(ifs, TUL_MAX_IFACES, &n) != 0) {
            return -1;
        }
        size_t pos = 0;
        if (as_json) {
            pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"interfaces\":[");
            for (int i = 0; i < n && pos + 200U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"name\":\"%s\",\"ipv4\":\"%s\",\"up\":%s,"
                                        "\"rx_bytes\":%llu,\"rx_packets\":%llu,"
                                        "\"rx_errors\":%llu,\"rx_dropped\":%llu,"
                                        "\"tx_bytes\":%llu,\"tx_packets\":%llu,"
                                        "\"tx_errors\":%llu,\"tx_dropped\":%llu}",
                                        i ? "," : "", ifs[i].name, ifs[i].ipv4,
                                        ifs[i].up ? "true" : "false",
                                        (unsigned long long)ifs[i].rx_bytes,
                                        (unsigned long long)ifs[i].rx_packets,
                                        (unsigned long long)ifs[i].rx_errors,
                                        (unsigned long long)ifs[i].rx_dropped,
                                        (unsigned long long)ifs[i].tx_bytes,
                                        (unsigned long long)ifs[i].tx_packets,
                                        (unsigned long long)ifs[i].tx_errors,
                                        (unsigned long long)ifs[i].tx_dropped);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            for (int i = 0; i < n && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-14s %-15s %-4s rx=%llu(err=%llu drop=%llu) tx=%llu(err=%llu drop=%llu)\n",
                                        ifs[i].name, ifs[i].ipv4, ifs[i].up ? "UP" : "DOWN",
                                        (unsigned long long)ifs[i].rx_bytes,
                                        (unsigned long long)ifs[i].rx_errors,
                                        (unsigned long long)ifs[i].rx_dropped,
                                        (unsigned long long)ifs[i].tx_bytes,
                                        (unsigned long long)ifs[i].tx_errors,
                                        (unsigned long long)ifs[i].tx_dropped);
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "routes") == 0) {
        tul_route_t rt[TUL_MAX_ROUTES];
        int n = 0;
        if (tul_get_routes(rt, TUL_MAX_ROUTES, &n) != 0) {
            return -1;
        }
        size_t pos = 0;
        if (as_json) {
            pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"routes\":[");
            for (int i = 0; i < n && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"iface\":\"%s\",\"dest\":\"%s\","
                                        "\"gateway\":\"%s\",\"mask\":\"%s\"}",
                                        i ? "," : "", rt[i].iface, rt[i].dest,
                                        rt[i].gateway, rt[i].mask);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            for (int i = 0; i < n && pos + 96U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-10s dst=%-15s gw=%-15s mask=%s\n",
                                        rt[i].iface, rt[i].dest, rt[i].gateway, rt[i].mask);
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "sockets") == 0) {
        tul_socket_t sk[TUL_MAX_SOCKETS];
        int n = 0;
        if (tul_get_sockets(sk, TUL_MAX_SOCKETS, &n) != 0) {
            return -1;
        }
        size_t pos = 0;
        if (as_json) {
            pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"sockets\":[");
            for (int i = 0; i < n && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"proto\":\"%s\",\"local\":\"%s\","
                                        "\"remote\":\"%s\",\"state\":\"%s\"}",
                                        i ? "," : "", sk[i].proto, sk[i].local_addr,
                                        sk[i].remote_addr, sk[i].state);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            for (int i = 0; i < n && pos + 96U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-4s %-22s -> %-22s %s\n",
                                        sk[i].proto, sk[i].local_addr, sk[i].remote_addr, sk[i].state);
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "arp") == 0) {
        tul_arp_t arp[TUL_MAX_ARP];
        int n = 0;
        if (tul_get_arp(arp, TUL_MAX_ARP, &n) != 0) {
            return -1;
        }
        size_t pos = 0;
        if (as_json) {
            pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"arp\":[");
            for (int i = 0; i < n && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"ip\":\"%s\",\"mac\":\"%s\",\"iface\":\"%s\"}",
                                        i ? "," : "", arp[i].ip, arp[i].mac, arp[i].iface);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            for (int i = 0; i < n && pos + 96U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-15s %-18s %s\n", arp[i].ip, arp[i].mac, arp[i].iface);
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "scan") == 0 && argc >= 3) {
        uint16_t ports[TUL_MAX_SCAN_PORTS];
        int pcount = 0;
        if (tul_parse_port_list(argv[2], ports, TUL_MAX_SCAN_PORTS, &pcount) != 0) {
            snprintf(out, out_cap, "Invalid port list");
            return -1;
        }
        int tmo = (argc >= 4) ? (int)strtol(argv[3], NULL, 10) : 400;
        tul_scan_report_t rep;
        if (tul_tcp_scan(argv[1], ports, pcount, tmo, 16, &rep) != 0) {
            snprintf(out, out_cap, "Scan failed (invalid IPv4 or socket error)");
            return -1;
        }
        return tul_format_scan_report(&rep, out, out_cap, as_json);
    }
    if (strcmp(argv[0], "path") == 0 && argc >= 2) {
        tul_route_hop_t hop;
        if (tul_route_lookup_v4(argv[1], &hop) != 0) {
            snprintf(out, out_cap, "Path lookup failed for %s", argv[1]);
            return -1;
        }
        if (as_json) {
            snprintf(out, out_cap,
                     "{\"dst_ip\":\"%s\",\"source\":\"%s\",\"oif\":\"%s\","
                     "\"gateway\":\"%s\",\"pref_src\":\"%s\",\"table\":%u,\"rpf_ok\":%s}",
                     hop.dst_ip, hop.source, hop.oif_name, hop.gateway,
                     hop.pref_src, (unsigned)hop.table_id, hop.rpf_ok ? "true" : "false");
        } else {
            snprintf(out, out_cap,
                     "Target:   %s\nSource:   %s (table %u)\nEgress:   %s\n"
                     "Next-Hop: %s\nPref-Src: %s\nRPF:      %s",
                     hop.dst_ip, hop.source, (unsigned)hop.table_id, hop.oif_name,
                     hop.gateway, hop.pref_src, hop.rpf_ok ? "PASS" : "WARN");
        }
        return 0;
    }
    if (strcmp(argv[0], "acl-check") == 0 && argc >= 6) {
        tul_acl_rule_t rules[TUL_MAX_ACL_RULES];
        int rcount = 0;
        if (tul_parse_acl_rules(argv[5], rules, TUL_MAX_ACL_RULES, &rcount) != 0) {
            snprintf(out, out_cap, "Invalid ACL ruleset");
            return -1;
        }
        int dport = (int)strtol(argv[4], NULL, 10);
        tul_acl_audit_t aud;
        if (tul_acl_audit_and_simulate(rules, rcount, argv[1], argv[2], argv[3], dport, &aud) != 0) {
            snprintf(out, out_cap, "ACL evaluation failed");
            return -1;
        }
        if (as_json) {
            snprintf(out, out_cap,
                     "{\"verdict\":\"%s\",\"matched_rule\":%d,\"reason\":\"%s\","
                     "\"broad_permits\":%d,\"shadowed_rules\":%d}",
                     aud.verdict_permit ? "permit" : "deny", aud.matched_index,
                     aud.verdict_reason, aud.broad_permit_count, aud.shadowed_count);
        } else {
            snprintf(out, out_cap,
                     "Verdict:         %s (%s)\nMatched Rule:    %d\n"
                     "Broad 0/0 Rules: %d\nShadowed Rules:  %d",
                     aud.verdict_permit ? "PERMIT" : "DENY", aud.verdict_reason,
                     aud.matched_index, aud.broad_permit_count, aud.shadowed_count);
        }
        return 0;
    }
    if (strcmp(argv[0], "cidr") == 0 && argc >= 2) {
        tul_cidr_info_t ci;
        if (tul_calc_cidr(argv[1], &ci) != 0) {
            snprintf(out, out_cap, "Invalid CIDR");
            return -1;
        }
        if (as_json) {
            snprintf(out, out_cap,
                     "{\"cidr\":\"%s\",\"network\":\"%s/%d\",\"netmask\":\"%s\","
                     "\"wildcard\":\"%s\",\"broadcast\":\"%s\",\"first\":\"%s\","
                     "\"last\":\"%s\",\"usable_hosts\":%llu,\"scope\":\"%s\"}",
                     ci.input, ci.network, ci.prefix, ci.netmask, ci.wildcard,
                     ci.broadcast, ci.first_host, ci.last_host,
                     (unsigned long long)ci.usable_hosts, ci.scope);
        } else {
            snprintf(out, out_cap,
                     "CIDR:          %s\nNetwork:       %s/%d\nSubnet Mask:   %s\n"
                     "Cisco Wildcard:%s\nBroadcast:     %s\nUsable Range:  %s - %s (%llu hosts)\nScope:         %s",
                     ci.input, ci.network, ci.prefix, ci.netmask, ci.wildcard,
                     ci.broadcast, ci.first_host, ci.last_host,
                     (unsigned long long)ci.usable_hosts, ci.scope);
        }
        return 0;
    }
    if (strcmp(argv[0], "mac") == 0 && argc >= 2) {
        char norm[32];
        if (tul_validate_mac(argv[1], norm, sizeof(norm)) != 0) {
            snprintf(out, out_cap, "Invalid MAC address");
            return -1;
        }
        snprintf(out, out_cap, as_json ? "{\"mac\":\"%s\",\"valid\":true}" : "MAC: %s [VALID]", norm);
        return 0;
    }
    if (strcmp(argv[0], "ja4") == 0 && argc >= 2) {
        tul_ja4_info_t j;
        if (tul_decode_ja4(argv[1], &j) != 0) {
            snprintf(out, out_cap, "Invalid JA4 fingerprint");
            return -1;
        }
        if (as_json) {
            snprintf(out, out_cap,
                     "{\"transport\":\"%c\",\"version\":\"%s\",\"sni\":\"%s\","
                     "\"ciphers\":%d,\"extensions\":%d,\"alpn\":\"%s\","
                     "\"hash_b\":\"%s\",\"hash_c\":\"%s\"}",
                     j.transport, j.version, j.sni_mode, j.cipher_count,
                     j.ext_count, j.alpn, j.hash_b, j.hash_c);
        } else {
            snprintf(out, out_cap,
                     "JA4:        %s [VALID]\nTransport:  %c\nVersion:    %s\n"
                     "SNI Mode:   %s\nCiphers:    %d | Extensions: %d | ALPN: %s\n"
                     "Hash B:     %s\nHash C:     %s",
                     argv[1], j.transport, j.version, j.sni_mode,
                     j.cipher_count, j.ext_count, j.alpn, j.hash_b, j.hash_c);
        }
        return 0;
    }
    if (strcmp(argv[0], "b64") == 0 && argc >= 2) {
        char b64[1024];
        if (tul_base64_encode((const uint8_t *)argv[1], strlen(argv[1]), b64, sizeof(b64)) != 0) {
            return -1;
        }
        snprintf(out, out_cap, as_json ? "{\"base64\":\"%s\"}" : "%s", b64);
        return 0;
    }
    if (strcmp(argv[0], "rtbh") == 0 && argc >= 2) {
        return tul_preview_rtbh(argv[1], (argc >= 3) ? argv[2] : NULL, out, out_cap);
    }
    if (strcmp(argv[0], "flowspec") == 0 && argc >= 2) {
        const char *pr = (argc >= 3) ? argv[2] : "tcp";
        int pt = (argc >= 4) ? (int)strtol(argv[3], NULL, 10) : 443;
        return tul_preview_flowspec(argv[1], pr, pt, out, out_cap);
    }
    if (strcmp(argv[0], "dns") == 0 && argc >= 2) {
        char ip[64];
        double rtt = 0.0;
        if (tul_probe_dns(argv[1], ip, sizeof(ip), &rtt) != 0) {
            snprintf(out, out_cap, "DNS lookup failed for %s", argv[1]);
            return -1;
        }
        snprintf(out, out_cap,
                 as_json ? "{\"host\":\"%s\",\"ip\":\"%s\",\"rtt_ms\":%.2f}"
                         : "%s -> %s (%.2f ms)",
                 argv[1], ip, rtt);
        return 0;
    }
    if (strcmp(argv[0], "port") == 0 && argc >= 3) {
        uint16_t p = (uint16_t)strtol(argv[2], NULL, 10);
        double rtt = 0.0;
        int ok = (tul_probe_port(argv[1], p, 1000, &rtt) == 0);
        snprintf(out, out_cap,
                 as_json ? "{\"host\":\"%s\",\"port\":%u,\"open\":%s,\"rtt_ms\":%.2f}"
                         : "%s:%u %s (%.2f ms)",
                 argv[1], (unsigned)p,
                 as_json ? (ok ? "true" : "false") : (ok ? "OPEN" : "CLOSED/FILTERED"),
                 rtt);
        return ok ? 0 : -1;
    }
    if (strcmp(argv[0], "nat") == 0) {
        const char *host = NULL;
        int ext = 0;
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "ext") == 0) {
                ext = 1;
            } else {
                host = argv[i];
            }
        }
        return tul_probe_nat(host, ext, out, out_cap, as_json);
    }
    if (strcmp(argv[0], "cisco") == 0 && argc >= 2) {
        long code = 0;
        return tul_cisco_query(argv[1], (argc >= 3) ? argv[2] : NULL, out, out_cap, &code);
    }
    if (strcmp(argv[0], "ise") == 0 && argc >= 2) {
        long code = 0;
        return tul_ise_query(argv[1], (argc >= 3) ? argv[2] : NULL, NULL, out, out_cap, &code);
    }
    if (strcmp(argv[0], "netconf") == 0 && argc >= 2) {
        return tul_netconf_query(argv[1], (argc >= 3) ? argv[2] : NULL, out, out_cap);
    }
    if (strcmp(argv[0], "cli-show") == 0 && argc >= 2) {
        char joined[128];
        size_t pos = 0U;
        for (int i = 1; i < argc && pos + 2U < sizeof(joined); ++i) {
            pos += (size_t)snprintf(joined + pos, sizeof(joined) - pos,
                                    "%s%s", (i > 1) ? " " : "", argv[i]);
        }
        return tul_cisco_cli_show(joined, out, out_cap);
    }
    if (strcmp(argv[0], "fmc") == 0 && argc >= 2) {
        long code = 0;
        return tul_fmc_query(argv[1], (argc >= 3) ? argv[2] : NULL, NULL, out, out_cap, &code);
    }
    if (strcmp(argv[0], "support") == 0 && argc >= 3) {
        long code = 0;
        return tul_support_query(argv[1], argv[2], out, out_cap, &code);
    }
    if (strcmp(argv[0], "cloud") == 0 && argc >= 2) {
        long code = 0;
        return tul_cloud_query(argv[1], (argc >= 3) ? argv[2] : NULL, NULL, NULL, out, out_cap, &code);
    }
    if (strcmp(argv[0], "tls") == 0 && argc >= 2) {
        int port = (argc >= 3) ? (int)strtol(argv[2], NULL, 10) : 443;
        return tul_probe_tls_cert(argv[1], port, 1, out, out_cap);
    }
    if (strcmp(argv[0], "audit") == 0 && argc >= 2) {
        const char *ports = (argc >= 3) ? argv[2] : NULL;
        int tmo = (argc >= 4) ? (int)strtol(argv[3], NULL, 10) : 350;
        return tul_run_target_audit(argv[1], ports, tmo, out, out_cap, as_json);
    }

    if (strcmp(argv[0], "diag-snmp") == 0 || strcmp(argv[0], "diag-netstat") == 0 ||
        strcmp(argv[0], "diag-softnet") == 0 || strcmp(argv[0], "diag-xdp") == 0) {
        if (cur_view != TUL_VIEW_DIAGNOSE) {
            snprintf(out, out_cap,
                     as_json ? "{\"error\":\"command requires diagnose-view\"}"
                             : "[DENIED] command requires diagnose-view (enter 'diagnose' or pass --diagnose)");
            return -1;
        }
        if (strcmp(argv[0], "diag-snmp") == 0) {
            tul_snmp_stats_t s;
            if (tul_get_snmp_stats(&s) != 0) {
                snprintf(out, out_cap, "Failed to read /proc/net/snmp");
                return -1;
            }
            if (as_json) {
                snprintf(out, out_cap,
                         "{\"ip\":{\"in_receives\":%llu,\"in_hdr_errors\":%llu,\"in_addr_errors\":%llu,"
                         "\"in_discards\":%llu,\"out_discards\":%llu,\"out_no_routes\":%llu},"
                         "\"icmp\":{\"in_msgs\":%llu,\"in_errors\":%llu,\"out_msgs\":%llu},"
                         "\"tcp\":{\"curr_estab\":%llu,\"in_segs\":%llu,\"out_segs\":%llu,"
                         "\"retrans_segs\":%llu,\"in_errs\":%llu,\"out_rsts\":%llu,\"attempt_fails\":%llu},"
                         "\"udp\":{\"in_datagrams\":%llu,\"no_ports\":%llu,\"in_errors\":%llu,"
                         "\"rcvbuf_errors\":%llu,\"sndbuf_errors\":%llu}}",
                         (unsigned long long)s.ip_in_receives, (unsigned long long)s.ip_in_hdr_errors,
                         (unsigned long long)s.ip_in_addr_errors, (unsigned long long)s.ip_in_discards,
                         (unsigned long long)s.ip_out_discards, (unsigned long long)s.ip_out_no_routes,
                         (unsigned long long)s.icmp_in_msgs, (unsigned long long)s.icmp_in_errors,
                         (unsigned long long)s.icmp_out_msgs,
                         (unsigned long long)s.tcp_curr_estab, (unsigned long long)s.tcp_in_segs,
                         (unsigned long long)s.tcp_out_segs, (unsigned long long)s.tcp_retrans_segs,
                         (unsigned long long)s.tcp_in_errs, (unsigned long long)s.tcp_out_rsts,
                         (unsigned long long)s.tcp_attempt_fails,
                         (unsigned long long)s.udp_in_datagrams, (unsigned long long)s.udp_no_ports,
                         (unsigned long long)s.udp_in_errors, (unsigned long long)s.udp_rcvbuf_errors,
                         (unsigned long long)s.udp_sndbuf_errors);
            } else {
                snprintf(out, out_cap,
                         "IP:   in=%llu hdr_err=%llu addr_err=%llu in_disc=%llu out_disc=%llu no_route=%llu\n"
                         "ICMP: in=%llu err=%llu out=%llu\n"
                         "TCP:  estab=%llu in=%llu out=%llu retrans=%llu in_err=%llu out_rst=%llu fail=%llu\n"
                         "UDP:  in=%llu no_port=%llu in_err=%llu rcvbuf_err=%llu sndbuf_err=%llu",
                         (unsigned long long)s.ip_in_receives, (unsigned long long)s.ip_in_hdr_errors,
                         (unsigned long long)s.ip_in_addr_errors, (unsigned long long)s.ip_in_discards,
                         (unsigned long long)s.ip_out_discards, (unsigned long long)s.ip_out_no_routes,
                         (unsigned long long)s.icmp_in_msgs, (unsigned long long)s.icmp_in_errors,
                         (unsigned long long)s.icmp_out_msgs,
                         (unsigned long long)s.tcp_curr_estab, (unsigned long long)s.tcp_in_segs,
                         (unsigned long long)s.tcp_out_segs, (unsigned long long)s.tcp_retrans_segs,
                         (unsigned long long)s.tcp_in_errs, (unsigned long long)s.tcp_out_rsts,
                         (unsigned long long)s.tcp_attempt_fails,
                         (unsigned long long)s.udp_in_datagrams, (unsigned long long)s.udp_no_ports,
                         (unsigned long long)s.udp_in_errors, (unsigned long long)s.udp_rcvbuf_errors,
                         (unsigned long long)s.udp_sndbuf_errors);
            }
            return 0;
        }
        if (strcmp(argv[0], "diag-netstat") == 0) {
            tul_netstat_ext_t n;
            if (tul_get_netstat_ext(&n) != 0) {
                snprintf(out, out_cap, "Failed to read /proc/net/netstat");
                return -1;
            }
            if (as_json) {
                snprintf(out, out_cap,
                         "{\"tcp_ext\":{\"syncookies_sent\":%llu,\"syncookies_recv\":%llu,"
                         "\"syncookies_failed\":%llu,\"listen_overflows\":%llu,\"listen_drops\":%llu,"
                         "\"tcp_timeouts\":%llu,\"retrans_fail\":%llu,\"syn_retrans\":%llu,"
                         "\"abort_on_timeout\":%llu,\"backlog_drop\":%llu},"
                         "\"ip_ext\":{\"in_no_routes\":%llu,\"in_truncated\":%llu,"
                         "\"in_csum_errors\":%llu,\"in_octets\":%llu,\"out_octets\":%llu}}",
                         (unsigned long long)n.syncookies_sent, (unsigned long long)n.syncookies_recv,
                         (unsigned long long)n.syncookies_failed, (unsigned long long)n.listen_overflows,
                         (unsigned long long)n.listen_drops, (unsigned long long)n.tcp_timeouts,
                         (unsigned long long)n.tcp_retrans_fail, (unsigned long long)n.tcp_syn_retrans,
                         (unsigned long long)n.tcp_abort_on_timeout, (unsigned long long)n.tcp_backlog_drop,
                         (unsigned long long)n.ip_in_no_routes, (unsigned long long)n.ip_in_truncated_pkts,
                         (unsigned long long)n.ip_in_csum_errors, (unsigned long long)n.ip_in_octets,
                         (unsigned long long)n.ip_out_octets);
            } else {
                snprintf(out, out_cap,
                         "TcpExt: syncookies(s=%llu r=%llu f=%llu) listen(ovf=%llu drop=%llu)\n"
                         "        timeouts=%llu syn_retrans=%llu retrans_fail=%llu abort_tmo=%llu backlog_drop=%llu\n"
                         "IpExt:  in_no_routes=%llu trunc=%llu csum_err=%llu in_oct=%llu out_oct=%llu",
                         (unsigned long long)n.syncookies_sent, (unsigned long long)n.syncookies_recv,
                         (unsigned long long)n.syncookies_failed, (unsigned long long)n.listen_overflows,
                         (unsigned long long)n.listen_drops, (unsigned long long)n.tcp_timeouts,
                         (unsigned long long)n.tcp_syn_retrans, (unsigned long long)n.tcp_retrans_fail,
                         (unsigned long long)n.tcp_abort_on_timeout, (unsigned long long)n.tcp_backlog_drop,
                         (unsigned long long)n.ip_in_no_routes, (unsigned long long)n.ip_in_truncated_pkts,
                         (unsigned long long)n.ip_in_csum_errors, (unsigned long long)n.ip_in_octets,
                         (unsigned long long)n.ip_out_octets);
            }
            return 0;
        }
        if (strcmp(argv[0], "diag-softnet") == 0) {
            tul_softnet_cpu_t cpus[TUL_MAX_CPUS];
            int cnt = 0;
            if (tul_get_softnet_stats(cpus, TUL_MAX_CPUS, &cnt) != 0) {
                snprintf(out, out_cap, "Failed to read /proc/net/softnet_stat");
                return -1;
            }
            size_t pos = 0;
            if (as_json) {
                pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"cpus\":[");
                for (int i = 0; i < cnt && pos + 160U < out_cap; ++i) {
                    pos += (size_t)snprintf(out + pos, out_cap - pos,
                                            "%s{\"cpu\":%d,\"processed\":%llu,\"dropped\":%llu,"
                                            "\"time_squeeze\":%llu,\"cpu_collision\":%llu,\"received_rps\":%llu}",
                                            i ? "," : "", cpus[i].cpu_id,
                                            (unsigned long long)cpus[i].processed,
                                            (unsigned long long)cpus[i].dropped,
                                            (unsigned long long)cpus[i].time_squeeze,
                                            (unsigned long long)cpus[i].cpu_collision,
                                            (unsigned long long)cpus[i].received_rps);
                }
                snprintf(out + pos, out_cap - pos, "]}");
            } else {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "CPU   PROCESSED    DROPPED  TIME_SQUEEZE  COLLISION  RPS\n");
                for (int i = 0; i < cnt && pos + 96U < out_cap; ++i) {
                    pos += (size_t)snprintf(out + pos, out_cap - pos,
                                            "%3d %11llu %10llu %13llu %10llu %6llu\n",
                                            cpus[i].cpu_id,
                                            (unsigned long long)cpus[i].processed,
                                            (unsigned long long)cpus[i].dropped,
                                            (unsigned long long)cpus[i].time_squeeze,
                                            (unsigned long long)cpus[i].cpu_collision,
                                            (unsigned long long)cpus[i].received_rps);
                }
            }
            return 0;
        }
        /* diag-xdp [iface] */
        tul_xdp_status_t list[TUL_MAX_IFACES];
        int cnt = 0;
        if (argc >= 2) {
            if (tul_get_xdp_status(argv[1], &list[0]) != 0) {
                snprintf(out, out_cap, "Interface not found: %s", argv[1]);
                return -1;
            }
            cnt = 1;
        } else if (tul_get_xdp_all(list, TUL_MAX_IFACES, &cnt) != 0) {
            snprintf(out, out_cap, "Netlink RTM_GETLINK query failed");
            return -1;
        }
        size_t pos = 0;
        if (as_json) {
            pos += (size_t)snprintf(out + pos, out_cap - pos, "{\"xdp\":[");
            for (int i = 0; i < cnt && pos + 256U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"iface\":\"%s\",\"ifindex\":%d,\"up\":%s,"
                                        "\"xdp_mode\":\"%s\",\"prog_id\":%u,\"prog_name\":\"%s\","
                                        "\"bpf_info_ok\":%s,\"bpf_run_cnt\":%llu,\"bpf_run_time_ns\":%llu,"
                                        "\"rx_packets\":%llu,\"rx_errors\":%llu,\"rx_dropped\":%llu}",
                                        i ? "," : "", list[i].ifname, list[i].ifindex,
                                        list[i].up ? "true" : "false",
                                        list[i].xdp_mode, (unsigned)list[i].prog_id,
                                        list[i].prog_name, list[i].bpf_info_ok ? "true" : "false",
                                        (unsigned long long)list[i].bpf_run_cnt,
                                        (unsigned long long)list[i].bpf_run_time_ns,
                                        (unsigned long long)list[i].rx_packets,
                                        (unsigned long long)list[i].rx_errors,
                                        (unsigned long long)list[i].rx_dropped);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            pos += (size_t)snprintf(out + pos, out_cap - pos,
                                    "IFACE           STATE  XDP_MODE     PROG_ID  RX_PKTS      RX_DROP    RX_ERR\n");
            for (int i = 0; i < cnt && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-15s %-6s %-12s %-8u %-12llu %-10llu %llu\n",
                                        list[i].ifname, list[i].up ? "UP" : "DOWN",
                                        list[i].xdp_mode, (unsigned)list[i].prog_id,
                                        (unsigned long long)list[i].rx_packets,
                                        (unsigned long long)list[i].rx_dropped,
                                        (unsigned long long)list[i].rx_errors);
            }
        }
        return 0;
    }

    snprintf(out, out_cap, "Unknown command: %s", argv[0]);
    return -1;
}

int tul_format_watch_frame(const tul_iface_t *prev_if, int prev_n,
                           const tul_iface_t *curr_if, int curr_n,
                           double elapsed_s, int sock_estab, int sock_listen,
                           int sock_tw, int sock_cw,
                           const char *rtt_target, double rtt_ms, int rtt_ok,
                           uint64_t retrans_delta, uint64_t softnet_drop_delta,
                           char *out, size_t out_cap)
{
    if (!curr_if || curr_n < 0 || !out || out_cap < 256U) {
        return -1;
    }
    double dt = (elapsed_s > 0.05) ? elapsed_s : 1.0;
    size_t pos = 0;
    pos += (size_t)snprintf(out + pos, out_cap - pos,
                            "SOCKETS: ESTAB=%d LISTEN=%d TIME_WAIT=%d CLOSE_WAIT=%d | "
                            "dTCP_RETRANS=%llu dSOFTNET_DROP=%llu\n",
                            sock_estab, sock_listen, sock_tw, sock_cw,
                            (unsigned long long)retrans_delta,
                            (unsigned long long)softnet_drop_delta);
    if (rtt_target && rtt_target[0] != '\0') {
        if (rtt_ok) {
            pos += (size_t)snprintf(out + pos, out_cap - pos,
                                    "RTT(%s): %.2f ms\n", rtt_target, rtt_ms);
        } else {
            pos += (size_t)snprintf(out + pos, out_cap - pos,
                                    "RTT(%s): unreachable/timeout\n", rtt_target);
        }
    }
    pos += (size_t)snprintf(out + pos, out_cap - pos,
                            "\nIFACE           STATE   RX_PPS    TX_PPS     RX_KB/s    TX_KB/s  dRX_DROP  dRX_ERR\n");
    for (int i = 0; i < curr_n && pos + 128U < out_cap; ++i) {
        const tul_iface_t *p = NULL;
        for (int j = 0; prev_if && j < prev_n; ++j) {
            if (strcmp(prev_if[j].name, curr_if[i].name) == 0) {
                p = &prev_if[j];
                break;
            }
        }
        uint64_t drp = (p && curr_if[i].rx_packets >= p->rx_packets) ? (curr_if[i].rx_packets - p->rx_packets) : 0ULL;
        uint64_t dtp = (p && curr_if[i].tx_packets >= p->tx_packets) ? (curr_if[i].tx_packets - p->tx_packets) : 0ULL;
        uint64_t drb = (p && curr_if[i].rx_bytes >= p->rx_bytes) ? (curr_if[i].rx_bytes - p->rx_bytes) : 0ULL;
        uint64_t dtb = (p && curr_if[i].tx_bytes >= p->tx_bytes) ? (curr_if[i].tx_bytes - p->tx_bytes) : 0ULL;
        uint64_t ddr = (p && curr_if[i].rx_dropped >= p->rx_dropped) ? (curr_if[i].rx_dropped - p->rx_dropped) : 0ULL;
        uint64_t der = (p && curr_if[i].rx_errors >= p->rx_errors) ? (curr_if[i].rx_errors - p->rx_errors) : 0ULL;

        pos += (size_t)snprintf(out + pos, out_cap - pos,
                                "%-15s %-6s %7.1f   %7.1f   %8.2f   %8.2f  %8llu  %7llu\n",
                                curr_if[i].name, curr_if[i].up ? "UP" : "DOWN",
                                (double)drp / dt, (double)dtp / dt,
                                ((double)drb / 1024.0) / dt, ((double)dtb / 1024.0) / dt,
                                (unsigned long long)ddr, (unsigned long long)der);
    }
    return 0;
}

static uint64_t sum_softnet_drops(void)
{
    tul_softnet_cpu_t cpus[TUL_MAX_CPUS];
    int n = 0;
    if (tul_get_softnet_stats(cpus, TUL_MAX_CPUS, &n) != 0) {
        return 0ULL;
    }
    uint64_t tot = 0ULL;
    for (int i = 0; i < n; ++i) {
        tot += cpus[i].dropped;
    }
    return tot;
}

int tul_run_watch(int interval_ms, const char *rtt_target)
{
    if (interval_ms < 200) {
        interval_ms = 200;
    }
    if (interval_ms > 10000) {
        interval_ms = 10000;
    }
    if (tul_term_enter_raw() != 0) {
        fprintf(stderr, "tul-netshell: watch mode requires a TTY\n");
        return 1;
    }

    tul_iface_t prev_if[TUL_MAX_IFACES], curr_if[TUL_MAX_IFACES];
    int prev_n = 0, curr_n = 0;
    (void)tul_get_ifaces(prev_if, TUL_MAX_IFACES, &prev_n);
    tul_snmp_stats_t snmp_prev, snmp_curr;
    memset(&snmp_prev, 0, sizeof(snmp_prev));
    (void)tul_get_snmp_stats(&snmp_prev);
    uint64_t prev_sn_drop = sum_softnet_drops();
    double prev_t = mono_now_s();

    char frame[8192];
    for (;;) {
        double now_t = mono_now_s();
        double dt = now_t - prev_t;
        (void)tul_get_ifaces(curr_if, TUL_MAX_IFACES, &curr_n);

        tul_socket_t sk[TUL_MAX_SOCKETS];
        int sk_n = 0, est = 0, lst = 0, tw = 0, cw = 0;
        if (tul_get_sockets(sk, TUL_MAX_SOCKETS, &sk_n) == 0) {
            for (int i = 0; i < sk_n; ++i) {
                if (strcmp(sk[i].state, "ESTABLISHED") == 0) est++;
                else if (strcmp(sk[i].state, "LISTEN") == 0) lst++;
                else if (strcmp(sk[i].state, "TIME_WAIT") == 0) tw++;
                else if (strcmp(sk[i].state, "CLOSE_WAIT") == 0) cw++;
            }
        }

        double rtt_ms = 0.0;
        int rtt_ok = 0;
        if (rtt_target && rtt_target[0] != '\0') {
            rtt_ok = (tul_probe_port(rtt_target, 443, 300, &rtt_ms) == 0);
            if (!rtt_ok) {
                rtt_ok = (tul_probe_port(rtt_target, 80, 300, &rtt_ms) == 0);
            }
        }

        memset(&snmp_curr, 0, sizeof(snmp_curr));
        (void)tul_get_snmp_stats(&snmp_curr);
        uint64_t curr_sn_drop = sum_softnet_drops();
        uint64_t d_retx = (snmp_curr.tcp_retrans_segs >= snmp_prev.tcp_retrans_segs)
                              ? (snmp_curr.tcp_retrans_segs - snmp_prev.tcp_retrans_segs) : 0ULL;
        uint64_t d_sndr = (curr_sn_drop >= prev_sn_drop) ? (curr_sn_drop - prev_sn_drop) : 0ULL;

        tul_format_watch_frame(prev_if, prev_n, curr_if, curr_n, dt,
                               est, lst, tw, cw, rtt_target, rtt_ms, rtt_ok,
                               d_retx, d_sndr, frame, sizeof(frame));

        printf("\033[2J\033[H=== tul-netshell WATCH (%d ms) | +/- interval | r refresh | q quit ===\n\n%s",
               interval_ms, frame);
        fflush(stdout);

        memcpy(prev_if, curr_if, sizeof(prev_if));
        prev_n = curr_n;
        snmp_prev = snmp_curr;
        prev_sn_drop = curr_sn_drop;
        prev_t = now_t;

        int k = tul_term_read_key_timeout(interval_ms);
        if (k < 0 || k == 3 || k == 'q' || k == 'Q') {
            break;
        }
        if (k == '+' && interval_ms > 200) {
            interval_ms -= 200;
        } else if (k == '-' && interval_ms < 10000) {
            interval_ms += 200;
        }
    }

    tul_term_leave_raw();
    return 0;
}

int tul_run_tui(void)
{
    if (tul_term_enter_raw() != 0) {
        char buf[4096];
        if (tul_get_summary(buf, sizeof(buf), 0) == 0) {
            printf("%s\n", buf);
        }
        return 0;
    }

    static const char *user_tabs[6] = {
        "summary", "ifaces", "routes", "sockets", "arp", "path 1.1.1.1"
    };
    static const char *diag_tabs[4] = {
        "diag-snmp", "diag-netstat", "diag-softnet", "diag-xdp"
    };
    tul_view_t view = TUL_VIEW_USER;
    int cur = 0;
    char out[8192];

    for (;;) {
        int ntabs = (view == TUL_VIEW_DIAGNOSE) ? 4 : 6;
        if (cur >= ntabs) {
            cur = 0;
        }
        const char *cmd = (view == TUL_VIEW_DIAGNOSE) ? diag_tabs[cur] : user_tabs[cur];
        const char *prompt = (view == TUL_VIEW_DIAGNOSE) ? "<tul-diag>" : "<tul>";
        printf("\033[2J\033[H=== %s (%d/%d: %s) | 1-%d/Tab | d toggle-diag | w watch | q quit ===\n\n",
               prompt, cur + 1, ntabs, cmd, ntabs);
        if (tul_exec_command_view(cmd, &view, out, sizeof(out), 0) == 0) {
            printf("%s\n", out);
        } else {
            printf("[INFO] %s\n", out);
        }
        fflush(stdout);

        int k = tul_term_read_key();
        if (k < 0 || k == 3 || k == 'q') {
            break;
        }
        if (k == 'd') {
            view = (view == TUL_VIEW_DIAGNOSE) ? TUL_VIEW_USER : TUL_VIEW_DIAGNOSE;
            cur = 0;
        } else if (k == 'w') {
            tul_term_leave_raw();
            (void)tul_run_watch(1000, "1.1.1.1");
            if (tul_term_enter_raw() != 0) {
                break;
            }
        } else if (k == '\t') {
            cur = (cur + 1) % ntabs;
        } else if (k >= '1' && k <= ('0' + ntabs)) {
            cur = k - '1';
        }
    }

    tul_term_leave_raw();
    return 0;
}


#include "tui.h"
#include "cisco_ise.h"
#include "cisco_restconf.h"
#include "net_probe.h"
#include "os_bridge.h"
#include "term_raw.h"
#include "tul_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int tul_exec_command(const char *cmd, char *out, size_t out_cap, int as_json)
{
    if (!cmd || !out || out_cap == 0) {
        return -1;
    }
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
            for (int i = 0; i < n && pos + 128U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%s{\"name\":\"%s\",\"ipv4\":\"%s\",\"up\":%s,"
                                        "\"rx_bytes\":%llu,\"tx_bytes\":%llu}",
                                        i ? "," : "", ifs[i].name, ifs[i].ipv4,
                                        ifs[i].up ? "true" : "false",
                                        (unsigned long long)ifs[i].rx_bytes,
                                        (unsigned long long)ifs[i].tx_bytes);
            }
            snprintf(out + pos, out_cap - pos, "]}");
        } else {
            for (int i = 0; i < n && pos + 96U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos,
                                        "%-12s %-15s %-4s rx=%llu tx=%llu\n",
                                        ifs[i].name, ifs[i].ipv4, ifs[i].up ? "UP" : "DOWN",
                                        (unsigned long long)ifs[i].rx_bytes,
                                        (unsigned long long)ifs[i].tx_bytes);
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
    if (strcmp(argv[0], "tls") == 0 && argc >= 2) {
        int port = (argc >= 3) ? (int)strtol(argv[2], NULL, 10) : 443;
        return tul_probe_tls_cert(argv[1], port, 1, out, out_cap);
    }
    if (strcmp(argv[0], "audit") == 0 && argc >= 2) {
        const char *ports = (argc >= 3) ? argv[2] : NULL;
        int tmo = (argc >= 4) ? (int)strtol(argv[3], NULL, 10) : 350;
        return tul_run_target_audit(argv[1], ports, tmo, out, out_cap, as_json);
    }

    snprintf(out, out_cap, "Unknown command: %s", argv[0]);
    return -1;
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

    static const char *tabs[8] = {
        "summary", "ifaces", "routes", "sockets", "arp", "nat", "path 1.1.1.1", "scan 127.0.0.1 22,80,443"
    };
    int cur = 0;
    char out[8192];

    for (;;) {
        printf("\033[2J\033[H=== tul-netshell (C99 Read-Only) | Tab %d/8: %s | 1-8/Tab/r/q ===\n\n",
               cur + 1, tabs[cur]);
        if (tul_exec_command(tabs[cur], out, sizeof(out), 0) == 0) {
            printf("%s\n", out);
        } else {
            printf("[INFO] %s\n", out);
        }
        fflush(stdout);

        int k = tul_term_read_key();
        if (k < 0 || k == 3 || k == 'q') {
            break;
        }
        if (k == '\t') {
            cur = (cur + 1) % 8;
        } else if (k >= '1' && k <= '8') {
            cur = k - '1';
        }
    }

    tul_term_leave_raw();
    return 0;
}


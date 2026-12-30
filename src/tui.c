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

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/* ANSI 256-color cyber-ops palette */
#define C_RST     "\033[0m"
#define C_BOLD    "\033[1m"
#define C_DIM     "\033[2m"
#define C_UL      "\033[4m"
#define C_RED     "\033[38;5;196m"
#define C_CRIMSON "\033[38;5;160m"
#define C_AMBER   "\033[38;5;214m"
#define C_GOLD    "\033[38;5;226m"
#define C_GREEN   "\033[38;5;82m"
#define C_CYAN    "\033[38;5;51m"
#define C_BLUE    "\033[38;5;39m"
#define C_MAGENTA "\033[38;5;177m"
#define C_WHITE   "\033[38;5;255m"
#define C_GRAY    "\033[38;5;244m"
#define C_BG_RED  "\033[48;5;52m"
#define C_BG_CYAN "\033[48;5;24m"
#define C_BG_DARK "\033[48;5;235m"

static int format_help_text(const char *topic, char *out, size_t out_cap, int as_json)
{
    if (as_json) {
        snprintf(out, out_cap,
                 "{\"commands\":["
                 "\"summary\",\"ifaces\",\"routes\",\"sockets\",\"arp\",\"path\","
                 "\"scan\",\"audit\",\"latency\",\"tcping\",\"upnp\",\"router\",\"nat\","
                 "\"dns\",\"port\",\"tls\",\"cidr\",\"mac\",\"ja4\",\"b64\",\"acl-check\","
                 "\"rtbh\",\"flowspec\",\"cisco\",\"netconf\",\"cli-show\",\"ise\",\"fmc\","
                 "\"cloud\",\"support\",\"view\",\"diagnose\",\"return\","
                 "\"diag-snmp\",\"diag-netstat\",\"diag-softnet\",\"diag-xdp\","
                 "\"help\",\"history\",\"banner\",\"skull\",\"tui\",\"watch\",\"json\",\"color\",\"clear\",\"exit\"]}");
        return 0;
    }
    if (topic && strcmp(topic, "cisco") == 0) {
        snprintf(out, out_cap,
                 "=== CISCO & MULTI-DOMAIN READ-ONLY COMMANDS ===\n"
                 "  cisco <interfaces|interfaces-oper|routes|static-routes|static-route <cidr>|hostname>\n"
                 "  netconf <capabilities|get|get-config> [interfaces|interfaces-state|routing|hostname|ios-interfaces|bgp|ospf]\n"
                 "  cli-show <show version|show ip interface brief|show ip route|show bgp summary|show ospf neighbor|show interfaces|show inventory>\n"
                 "  ise <deployment-nodes|active-count|session-by-mac|session-by-ip|session-by-user> [arg]\n"
                 "  fmc <server-version|domains|devices|access-policies|access-rules|network-objects|intrusion-policies|health-alerts> [uuid]\n"
                 "  cloud <dnac-health|dnac-devices|dnac-site-health|dnac-client-health|dnac-issues|meraki-orgs|meraki-networks|meraki-org-devices|meraki-org-statuses|meraki-net-devices|meraki-net-clients> [id]\n"
                 "  support <psirt-iosxe|psirt-nxos|psirt-cve|eox-pid|eox-sn|bug-id|bug-iosxe> <arg>");
        return 0;
    }
    snprintf(out, out_cap,
             "=== TUL-NETSHELL COMMAND REFERENCE (STRICT READ-ONLY) ===\n"
             "  [HOST & KERNEL]\n"
             "    summary                    Host, OS, primary interface, default gateway\n"
             "    ifaces | routes | sockets  Live Linux interfaces, routing table, TCP/UDP sockets\n"
             "    arp | path <ip>            Neighbor ARP table | Netlink egress & RPF lookup\n"
             "  [ROUTER, PROBE & SECURITY AUDIT]\n"
             "    upnp [gw] [ext]            Live UPnP IGD router telemetry (WAN IP, speed, bytes, Double-NAT)\n"
             "    nat [gw] [ext]             SSDP discovery, public IP & CGNAT check\n"
             "    audit <host> [ports] [ms]  Full audit: DNS + Netlink RPF + TCP scan + TLS + SHA-256\n"
             "    scan <ip> <p1,p2> [ms]     Concurrent non-blocking TCP port & banner scan\n"
             "    latency <host> [port] [n]  Multi-sample TCP RTT / jitter / loss benchmark (alias: tcping)\n"
             "    dns <host> | port <h> <p>  DNS A lookup | single TCP connect check\n"
             "    tls <host> [port]          Live TLS/X.509 certificate & chain inspection\n"
             "  [MITIGATION, ACL & UTILITIES]\n"
             "    rtbh <cidr> [community]    BGP S-RTBH (RFC 5635) mitigation override preview\n"
             "    flowspec <cidr> [pr] [pt]  BGP FlowSpec (RFC 8955) mitigation preview\n"
             "    acl-check <s> <d> <pr> <pt> <rules>  5-tuple First-Match & shadow auditor\n"
             "    cidr <ip/pfx> | mac <m> | ja4 <fp> | b64 <txt>\n"
             "  [CISCO ENTERPRISE & CLOUD]   (run 'help cisco' for full subcommands)\n"
             "    cisco | netconf | cli-show | ise | fmc | cloud | support\n"
             "  [DIAGNOSE-VIEW & SHELL]\n"
             "    diagnose | return | view   Switch <tul> <-> <tul-diag> (diag-snmp/netstat/softnet/xdp)\n"
             "    tui | watch [ms] [target]  Fullscreen colored dashboard | live PPS/RTT telemetry\n"
             "    json [on|off] | color [on|off] | history | banner | clear | exit");
    return 0;
}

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
    if (!cmd || !out || out_cap == 0U) {
        return -1;
    }
    out[0] = '\0';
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
            snprintf(out, out_cap, as_json ? "{\"error\":\"failed to read interfaces\"}" : "Failed to read interfaces");
            return -1;
        }
        size_t pos = 0U;
        if (as_json) {
            if (tul_append_fmt(out, out_cap, &pos, "{\"interfaces\":[") != 0) return -1;
            for (int i = 0; i < n; ++i) {
                char e_name[80];
                tul_json_escape(ifs[i].name, e_name, sizeof(e_name));
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%s{\"name\":\"%s\",\"ipv4\":\"%s\",\"up\":%s,"
                                   "\"rx_bytes\":%llu,\"rx_packets\":%llu,"
                                   "\"rx_errors\":%llu,\"rx_dropped\":%llu,"
                                   "\"tx_bytes\":%llu,\"tx_packets\":%llu,"
                                   "\"tx_errors\":%llu,\"tx_dropped\":%llu}",
                                   i ? "," : "", e_name, ifs[i].ipv4,
                                   ifs[i].up ? "true" : "false",
                                   (unsigned long long)ifs[i].rx_bytes,
                                   (unsigned long long)ifs[i].rx_packets,
                                   (unsigned long long)ifs[i].rx_errors,
                                   (unsigned long long)ifs[i].rx_dropped,
                                   (unsigned long long)ifs[i].tx_bytes,
                                   (unsigned long long)ifs[i].tx_packets,
                                   (unsigned long long)ifs[i].tx_errors,
                                   (unsigned long long)ifs[i].tx_dropped) != 0) {
                    return -1;
                }
            }
            if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
        } else {
            for (int i = 0; i < n; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%-14s %-15s %-4s rx=%llu(err=%llu drop=%llu) tx=%llu(err=%llu drop=%llu)\n",
                                   ifs[i].name, ifs[i].ipv4, ifs[i].up ? "UP" : "DOWN",
                                   (unsigned long long)ifs[i].rx_bytes,
                                   (unsigned long long)ifs[i].rx_errors,
                                   (unsigned long long)ifs[i].rx_dropped,
                                   (unsigned long long)ifs[i].tx_bytes,
                                   (unsigned long long)ifs[i].tx_errors,
                                   (unsigned long long)ifs[i].tx_dropped) != 0) {
                    break;
                }
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "routes") == 0) {
        tul_route_t rt[TUL_MAX_ROUTES];
        int n = 0;
        if (tul_get_routes(rt, TUL_MAX_ROUTES, &n) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"failed to read routes\"}" : "Failed to read routes");
            return -1;
        }
        size_t pos = 0U;
        if (as_json) {
            if (tul_append_fmt(out, out_cap, &pos, "{\"routes\":[") != 0) return -1;
            for (int i = 0; i < n; ++i) {
                char e_if[80];
                tul_json_escape(rt[i].iface, e_if, sizeof(e_if));
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%s{\"iface\":\"%s\",\"dest\":\"%s\","
                                   "\"gateway\":\"%s\",\"mask\":\"%s\"}",
                                   i ? "," : "", e_if, rt[i].dest,
                                   rt[i].gateway, rt[i].mask) != 0) {
                    return -1;
                }
            }
            if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
        } else {
            for (int i = 0; i < n; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%-10s dst=%-15s gw=%-15s mask=%s\n",
                                   rt[i].iface, rt[i].dest, rt[i].gateway, rt[i].mask) != 0) {
                    break;
                }
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "sockets") == 0) {
        tul_socket_t sk[TUL_MAX_SOCKETS];
        int n = 0;
        if (tul_get_sockets(sk, TUL_MAX_SOCKETS, &n) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"failed to read sockets\"}" : "Failed to read sockets");
            return -1;
        }
        size_t pos = 0U;
        if (as_json) {
            if (tul_append_fmt(out, out_cap, &pos, "{\"sockets\":[") != 0) return -1;
            for (int i = 0; i < n; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%s{\"proto\":\"%s\",\"local\":\"%s\","
                                   "\"remote\":\"%s\",\"state\":\"%s\"}",
                                   i ? "," : "", sk[i].proto, sk[i].local_addr,
                                   sk[i].remote_addr, sk[i].state) != 0) {
                    return -1;
                }
            }
            if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
        } else {
            for (int i = 0; i < n; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%-4s %-22s -> %-22s %s\n",
                                   sk[i].proto, sk[i].local_addr, sk[i].remote_addr, sk[i].state) != 0) {
                    break;
                }
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "arp") == 0) {
        tul_arp_t arp[TUL_MAX_ARP];
        int n = 0;
        if (tul_get_arp(arp, TUL_MAX_ARP, &n) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"failed to read ARP table\"}" : "Failed to read ARP table");
            return -1;
        }
        size_t pos = 0U;
        if (as_json) {
            if (tul_append_fmt(out, out_cap, &pos, "{\"arp\":[") != 0) return -1;
            for (int i = 0; i < n; ++i) {
                char e_if[80];
                tul_json_escape(arp[i].iface, e_if, sizeof(e_if));
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%s{\"ip\":\"%s\",\"mac\":\"%s\",\"iface\":\"%s\"}",
                                   i ? "," : "", arp[i].ip, arp[i].mac, e_if) != 0) {
                    return -1;
                }
            }
            if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
        } else {
            for (int i = 0; i < n; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%-15s %-18s %s\n", arp[i].ip, arp[i].mac, arp[i].iface) != 0) {
                    break;
                }
            }
        }
        return 0;
    }
    if (strcmp(argv[0], "scan") == 0 && argc >= 3) {
        uint16_t ports[TUL_MAX_SCAN_PORTS];
        int pcount = 0;
        if (tul_parse_port_list(argv[2], ports, TUL_MAX_SCAN_PORTS, &pcount) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid port list\"}" : "Invalid port list");
            return -1;
        }
        long tmo_l = 400L;
        if (argc >= 4 && tul_parse_int_strict(argv[3], 1L, 60000L, &tmo_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid scan timeout\"}" : "Invalid scan timeout");
            return -1;
        }
        tul_scan_report_t rep;
        if (tul_tcp_scan(argv[1], ports, pcount, (int)tmo_l, 16, &rep) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"scan failed\"}" : "Scan failed (invalid IPv4 or socket error)");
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
            char e_oif[80];
            tul_json_escape(hop.oif_name, e_oif, sizeof(e_oif));
            snprintf(out, out_cap,
                     "{\"dst_ip\":\"%s\",\"source\":\"%s\",\"oif\":\"%s\","
                     "\"gateway\":\"%s\",\"pref_src\":\"%s\",\"table\":%u,\"rpf_ok\":%s}",
                     hop.dst_ip, hop.source, e_oif, hop.gateway,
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
        char err_json[512];
        if (tul_parse_acl_rules_ex(argv[5], rules, TUL_MAX_ACL_RULES, &rcount,
                                   err_json, sizeof(err_json)) != 0) {
            snprintf(out, out_cap, "%s", as_json ? err_json : err_json);
            return -1;
        }
        long dport_l = 0;
        if (tul_parse_int_strict(argv[4], 0L, 65535L, &dport_l) != 0) {
            snprintf(out, out_cap,
                     "{\"error\":\"acl_validation_failed\",\"code\":\"invalid_dst_port\","
                     "\"detail\":\"5-tuple dst_port must be in range 0..65535\"}");
            return -1;
        }
        tul_acl_audit_t aud;
        if (tul_acl_audit_and_simulate_ex(rules, rcount, argv[1], argv[2], argv[3],
                                          (int)dport_l, &aud, err_json, sizeof(err_json)) != 0) {
            snprintf(out, out_cap, "%s", err_json);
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
            snprintf(out, out_cap, as_json ? "{\"error\":\"base64 encoding failed\"}" : "Base64 encoding failed");
            return -1;
        }
        snprintf(out, out_cap, as_json ? "{\"base64\":\"%s\"}" : "%s", b64);
        return 0;
    }
    if (strcmp(argv[0], "rtbh") == 0 && argc >= 2) {
        if (tul_preview_rtbh(argv[1], (argc >= 3) ? argv[2] : NULL, out, out_cap) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid RTBH parameters\"}" : "Invalid RTBH parameters");
            return -1;
        }
        return 0;
    }
    if (strcmp(argv[0], "flowspec") == 0 && argc >= 2) {
        const char *pr = (argc >= 3) ? argv[2] : "tcp";
        long pt_l = 443L;
        if (argc >= 4 && tul_parse_int_strict(argv[3], 0L, 65535L, &pt_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid flowspec port\"}" : "Invalid flowspec port");
            return -1;
        }
        if (tul_preview_flowspec(argv[1], pr, (int)pt_l, out, out_cap) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid flowspec parameters\"}" : "Invalid flowspec parameters");
            return -1;
        }
        return 0;
    }
    if (strcmp(argv[0], "dns") == 0 && argc >= 2) {
        char ip[64];
        double rtt = 0.0;
        if (tul_probe_dns(argv[1], ip, sizeof(ip), &rtt) != 0) {
            snprintf(out, out_cap, "DNS lookup failed for %s", argv[1]);
            return -1;
        }
        if (as_json) {
            char e_h[320];
            tul_json_escape(argv[1], e_h, sizeof(e_h));
            snprintf(out, out_cap, "{\"host\":\"%s\",\"ip\":\"%s\",\"rtt_ms\":%.2f}", e_h, ip, rtt);
        } else {
            snprintf(out, out_cap, "%s -> %s (%.2f ms)", argv[1], ip, rtt);
        }
        return 0;
    }
    if (strcmp(argv[0], "port") == 0 && argc >= 3) {
        long p_l = 0L;
        if (tul_parse_int_strict(argv[2], 1L, 65535L, &p_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid port (must be 1..65535)\"}" : "Invalid port (must be 1..65535)");
            return -1;
        }
        uint16_t p = (uint16_t)p_l;
        double rtt = 0.0;
        int ok = (tul_probe_port(argv[1], p, 1000, &rtt) == 0);
        if (as_json) {
            char e_h[320];
            tul_json_escape(argv[1], e_h, sizeof(e_h));
            snprintf(out, out_cap, "{\"host\":\"%s\",\"port\":%u,\"open\":%s,\"rtt_ms\":%.2f}",
                     e_h, (unsigned)p, ok ? "true" : "false", rtt);
        } else {
            snprintf(out, out_cap, "%s:%u %s (%.2f ms)",
                     argv[1], (unsigned)p, ok ? "OPEN" : "CLOSED/FILTERED", rtt);
        }
        return ok ? 0 : -1;
    }
    if (strcmp(argv[0], "help") == 0 || strcmp(argv[0], "?") == 0) {
        return format_help_text((argc >= 2) ? argv[1] : NULL, out, out_cap, as_json);
    }
    if (strcmp(argv[0], "upnp") == 0 || strcmp(argv[0], "router") == 0) {
        const char *host = NULL;
        int ext = 0;
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "ext") == 0) {
                ext = 1;
            } else {
                host = argv[i];
            }
        }
        return tul_probe_upnp_igd(host, ext, out, out_cap, as_json);
    }
    if ((strcmp(argv[0], "latency") == 0 || strcmp(argv[0], "tcping") == 0) && argc >= 2) {
        long port_l = 443L, cnt_l = 5L, tmo_l = 1000L;
        if (argc >= 3 && tul_parse_int_strict(argv[2], 1L, 65535L, &port_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid latency port\"}" : "Invalid latency port");
            return -1;
        }
        if (argc >= 4 && tul_parse_int_strict(argv[3], 1L, 20L, &cnt_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid latency count (1..20)\"}" : "Invalid latency count (1..20)");
            return -1;
        }
        if (argc >= 5 && tul_parse_int_strict(argv[4], 50L, 5000L, &tmo_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid latency timeout\"}" : "Invalid latency timeout");
            return -1;
        }
        return tul_probe_latency(argv[1], (uint16_t)port_l, (int)cnt_l, (int)tmo_l, out, out_cap, as_json);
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
        joined[0] = '\0';
        size_t pos = 0U;
        for (int i = 1; i < argc; ++i) {
            if (tul_append_fmt(joined, sizeof(joined), &pos,
                               "%s%s", (i > 1) ? " " : "", argv[i]) != 0) {
                snprintf(out, out_cap, "{\"error\":\"cli-show command too long\"}");
                return -1;
            }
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
        long port_l = 443L;
        if (argc >= 3 && tul_parse_int_strict(argv[2], 1L, 65535L, &port_l) != 0) {
            snprintf(out, out_cap, "{\"error\":\"invalid TLS port (must be 1..65535)\"}");
            return -1;
        }
        return tul_probe_tls_cert(argv[1], (int)port_l, 1, out, out_cap);
    }
    if (strcmp(argv[0], "audit") == 0 && argc >= 2) {
        const char *ports = (argc >= 3) ? argv[2] : NULL;
        long tmo_l = 350L;
        if (argc >= 4 && tul_parse_int_strict(argv[3], 1L, 60000L, &tmo_l) != 0) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid audit timeout\"}" : "Invalid audit timeout");
            return -1;
        }
        return tul_run_target_audit(argv[1], ports, (int)tmo_l, out, out_cap, as_json);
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
            size_t pos = 0U;
            if (as_json) {
                if (tul_append_fmt(out, out_cap, &pos, "{\"cpus\":[") != 0) return -1;
                for (int i = 0; i < cnt; ++i) {
                    if (tul_append_fmt(out, out_cap, &pos,
                                       "%s{\"cpu\":%d,\"processed\":%llu,\"dropped\":%llu,"
                                       "\"time_squeeze\":%llu,\"cpu_collision\":%llu,\"received_rps\":%llu}",
                                       i ? "," : "", cpus[i].cpu_id,
                                       (unsigned long long)cpus[i].processed,
                                       (unsigned long long)cpus[i].dropped,
                                       (unsigned long long)cpus[i].time_squeeze,
                                       (unsigned long long)cpus[i].cpu_collision,
                                       (unsigned long long)cpus[i].received_rps) != 0) {
                        return -1;
                    }
                }
                if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
            } else {
                (void)tul_append_fmt(out, out_cap, &pos,
                                     "CPU   PROCESSED    DROPPED  TIME_SQUEEZE  COLLISION  RPS\n");
                for (int i = 0; i < cnt; ++i) {
                    if (tul_append_fmt(out, out_cap, &pos,
                                       "%3d %11llu %10llu %13llu %10llu %6llu\n",
                                       cpus[i].cpu_id,
                                       (unsigned long long)cpus[i].processed,
                                       (unsigned long long)cpus[i].dropped,
                                       (unsigned long long)cpus[i].time_squeeze,
                                       (unsigned long long)cpus[i].cpu_collision,
                                       (unsigned long long)cpus[i].received_rps) != 0) {
                        break;
                    }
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
        size_t pos = 0U;
        if (as_json) {
            if (tul_append_fmt(out, out_cap, &pos, "{\"xdp\":[") != 0) return -1;
            for (int i = 0; i < cnt; ++i) {
                char e_if[80], e_pn[80];
                tul_json_escape(list[i].ifname, e_if, sizeof(e_if));
                tul_json_escape(list[i].prog_name, e_pn, sizeof(e_pn));
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%s{\"iface\":\"%s\",\"ifindex\":%d,\"up\":%s,"
                                   "\"xdp_mode\":\"%s\",\"prog_id\":%u,\"prog_name\":\"%s\","
                                   "\"bpf_info_ok\":%s,\"bpf_run_cnt\":%llu,\"bpf_run_time_ns\":%llu,"
                                   "\"rx_packets\":%llu,\"rx_errors\":%llu,\"rx_dropped\":%llu}",
                                   i ? "," : "", e_if, list[i].ifindex,
                                   list[i].up ? "true" : "false",
                                   list[i].xdp_mode, (unsigned)list[i].prog_id,
                                   e_pn, list[i].bpf_info_ok ? "true" : "false",
                                   (unsigned long long)list[i].bpf_run_cnt,
                                   (unsigned long long)list[i].bpf_run_time_ns,
                                   (unsigned long long)list[i].rx_packets,
                                   (unsigned long long)list[i].rx_errors,
                                   (unsigned long long)list[i].rx_dropped) != 0) {
                    return -1;
                }
            }
            if (tul_append_fmt(out, out_cap, &pos, "]}") != 0) return -1;
        } else {
            (void)tul_append_fmt(out, out_cap, &pos,
                                 "IFACE           STATE  XDP_MODE     PROG_ID  RX_PKTS      RX_DROP    RX_ERR\n");
            for (int i = 0; i < cnt; ++i) {
                if (tul_append_fmt(out, out_cap, &pos,
                                   "%-15s %-6s %-12s %-8u %-12llu %-10llu %llu\n",
                                   list[i].ifname, list[i].up ? "UP" : "DOWN",
                                   list[i].xdp_mode, (unsigned)list[i].prog_id,
                                   (unsigned long long)list[i].rx_packets,
                                   (unsigned long long)list[i].rx_dropped,
                                   (unsigned long long)list[i].rx_errors) != 0) {
                    break;
                }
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
    out[0] = '\0';
    double dt = (elapsed_s > 0.05) ? elapsed_s : 1.0;
    size_t pos = 0U;
    (void)tul_append_fmt(out, out_cap, &pos,
                         "SOCKETS: ESTAB=%d LISTEN=%d TIME_WAIT=%d CLOSE_WAIT=%d | "
                         "dTCP_RETRANS=%llu dSOFTNET_DROP=%llu\n",
                         sock_estab, sock_listen, sock_tw, sock_cw,
                         (unsigned long long)retrans_delta,
                         (unsigned long long)softnet_drop_delta);
    if (rtt_target && rtt_target[0] != '\0') {
        if (rtt_ok) {
            (void)tul_append_fmt(out, out_cap, &pos,
                                 "RTT(%s): %.2f ms\n", rtt_target, rtt_ms);
        } else {
            (void)tul_append_fmt(out, out_cap, &pos,
                                 "RTT(%s): unreachable/timeout\n", rtt_target);
        }
    }
    (void)tul_append_fmt(out, out_cap, &pos,
                         "\nIFACE           STATE   RX_PPS    TX_PPS     RX_KB/s    TX_KB/s  dRX_DROP  dRX_ERR\n");
    for (int i = 0; i < curr_n; ++i) {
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

        if (tul_append_fmt(out, out_cap, &pos,
                           "%-15s %-6s %7.1f   %7.1f   %8.2f   %8.2f  %8llu  %7llu\n",
                           curr_if[i].name, curr_if[i].up ? "UP" : "DOWN",
                           (double)drp / dt, (double)dtp / dt,
                           ((double)drb / 1024.0) / dt, ((double)dtb / 1024.0) / dt,
                           (unsigned long long)ddr, (unsigned long long)der) != 0) {
            break;
        }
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

static const char *const k_skull_lines[10] = {
    "        ▄▄▄▄▄▄▄▄        ",
    "     ▄████████████▄     ",
    "   ▄█████████████████▄   ",
    "  ████████████████████  ",
    " ███   ██████████   ███ ",
    " ██   ▀▀████████▀▀   ██ ",
    " ██     BGP  RTBH OVERRIDE EXECUTED   ██ ",
    "  ▀███▄         ▄███▀  ",
    "     ▀███████████▀     ",
    "        ▀▀▀▀▀▀▀▀        "
};

void tul_print_skull_banner(int use_color, const char *subtitle)
{
    if (!use_color) {
        for (int i = 0; i < 10; ++i) {
            printf("%s\n", k_skull_lines[i]);
        }
        if (subtitle && subtitle[0]) {
            printf("  %s\n", subtitle);
        }
        return;
    }

    for (int i = 0; i < 10; ++i) {
        if (i == 6) {
            printf(" %s%s██%s  %s%s%s  BGP  RTBH OVERRIDE EXECUTED  %s  %s%s██%s\n",
                   C_BOLD, C_RED, C_RST,
                   C_BOLD, C_BG_RED, C_GOLD, C_RST,
                   C_BOLD, C_RED, C_RST);
        } else if (i == 4 || i == 5) {
            printf("%s%s%s%s\n", C_BOLD, C_RED, k_skull_lines[i], C_RST);
        } else if (i >= 7) {
            printf("%s%s%s%s\n", C_BOLD, C_CRIMSON, k_skull_lines[i], C_RST);
        } else {
            printf("%s%s%s%s\n", C_BOLD, C_RED, k_skull_lines[i], C_RST);
        }
    }
    if (subtitle && subtitle[0]) {
        printf("  %s%s▸ %s%s\n", C_BOLD, C_CYAN, subtitle, C_RST);
    }
}

static void print_colored_tokens(const char *s)
{
    const char *p = s;
    while (*p != '\0') {
        if (strncmp(p, "DOUBLE-NAT", 10) == 0 || strncmp(p, "CGNAT", 5) == 0 ||
            strncmp(p, "FILTERED", 8) == 0 || strncmp(p, "filtered", 8) == 0 ||
            strncmp(p, "WARN", 4) == 0 || strncmp(p, "TIME_WAIT", 9) == 0 ||
            strncmp(p, "CLOSE_WAIT", 10) == 0 || strncmp(p, "unreachable", 11) == 0) {
            size_t len = 4;
            if (strncmp(p, "DOUBLE-NAT", 10) == 0) len = 10;
            else if (strncmp(p, "unreachable", 11) == 0) len = 11;
            else if (strncmp(p, "CLOSE_WAIT", 10) == 0) len = 10;
            else if (strncmp(p, "TIME_WAIT", 9) == 0) len = 9;
            else if (strncmp(p, "FILTERED", 8) == 0 || strncmp(p, "filtered", 8) == 0) len = 8;
            else if (strncmp(p, "CGNAT", 5) == 0) len = 5;
            printf("%s%s%.*s%s", C_BOLD, C_AMBER, (int)len, p, C_RST);
            p += len;
            continue;
        }
        if (strncmp(p, "ESTABLISHED", 11) == 0 || strncmp(p, "discovered", 10) == 0 ||
            strncmp(p, "Connected", 9) == 0 || strncmp(p, "Single NAT", 10) == 0 ||
            strncmp(p, "PERMIT", 6) == 0 || strncmp(p, "VALID", 5) == 0 ||
            strncmp(p, "PASS", 4) == 0 || strncmp(p, "OPEN", 4) == 0 ||
            (strncmp(p, "open", 4) == 0 && (p == s || isspace((unsigned char)p[-1])) &&
             (p[4] == '\0' || isspace((unsigned char)p[4]))) ||
            (strncmp(p, "UP", 2) == 0 && (p == s || isspace((unsigned char)p[-1])) &&
             (p[2] == '\0' || isspace((unsigned char)p[2])))) {
            size_t len = 2;
            if (strncmp(p, "ESTABLISHED", 11) == 0) len = 11;
            else if (strncmp(p, "discovered", 10) == 0 || strncmp(p, "Single NAT", 10) == 0) len = 10;
            else if (strncmp(p, "Connected", 9) == 0) len = 9;
            else if (strncmp(p, "PERMIT", 6) == 0) len = 6;
            else if (strncmp(p, "VALID", 5) == 0) len = 5;
            else if (strncmp(p, "PASS", 4) == 0 || strncmp(p, "OPEN", 4) == 0 || strncmp(p, "open", 4) == 0) len = 4;
            printf("%s%s%.*s%s", C_BOLD, C_GREEN, (int)len, p, C_RST);
            p += len;
            continue;
        }
        if (strncmp(p, "[BLOCKED]", 9) == 0 || strncmp(p, "[DENIED]", 8) == 0 ||
            strncmp(p, "CLOSED", 6) == 0 || strncmp(p, "closed", 6) == 0 ||
            strncmp(p, "DENY", 4) == 0 || strncmp(p, "DOWN", 4) == 0 ||
            strncmp(p, "failed", 6) == 0 || strncmp(p, "FAILED", 6) == 0 ||
            strncmp(p, "drop", 4) == 0) {
            size_t len = 4;
            if (strncmp(p, "[BLOCKED]", 9) == 0) len = 9;
            else if (strncmp(p, "[DENIED]", 8) == 0) len = 8;
            else if (strncmp(p, "CLOSED", 6) == 0 || strncmp(p, "closed", 6) == 0 ||
                     strncmp(p, "failed", 6) == 0 || strncmp(p, "FAILED", 6) == 0) len = 6;
            printf("%s%s%.*s%s", C_BOLD, C_RED, (int)len, p, C_RST);
            p += len;
            continue;
        }
        putchar(*p);
        p++;
    }
}

void tul_print_colorized(const char *text, int use_color)
{
    if (!text) {
        return;
    }
    if (!use_color) {
        fputs(text, stdout);
        return;
    }

    const char *line = text;
    while (*line != '\0') {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        char lbuf[2048];
        if (len >= sizeof(lbuf)) {
            len = sizeof(lbuf) - 1U;
        }
        memcpy(lbuf, line, len);
        lbuf[len] = '\0';

        if (strncmp(lbuf, "===", 3) == 0) {
            printf("%s%s%s%s", C_BOLD, C_CYAN, lbuf, C_RST);
        } else if (strncmp(lbuf, "IFACE ", 6) == 0 || strncmp(lbuf, "CPU   ", 6) == 0) {
            printf("%s%s%s%s%s", C_BOLD, C_UL, C_CYAN, lbuf, C_RST);
        } else if (strncmp(lbuf, "SHA-256", 7) == 0 || strncmp(lbuf, "[SHA256]", 8) == 0) {
            printf("%s%s%s%s", C_MAGENTA, C_DIM, lbuf, C_RST);
        } else if (strncmp(lbuf, "  [", 3) == 0) {
            printf("%s%s%s%s", C_BOLD, C_AMBER, lbuf, C_RST);
        } else if (strncmp(lbuf, "!", 1) == 0) {
            printf("%s%s%s", C_GRAY, lbuf, C_RST);
        } else if (strncmp(lbuf, "router bgp", 10) == 0 || strncmp(lbuf, "ip route ", 9) == 0 ||
                   strncmp(lbuf, "route-map ", 10) == 0 || strncmp(lbuf, "class-map ", 10) == 0 ||
                   strncmp(lbuf, "policy-map ", 11) == 0) {
            printf("%s%s%s%s", C_BOLD, C_AMBER, lbuf, C_RST);
        } else if (lbuf[0] == '[' && strchr(lbuf, ']') != NULL && (size_t)(strchr(lbuf, ']') - lbuf) <= 10U) {
            char *rb = strchr(lbuf, ']');
            size_t tag_len = (size_t)(rb - lbuf) + 1U;
            if (strncmp(lbuf, "[BLOCKED]", 9) == 0 || strncmp(lbuf, "[DENIED]", 8) == 0) {
                printf("%s%s%.*s%s%s", C_BOLD, C_RED, (int)tag_len, lbuf, C_RST, lbuf + tag_len);
            } else {
                printf("%s%s%.*s%s", C_BOLD, C_BLUE, (int)tag_len, lbuf, C_RST);
                print_colored_tokens(lbuf + tag_len);
            }
        } else {
            char *colon = strchr(lbuf, ':');
            if (colon && colon > lbuf && (size_t)(colon - lbuf) <= 18U &&
                lbuf[0] != '{' && lbuf[0] != ' ' &&
                strncmp(lbuf, "http://", 7) != 0 && strncmp(lbuf, "https://", 8) != 0) {
                size_t klen = (size_t)(colon - lbuf) + 1U;
                printf("%s%s%.*s%s", C_BOLD, C_BLUE, (int)klen, lbuf, C_RST);
                print_colored_tokens(lbuf + klen);
            } else {
                print_colored_tokens(lbuf);
            }
        }

        if (nl) {
            putchar('\n');
            line = nl + 1;
        } else {
            break;
        }
    }
}

static void render_meter_bar(double kb_s, char *out, size_t cap)
{
    int filled = 0;
    if (kb_s > 0.1) filled = 1;
    if (kb_s > 5.0) filled = 2;
    if (kb_s > 25.0) filled = 3;
    if (kb_s > 100.0) filled = 4;
    if (kb_s > 500.0) filled = 5;
    if (kb_s > 2000.0) filled = 6;
    if (kb_s > 10000.0) filled = 7;
    if (kb_s > 50000.0) filled = 8;
    size_t pos = 0U;
    out[0] = '\0';
    for (int i = 0; i < 8; ++i) {
        const char *g = (i < filled) ? "█" : "░";
        if (tul_append_fmt(out, cap, &pos, "%s", g) != 0) {
            break;
        }
    }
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

    int use_color = (getenv("NO_COLOR") == NULL && isatty(STDOUT_FILENO)) ? 1 : 0;
    tul_iface_t prev_if[TUL_MAX_IFACES], curr_if[TUL_MAX_IFACES];
    int prev_n = 0, curr_n = 0;
    (void)tul_get_ifaces(prev_if, TUL_MAX_IFACES, &prev_n);
    tul_snmp_stats_t snmp_prev, snmp_curr;
    memset(&snmp_prev, 0, sizeof(snmp_prev));
    (void)tul_get_snmp_stats(&snmp_prev);
    uint64_t prev_sn_drop = sum_softnet_drops();
    double prev_t = mono_now_s();

    for (;;) {
        double now_t = mono_now_s();
        double dt = now_t - prev_t;
        if (dt < 0.05) dt = 1.0;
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

        if (!use_color) {
            char frame[8192];
            tul_format_watch_frame(prev_if, prev_n, curr_if, curr_n, dt,
                                   est, lst, tw, cw, rtt_target, rtt_ms, rtt_ok,
                                   d_retx, d_sndr, frame, sizeof(frame));
            printf("\033[2J\033[H=== tul-netshell WATCH (%d ms) | +/- interval | r refresh | q quit ===\n\n%s",
                   interval_ms, frame);
        } else {
            printf("\033[2J\033[H");
            printf("%s%s╔══════════════════════════════════════════════════════════════════════════════╗%s\n",
                   C_BOLD, C_CYAN, C_RST);
            printf("%s%s║%s %s%s⚡ TUL-NETSHELL LIVE WATCH%s  %sinterval=%dms%s  %s[+/- speed] [r refresh] [q quit]%s %s%s║%s\n",
                   C_BOLD, C_CYAN, C_RST,
                   C_BOLD, C_RED, C_RST,
                   C_AMBER, interval_ms, C_RST,
                   C_GRAY, C_RST,
                   C_BOLD, C_CYAN, C_RST);
            printf("%s%s╚══════════════════════════════════════════════════════════════════════════════╝%s\n\n",
                   C_BOLD, C_CYAN, C_RST);

            printf("  %sSOCKETS:%s %sESTAB=%d%s  %sLISTEN=%d%s  %sTIME_WAIT=%d%s  %sCLOSE_WAIT=%d%s\n",
                   C_BOLD, C_RST,
                   C_GREEN, est, C_RST,
                   C_CYAN, lst, C_RST,
                   tw > 20 ? C_AMBER : C_GRAY, tw, C_RST,
                   cw > 0 ? C_RED : C_GRAY, cw, C_RST);
            printf("  %sKERNEL: %s %sdTCP_RETRANS=%llu%s  %sdSOFTNET_DROP=%llu%s",
                   C_BOLD, C_RST,
                   d_retx > 0 ? C_AMBER : C_GREEN, (unsigned long long)d_retx, C_RST,
                   d_sndr > 0 ? C_RED : C_GREEN, (unsigned long long)d_sndr, C_RST);
            if (rtt_target && rtt_target[0] != '\0') {
                if (rtt_ok) {
                    const char *rc = (rtt_ms < 40.0) ? C_GREEN : (rtt_ms < 120.0 ? C_AMBER : C_RED);
                    printf("  %sRTT(%s): %s%.2f ms%s", C_BOLD, rtt_target, rc, rtt_ms, C_RST);
                } else {
                    printf("  %sRTT(%s): %sunreachable%s", C_BOLD, rtt_target, C_RED, C_RST);
                }
            }
            printf("\n\n");
            printf("  %s%s%s%-15s %-6s %8s %8s %9s %9s  %-8s %7s %7s%s\n",
                   C_BOLD, C_UL, C_CYAN,
                   "IFACE", "STATE", "RX_PPS", "TX_PPS", "RX_KB/s", "TX_KB/s",
                   "ACTIVITY", "dDROP", "dERR", C_RST);

            for (int i = 0; i < curr_n; ++i) {
                const tul_iface_t *p = NULL;
                for (int j = 0; j < prev_n; ++j) {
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
                double rx_kb = ((double)drb / 1024.0) / dt;
                double tx_kb = ((double)dtb / 1024.0) / dt;
                char bar[48];
                render_meter_bar(rx_kb + tx_kb, bar, sizeof(bar));

                printf("  %s%-15s%s %s%-6s%s %8.1f %8.1f %9.2f %9.2f  %s%s%s %s%7llu%s %s%7llu%s\n",
                       C_WHITE, curr_if[i].name, C_RST,
                       curr_if[i].up ? C_GREEN : C_RED, curr_if[i].up ? "UP" : "DOWN", C_RST,
                       (double)drp / dt, (double)dtp / dt, rx_kb, tx_kb,
                       (rx_kb + tx_kb > 100.0) ? C_AMBER : C_CYAN, bar, C_RST,
                       ddr > 0 ? C_RED : C_GRAY, (unsigned long long)ddr, C_RST,
                       der > 0 ? C_RED : C_GRAY, (unsigned long long)der, C_RST);
            }
        }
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

    int use_color = (getenv("NO_COLOR") == NULL && isatty(STDOUT_FILENO)) ? 1 : 0;
    static const char *user_tabs[7] = {
        "summary", "ifaces", "routes", "sockets", "arp", "upnp", "path 1.1.1.1"
    };
    static const char *user_labels[7] = {
        "1:SUMMARY", "2:IFACES", "3:ROUTES", "4:SOCKETS", "5:ARP", "6:ROUTER", "7:PATH"
    };
    static const char *diag_tabs[4] = {
        "diag-snmp", "diag-netstat", "diag-softnet", "diag-xdp"
    };
    static const char *diag_labels[4] = {
        "1:SNMP", "2:NETSTAT", "3:SOFTNET", "4:XDP/BPF"
    };
    tul_view_t view = TUL_VIEW_USER;
    int cur = 0;
    char out[12288];

    for (;;) {
        int ntabs = (view == TUL_VIEW_DIAGNOSE) ? 4 : 7;
        if (cur >= ntabs) {
            cur = 0;
        }
        const char *cmd = (view == TUL_VIEW_DIAGNOSE) ? diag_tabs[cur] : user_tabs[cur];
        const char *prompt = (view == TUL_VIEW_DIAGNOSE) ? "<tul-diag>" : "<tul>";

        printf("\033[2J\033[H");
        if (use_color) {
            const char *vc = (view == TUL_VIEW_DIAGNOSE) ? C_RED : C_CYAN;
            printf("%s%s╔══════════════════════════════════════════════════════════════════════════════════╗%s\n",
                   C_BOLD, vc, C_RST);
            printf("%s%s║%s %s%s☠ TUL-NETSHELL DASHBOARD%s  %s%s%s  %s[1-%d/Tab] [d diag] [w watch] [s shell] [r] [q]%s %s%s║%s\n",
                   C_BOLD, vc, C_RST,
                   C_BOLD, C_RED, C_RST,
                   C_BOLD, vc, prompt,
                   C_GRAY, ntabs, C_RST,
                   C_BOLD, vc, C_RST);
            printf("%s%s╚══════════════════════════════════════════════════════════════════════════════════╝%s\n",
                   C_BOLD, vc, C_RST);
            printf(" ");
            for (int i = 0; i < ntabs; ++i) {
                const char *lbl = (view == TUL_VIEW_DIAGNOSE) ? diag_labels[i] : user_labels[i];
                if (i == cur) {
                    printf("%s%s%s %s %s ", C_BOLD,
                           (view == TUL_VIEW_DIAGNOSE) ? C_BG_RED : C_BG_CYAN,
                           C_WHITE, lbl, C_RST);
                } else {
                    printf("%s %s %s ", C_GRAY, lbl, C_RST);
                }
            }
            printf("\n%s────────────────────────────────────────────────────────────────────────────────────%s\n\n",
                   C_GRAY, C_RST);
        } else {
            printf("=== %s (%d/%d: %s) | 1-%d/Tab | d diag | w watch | s shell | q quit ===\n\n",
                   prompt, cur + 1, ntabs, cmd, ntabs);
        }

        if (tul_exec_command_view(cmd, &view, out, sizeof(out), 0) == 0) {
            tul_print_colorized(out, use_color);
            printf("\n");
        } else {
            tul_print_colorized(out, use_color);
            printf("\n");
        }
        fflush(stdout);

        int k = tul_term_read_event();
        if (k < 0 || k == 3 || k == 'q' || k == 'Q') {
            break;
        }
        if (k == 's' || k == 'S' || k == ':') {
            tul_term_leave_raw();
            return tul_run_shell(use_color);
        }
        if (k == 'd' || k == 'D') {
            view = (view == TUL_VIEW_DIAGNOSE) ? TUL_VIEW_USER : TUL_VIEW_DIAGNOSE;
            cur = 0;
        } else if (k == 'w' || k == 'W') {
            tul_term_leave_raw();
            (void)tul_run_watch(1000, "1.1.1.1");
            if (tul_term_enter_raw() != 0) {
                break;
            }
        } else if (k == '\t' || k == TUL_KEY_RIGHT) {
            cur = (cur + 1) % ntabs;
        } else if (k == TUL_KEY_LEFT) {
            cur = (cur + ntabs - 1) % ntabs;
        } else if (k >= '1' && k <= ('0' + ntabs)) {
            cur = k - '1';
        }
    }

    tul_term_leave_raw();
    return 0;
}

/* ==================== Interactive Professional Colored Shell ==================== */

#define TUL_HIST_MAX 64
#define TUL_LINE_MAX 384

static const char *const k_shell_cmds[] = {
    "summary", "ifaces", "routes", "sockets", "arp", "path",
    "upnp", "router", "nat", "audit", "scan", "latency", "tcping",
    "dns", "port", "tls", "cidr", "mac", "ja4", "b64",
    "acl-check", "rtbh", "flowspec",
    "cisco", "netconf", "cli-show", "ise", "fmc", "cloud", "support",
    "view", "diagnose", "return",
    "diag-snmp", "diag-netstat", "diag-softnet", "diag-xdp",
    "help", "history", "banner", "skull", "tui", "watch",
    "json", "color", "clear", "exit", "quit", NULL
};

static const char *const k_sub_cisco[] = {
    "interfaces", "interfaces-oper", "routes", "static-routes", "static-route", "hostname", NULL
};
static const char *const k_sub_netconf[] = {
    "capabilities", "get", "get-config", NULL
};
static const char *const k_sub_cloud[] = {
    "dnac-health", "dnac-devices", "dnac-site-health", "dnac-client-health", "dnac-issues",
    "meraki-orgs", "meraki-networks", "meraki-org-devices", "meraki-org-statuses",
    "meraki-net-devices", "meraki-net-clients", NULL
};
static const char *const k_sub_ise[] = {
    "deployment-nodes", "active-count", "session-by-mac", "session-by-ip", "session-by-user", NULL
};
static const char *const k_sub_fmc[] = {
    "server-version", "domains", "devices", "access-policies", "access-rules",
    "network-objects", "intrusion-policies", "health-alerts", NULL
};
static const char *const k_sub_support[] = {
    "psirt-iosxe", "psirt-nxos", "psirt-cve", "eox-pid", "eox-sn", "bug-id", "bug-iosxe", NULL
};
static const char *const k_sub_toggle[] = { "on", "off", NULL };

static const char *const *subcmds_for(const char *cmd)
{
    if (strcmp(cmd, "cisco") == 0) return k_sub_cisco;
    if (strcmp(cmd, "netconf") == 0) return k_sub_netconf;
    if (strcmp(cmd, "cloud") == 0) return k_sub_cloud;
    if (strcmp(cmd, "ise") == 0) return k_sub_ise;
    if (strcmp(cmd, "fmc") == 0) return k_sub_fmc;
    if (strcmp(cmd, "support") == 0) return k_sub_support;
    if (strcmp(cmd, "json") == 0 || strcmp(cmd, "color") == 0) return k_sub_toggle;
    return NULL;
}

static void shell_get_context(char *user, size_t ucap, char *host, size_t hcap,
                              char *iface, size_t icap, char *gw, size_t gcap)
{
    snprintf(user, ucap, "%s", getenv("USER") ? getenv("USER") : "ops");
    if (gethostname(host, hcap) != 0) {
        snprintf(host, hcap, "linux");
    }
    host[hcap - 1U] = '\0';
    snprintf(iface, icap, "lo");
    snprintf(gw, gcap, "none");

    tul_route_t rt[TUL_MAX_ROUTES];
    int rn = 0;
    if (tul_get_routes(rt, TUL_MAX_ROUTES, &rn) == 0) {
        for (int i = 0; i < rn; ++i) {
            if (rt[i].is_default) {
                snprintf(iface, icap, "%s", rt[i].iface);
                snprintf(gw, gcap, "%s", rt[i].gateway);
                break;
            }
        }
    }
}

static void shell_print_startup(int use_color, const char *user, const char *host,
                                const char *iface, const char *gw)
{
    tul_print_skull_banner(use_color, "TUL-NETSHELL v2 // PURE C99 READ-ONLY NETWORK OPS SHELL");
    if (use_color) {
        printf("  %s┌─────────────────────────────────────────────────────────────────────────┐%s\n", C_CYAN, C_RST);
        printf("  %s│%s %sNODE:%s  %s%s@%s%s   %sIFACE:%s %s%s%s   %sGW:%s %s%s%s\n",
               C_CYAN, C_RST,
               C_BOLD, C_RST, C_WHITE, user, host, C_RST,
               C_BOLD, C_RST, C_GREEN, iface, C_RST,
               C_BOLD, C_RST, C_AMBER, gw, C_RST);
        printf("  %s│%s %sGUARD:%s %sREAD-ONLY ENFORCED%s %s|%s %sZERO SHELL EXEC%s %s|%s %sFIPS SHA-256 RECEIPTS%s\n",
               C_CYAN, C_RST,
               C_BOLD, C_RST, C_GREEN, C_RST, C_GRAY, C_RST,
               C_CYAN, C_RST, C_GRAY, C_RST, C_MAGENTA, C_RST);
        printf("  %s│%s %sKEYS:%s  %sTab%s complete · %s↑/↓%s history · %s?%s help · %stui%s · %swatch%s · %supnp%s · %srtbh%s\n",
               C_CYAN, C_RST,
               C_BOLD, C_RST,
               C_AMBER, C_RST, C_AMBER, C_RST, C_AMBER, C_RST,
               C_CYAN, C_RST, C_CYAN, C_RST, C_CYAN, C_RST, C_RED, C_RST);
        printf("  %s└─────────────────────────────────────────────────────────────────────────┘%s\n\n", C_CYAN, C_RST);
    } else {
        printf("  NODE: %s@%s | IFACE: %s | GW: %s | READ-ONLY ENFORCED\n"
               "  Type 'help' for commands, 'tui' for dashboard, 'watch' for live telemetry, 'exit' to quit.\n\n",
               user, host, iface, gw);
    }
}

static void shell_print_prompt_header(int use_color, const char *user, const char *host,
                                      const char *iface, const char *gw,
                                      tul_view_t view, int json_mode, int last_ok)
{
    if (!use_color) {
        printf("%s%s ", (view == TUL_VIEW_DIAGNOSE) ? "<tul-diag>" : "<tul>",
               json_mode ? "[json]" : "");
        return;
    }
    const char *vc = (view == TUL_VIEW_DIAGNOSE) ? C_RED : C_CYAN;
    printf("%s┌─[%s%s%s@%s%s%s]─[%s%s%s · gw:%s%s%s]%s",
           vc, C_RST, C_WHITE, user, host, C_RST, vc,
           C_GREEN, iface, C_GRAY, C_AMBER, gw, vc, C_RST);
    if (view == TUL_VIEW_DIAGNOSE) {
        printf("%s─[%s%sDIAGNOSE%s%s]%s", vc, C_BOLD, C_RED, C_RST, vc, C_RST);
    }
    if (json_mode) {
        printf("%s─[%s%sJSON%s%s]%s", vc, C_BOLD, C_MAGENTA, C_RST, vc, C_RST);
    }
    printf("%s─[%s%s%s%s]%s\n",
           vc, C_BOLD, last_ok ? C_GREEN : C_RED, last_ok ? "✔" : "✘", vc, C_RST);
}

static void shell_redraw_input(int use_color, tul_view_t view, const char *line, size_t len, size_t cur)
{
    const char *tag = (view == TUL_VIEW_DIAGNOSE) ? "<tul-diag>" : "<tul>";
    if (use_color) {
        const char *vc = (view == TUL_VIEW_DIAGNOSE) ? C_RED : C_CYAN;
        printf("\r\033[2K%s└─%s%s%s %s▸%s %.*s",
               vc, C_BOLD, tag, C_RST, C_AMBER, C_RST, (int)len, line);
    } else {
        printf("\r\033[2K%s> %.*s", tag, (int)len, line);
    }
    if (cur < len) {
        printf("\033[%zuD", len - cur);
    }
    fflush(stdout);
}

static int shell_autocomplete(char *line, size_t *len, size_t *cur, size_t cap, int use_color)
{
    line[*len] = '\0';
    char *sp = strchr(line, ' ');
    const char *const *pool = k_shell_cmds;
    size_t tok_start = 0U;

    if (sp) {
        size_t first_len = (size_t)(sp - line);
        char first[64];
        if (first_len >= sizeof(first)) {
            return 0;
        }
        memcpy(first, line, first_len);
        first[first_len] = '\0';
        pool = subcmds_for(first);
        if (!pool) {
            return 0;
        }
        char *arg = sp + 1;
        while (*arg == ' ') arg++;
        if (strchr(arg, ' ') != NULL) {
            return 0;
        }
        tok_start = (size_t)(arg - line);
    }

    const char *pfx = line + tok_start;
    size_t plen = *len - tok_start;
    const char *matches[64];
    int mcnt = 0;
    for (int i = 0; pool[i] != NULL && mcnt < 64; ++i) {
        if (strncmp(pool[i], pfx, plen) == 0) {
            matches[mcnt++] = pool[i];
        }
    }
    if (mcnt == 0) {
        return 0;
    }
    if (mcnt == 1) {
        const char *m = matches[0];
        size_t mlen = strlen(m);
        if (tok_start + mlen + 2U < cap) {
            memcpy(line + tok_start, m, mlen);
            line[tok_start + mlen] = ' ';
            *len = tok_start + mlen + 1U;
            line[*len] = '\0';
            *cur = *len;
        }
        return 0;
    }

    /* Extend to longest common prefix */
    size_t lcp = strlen(matches[0]);
    for (int i = 1; i < mcnt; ++i) {
        size_t j = 0;
        while (j < lcp && matches[0][j] == matches[i][j]) {
            j++;
        }
        lcp = j;
    }
    if (lcp > plen && tok_start + lcp + 1U < cap) {
        memcpy(line + tok_start, matches[0], lcp);
        *len = tok_start + lcp;
        line[*len] = '\0';
        *cur = *len;
        return 0;
    }

    /* Print candidate list */
    printf("\n");
    for (int i = 0; i < mcnt; ++i) {
        if (use_color) {
            printf("  %s%s%s", C_CYAN, matches[i], C_RST);
        } else {
            printf("  %s", matches[i]);
        }
        if ((i + 1) % 6 == 0 || i + 1 == mcnt) {
            printf("\n");
        }
    }
    return 1; /* caller should reprint prompt header */
}

int tul_run_shell(int use_color)
{
    char user[64], host[64], iface[64], gw[64];
    shell_get_context(user, sizeof(user), host, sizeof(host),
                      iface, sizeof(iface), gw, sizeof(gw));

    tul_view_t view = TUL_VIEW_USER;
    int json_mode = 0;
    char out[16384];

    /* Non-TTY piped execution mode */
    if (!isatty(STDIN_FILENO)) {
        char line[TUL_LINE_MAX];
        int any = 0;
        while (fgets(line, sizeof(line), stdin) != NULL) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) {
                line[--l] = '\0';
            }
            if (l == 0) continue;
            any = 1;
            if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) break;
            (void)tul_exec_command_view(line, &view, out, sizeof(out), json_mode);
            printf("%s\n", out);
        }
        if (!any && tul_get_summary(out, sizeof(out), 0) == 0) {
            printf("%s\n", out);
        }
        return 0;
    }

    char hist[TUL_HIST_MAX][TUL_LINE_MAX];
    int hist_cnt = 0;
    int last_ok = 1;

    shell_print_startup(use_color, user, host, iface, gw);

    for (;;) {
        shell_get_context(user, sizeof(user), host, sizeof(host),
                          iface, sizeof(iface), gw, sizeof(gw));
        shell_print_prompt_header(use_color, user, host, iface, gw, view, json_mode, last_ok);

        char line[TUL_LINE_MAX];
        line[0] = '\0';
        size_t len = 0U, cur = 0U;
        int hist_pos = hist_cnt;
        int eof = 0;

        if (tul_term_enter_raw() != 0) {
            break;
        }
        shell_redraw_input(use_color, view, line, len, cur);

        for (;;) {
            int ev = tul_term_read_event();
            if (ev < 0) {
                eof = 1;
                break;
            }
            if (ev == '\r' || ev == '\n') {
                printf("\n");
                break;
            }
            if (ev == 3) { /* Ctrl+C */
                printf("^C\n");
                len = 0U;
                cur = 0U;
                line[0] = '\0';
                last_ok = 0;
                break;
            }
            if (ev == 4) { /* Ctrl+D */
                if (len == 0U) {
                    printf("\n");
                    eof = 1;
                    break;
                }
                if (cur < len) {
                    memmove(line + cur, line + cur + 1U, len - cur);
                    len--;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == 12) { /* Ctrl+L */
                printf("\033[2J\033[H");
                shell_print_prompt_header(use_color, user, host, iface, gw, view, json_mode, last_ok);
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == 1 || ev == TUL_KEY_HOME) { /* Ctrl+A / Home */
                cur = 0U;
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == 5 || ev == TUL_KEY_END) { /* Ctrl+E / End */
                cur = len;
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == 21) { /* Ctrl+U */
                len = 0U;
                cur = 0U;
                line[0] = '\0';
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == 11) { /* Ctrl+K */
                len = cur;
                line[len] = '\0';
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == 127 || ev == 8) { /* Backspace */
                if (cur > 0U) {
                    memmove(line + cur - 1U, line + cur, len - cur + 1U);
                    cur--;
                    len--;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == TUL_KEY_DELETE) {
                if (cur < len) {
                    memmove(line + cur, line + cur + 1U, len - cur);
                    len--;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == TUL_KEY_LEFT) {
                if (cur > 0U) {
                    cur--;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == TUL_KEY_RIGHT) {
                if (cur < len) {
                    cur++;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == TUL_KEY_UP) {
                if (hist_cnt > 0 && hist_pos > 0) {
                    hist_pos--;
                    snprintf(line, sizeof(line), "%s", hist[hist_pos]);
                    len = strlen(line);
                    cur = len;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == TUL_KEY_DOWN) {
                if (hist_pos < hist_cnt) {
                    hist_pos++;
                    if (hist_pos == hist_cnt) {
                        line[0] = '\0';
                        len = 0U;
                    } else {
                        snprintf(line, sizeof(line), "%s", hist[hist_pos]);
                        len = strlen(line);
                    }
                    cur = len;
                    shell_redraw_input(use_color, view, line, len, cur);
                }
                continue;
            }
            if (ev == '\t') {
                if (shell_autocomplete(line, &len, &cur, sizeof(line), use_color)) {
                    shell_print_prompt_header(use_color, user, host, iface, gw, view, json_mode, last_ok);
                }
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev == '?' && len == 0U) {
                printf("?\n");
                (void)format_help_text(NULL, out, sizeof(out), 0);
                tul_print_colorized(out, use_color);
                printf("\n\n");
                shell_print_prompt_header(use_color, user, host, iface, gw, view, json_mode, last_ok);
                shell_redraw_input(use_color, view, line, len, cur);
                continue;
            }
            if (ev >= 0x20 && ev < 0x7F && len + 1U < sizeof(line)) {
                memmove(line + cur + 1U, line + cur, len - cur + 1U);
                line[cur] = (char)ev;
                cur++;
                len++;
                shell_redraw_input(use_color, view, line, len, cur);
            }
        }

        tul_term_leave_raw();
        if (eof) {
            break;
        }

        /* Trim leading/trailing whitespace */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t plen = strlen(p);
        while (plen > 0 && (p[plen - 1] == ' ' || p[plen - 1] == '\t')) {
            p[--plen] = '\0';
        }
        if (plen == 0) {
            continue;
        }

        /* Record in history */
        if (hist_cnt == 0 || strcmp(hist[hist_cnt - 1], p) != 0) {
            if (hist_cnt < TUL_HIST_MAX) {
                snprintf(hist[hist_cnt++], TUL_LINE_MAX, "%s", p);
            } else {
                memmove(hist[0], hist[1], (TUL_HIST_MAX - 1) * TUL_LINE_MAX);
                snprintf(hist[TUL_HIST_MAX - 1], TUL_LINE_MAX, "%s", p);
            }
        }

        /* Shell built-ins */
        if (strcmp(p, "exit") == 0 || strcmp(p, "quit") == 0) {
            break;
        }
        if (strcmp(p, "clear") == 0) {
            printf("\033[2J\033[H");
            last_ok = 1;
            continue;
        }
        if (strcmp(p, "banner") == 0 || strcmp(p, "skull") == 0) {
            shell_print_startup(use_color, user, host, iface, gw);
            last_ok = 1;
            continue;
        }
        if (strcmp(p, "history") == 0) {
            for (int i = 0; i < hist_cnt; ++i) {
                if (use_color) {
                    printf("  %s%3d%s  %s%s%s\n", C_GRAY, i + 1, C_RST, C_WHITE, hist[i], C_RST);
                } else {
                    printf("  %3d  %s\n", i + 1, hist[i]);
                }
            }
            printf("\n");
            last_ok = 1;
            continue;
        }
        if (strncmp(p, "json", 4) == 0 && (p[4] == '\0' || p[4] == ' ')) {
            if (strstr(p, "on")) json_mode = 1;
            else if (strstr(p, "off")) json_mode = 0;
            else json_mode = !json_mode;
            printf("%sJSON output: %s%s\n\n",
                   use_color ? C_MAGENTA : "", json_mode ? "ON" : "OFF", use_color ? C_RST : "");
            last_ok = 1;
            continue;
        }
        if (strncmp(p, "color", 5) == 0 && (p[5] == '\0' || p[5] == ' ')) {
            if (strstr(p, "on")) use_color = 1;
            else if (strstr(p, "off")) use_color = 0;
            else use_color = !use_color;
            printf("ANSI color: %s\n\n", use_color ? "ON" : "OFF");
            last_ok = 1;
            continue;
        }
        if (strcmp(p, "tui") == 0 || strcmp(p, "dashboard") == 0) {
            return tul_run_tui();
        }
        if (strncmp(p, "watch", 5) == 0 && (p[5] == '\0' || p[5] == ' ')) {
            int wms = 1000;
            const char *wtgt = "1.1.1.1";
            char wbuf[TUL_LINE_MAX];
            snprintf(wbuf, sizeof(wbuf), "%s", p);
            char *sv = NULL;
            (void)strtok_r(wbuf, " \t", &sv);
            char *a1 = strtok_r(NULL, " \t", &sv);
            char *a2 = strtok_r(NULL, " \t", &sv);
            if (a1) {
                if (isdigit((unsigned char)a1[0]) && strchr(a1, '.') == NULL) {
                    wms = atoi(a1);
                    if (a2) wtgt = a2;
                } else {
                    wtgt = a1;
                }
            }
            (void)tul_run_watch(wms, wtgt);
            printf("\033[2J\033[H");
            last_ok = 1;
            continue;
        }

        /* Execute real tul-netshell command */
        int rc = tul_exec_command_view(p, &view, out, sizeof(out), json_mode);
        last_ok = (rc == 0) ? 1 : 0;

        if (!json_mode && rc == 0 &&
            (strncmp(p, "rtbh ", 5) == 0 || strncmp(p, "flowspec ", 9) == 0)) {
            tul_print_skull_banner(use_color, "READ-ONLY MITIGATION PREVIEW (NO DEVICE PUSH)");
        }
        if (json_mode) {
            printf("%s\n\n", out);
        } else {
            tul_print_colorized(out, use_color);
            printf("\n\n");
        }
    }

    if (use_color) {
        printf("%sSession closed.%s\n", C_GRAY, C_RST);
    }
    return 0;
}


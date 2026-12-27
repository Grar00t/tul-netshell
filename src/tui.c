#include "tui.h"
#include "cisco_restconf.h"
#include "net_probe.h"
#include "os_bridge.h"
#include "term_raw.h"
#include "tul_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Classic c99.php high-contrast dark terminal ANSI palette */
#define C_RESET    "\033[0m"
#define C_BG_DARK  "\033[48;5;233m"
#define C_BG_BAR   "\033[48;5;235m"
#define C_BG_RED   "\033[48;5;124m"
#define C_BG_HDR   "\033[48;5;237m"
#define C_FG_GREEN "\033[1;38;5;46m"
#define C_FG_LIME  "\033[38;5;82m"
#define C_FG_RED   "\033[1;38;5;196m"
#define C_FG_AMBER "\033[38;5;214m"
#define C_FG_CYAN  "\033[38;5;45m"
#define C_FG_GRAY  "\033[38;5;244m"
#define C_FG_WHITE "\033[1;97m"
#define C_FG_TEXT  "\033[38;5;252m"

enum tul_tab {
    TAB_IFACES = 0,
    TAB_SOCKETS,
    TAB_ROUTES,
    TAB_ARP,
    TAB_NAT,
    TAB_CISCO,
    TAB_UTIL,
    TAB_OUTPUT,
    TAB_COUNT
};

static const char *const k_tab_names[TAB_COUNT] = {
    "1:IFACES", "2:SOCKETS", "3:ROUTES", "4:ARP",
    "5:UPNP/NAT", "6:CISCO", "7:TUL-UTIL", "8:OUTPUT"
};

#define MAX_LINES 256
#define LINE_CAP  256
#define HIST_MAX  32

typedef struct {
    tul_telemetry_t telem;
    tul_iface_t     ifaces[TUL_MAX_IFACES];
    size_t          iface_count;
    tul_socket_t    sockets[TUL_MAX_SOCKETS];
    size_t          socket_count;
    tul_route_t     routes[TUL_MAX_ROUTES];
    size_t          route_count;
    tul_arp_t       arps[TUL_MAX_ARP];
    size_t          arp_count;
    tul_nat_report_t nat;
    int             nat_loaded;
    tul_cisco_cfg_t cisco_cfg;
    int             cisco_configured;

    int             active_tab;
    int             scroll;
    char            status_msg[160];
    char            receipt_sha[65];

    char            out_lines[MAX_LINES][LINE_CAP];
    size_t          out_count;

    char            input[256];
    size_t          input_len;
    char            history[HIST_MAX][256];
    int             hist_count;
    int             hist_pos;
} tui_state_t;

static int has_shell_metachars(const char *s)
{
    for (const char *p = s; *p; ++p) {
        if (*p == ';' || *p == '|' || *p == '&' || *p == '`' || *p == '$' ||
            *p == '>' || *p == '<' || *p == '\n' || *p == '\r') {
            return 1;
        }
    }
    return 0;
}

static size_t split_tokens(const char *cmdline, char tokens[6][128])
{
    size_t n = 0U;
    const char *p = cmdline;
    while (*p && n < 6U) {
        while (*p && isspace((unsigned char)*p)) ++p;
        if (!*p) break;
        size_t len = 0U;
        while (*p && !isspace((unsigned char)*p) && len + 1U < 128U) {
            tokens[n][len++] = *p++;
        }
        tokens[n][len] = '\0';
        ++n;
    }
    return n;
}

static void fmt_bytes(uint64_t b, char out[24])
{
    if (b >= 1073741824ULL) snprintf(out, 24U, "%.1f GiB", (double)b / 1073741824.0);
    else if (b >= 1048576ULL) snprintf(out, 24U, "%.1f MiB", (double)b / 1048576.0);
    else if (b >= 1024ULL) snprintf(out, 24U, "%.1f KiB", (double)b / 1024.0);
    else snprintf(out, 24U, "%llu B", (unsigned long long)b);
}

int tul_exec_command(const char *cmdline, int json_mode, char *out, size_t out_cap)
{
    if (!cmdline || !out || out_cap < 64U) return -1;
    out[0] = '\0';
    if (has_shell_metachars(cmdline)) {
        snprintf(out, out_cap, "[BLOCKED] shell metacharacters are forbidden in read-only mode");
        return -1;
    }

    char tok[6][128];
    size_t nt = split_tokens(cmdline, tok);
    if (nt == 0U) return 0;

    const char *cmd = tok[0];
    if (cmd[0] == '/') ++cmd;

    if (strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0 || strcmp(cmd, "q") == 0) {
        snprintf(out, out_cap, "bye");
        return 1;
    }

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        snprintf(out, out_cap,
            "Read-only TUL-NETSHELL commands:\n"
            "  summary | ifaces | sockets | routes | arp\n"
            "  nat [host] [ext]          - SSDP/UPnP IGD + double-NAT probe (add 'ext' for egress IP)\n"
            "  dns <hostname>            - Live DNS A lookup + latency\n"
            "  port <host> <port>        - TCP connect probe + latency\n"
            "  cidr <ip/prefix>          - Subnet, netmask, Cisco wildcard, host range\n"
            "  mac <addr>                - Validate IEEE/Cisco MAC address\n"
            "  ja4 <fingerprint>         - Parse & validate JA4 TLS fingerprint\n"
            "  b64 <text>                - Base64 encode\n"
            "  rtbh <ip/prefix> [comm]   - Generate RFC 5635 Cisco IOS-XE S-RTBH preview\n"
            "  flowspec <cidr> [p] [prt] - Generate RFC 8955 Cisco BGP FlowSpec preview\n"
            "  cisco <interfaces|routes|hostname> - Read-only IOS-XE RESTCONF query\n"
            "  quit                      - Exit shell");
        return 0;
    }

    if (strcmp(cmd, "summary") == 0 || strcmp(cmd, "ifaces") == 0 ||
        strcmp(cmd, "interfaces") == 0 || strcmp(cmd, "routes") == 0 ||
        strcmp(cmd, "sockets") == 0 || strcmp(cmd, "arp") == 0) {
        const char *id = (strcmp(cmd, "ifaces") == 0) ? "interfaces" : cmd;
        if (json_mode) {
            return tul_os_exec_readonly(id, out, out_cap);
        }
        /* Pretty human-readable table for CLI/OUTPUT pane */
        if (strcmp(id, "summary") == 0) {
            tul_telemetry_t t;
            tul_os_get_telemetry(&t);
            snprintf(out, out_cap,
                "Host: %s\nOS: %s\nUser: %s (uid=%u)\nPrimary NIC: %s (%s)\nDefault GW: %s",
                t.hostname, t.os_name, t.user, t.uid, t.primary_iface, t.local_ip, t.default_gw);
            return 0;
        }
        if (strcmp(id, "interfaces") == 0) {
            tul_iface_t arr[TUL_MAX_IFACES];
            size_t n = tul_os_list_ifaces(arr, TUL_MAX_IFACES);
            size_t pos = (size_t)snprintf(out, out_cap, "%-16s %-18s %-6s %-12s %-12s\n",
                                          "IFACE", "IPV4/CIDR", "STATE", "RX", "TX");
            for (size_t i = 0U; i < n && pos + 80U < out_cap; ++i) {
                char rx[24], tx[24], ipm[24];
                fmt_bytes(arr[i].rx_bytes, rx);
                fmt_bytes(arr[i].tx_bytes, tx);
                if (strcmp(arr[i].ipv4, "-") != 0)
                    snprintf(ipm, sizeof(ipm), "%s/%d", arr[i].ipv4, arr[i].prefix);
                else
                    snprintf(ipm, sizeof(ipm), "-");
                pos += (size_t)snprintf(out + pos, out_cap - pos, "%-16s %-18s %-6s %-12s %-12s\n",
                                        arr[i].name, ipm, arr[i].is_up ? "UP" : "DOWN", rx, tx);
            }
            return 0;
        }
        if (strcmp(id, "routes") == 0) {
            tul_route_t arr[TUL_MAX_ROUTES];
            size_t n = tul_os_list_routes(arr, TUL_MAX_ROUTES);
            size_t pos = (size_t)snprintf(out, out_cap, "%-16s %-16s %-16s %-16s %-6s\n",
                                          "IFACE", "DEST", "GATEWAY", "MASK", "METRIC");
            for (size_t i = 0U; i < n && pos + 80U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos, "%-16s %-16s %-16s %-16s %-6d%s\n",
                                        arr[i].iface, arr[i].dest, arr[i].gateway, arr[i].mask,
                                        arr[i].metric, arr[i].is_default ? " [DEFAULT]" : "");
            }
            return 0;
        }
        if (strcmp(id, "sockets") == 0) {
            tul_socket_t arr[TUL_MAX_SOCKETS];
            size_t n = tul_os_list_sockets(arr, TUL_MAX_SOCKETS);
            size_t pos = (size_t)snprintf(out, out_cap, "%-5s %-22s %-22s %-12s\n",
                                          "PROTO", "LOCAL", "REMOTE", "STATE");
            for (size_t i = 0U; i < n && pos + 80U < out_cap; ++i) {
                char l[24], r[24];
                snprintf(l, sizeof(l), "%s:%u", arr[i].local_ip, (unsigned)arr[i].local_port);
                snprintf(r, sizeof(r), "%s:%u", arr[i].remote_ip, (unsigned)arr[i].remote_port);
                pos += (size_t)snprintf(out + pos, out_cap - pos, "%-5s %-22s %-22s %-12s\n",
                                        arr[i].proto, l, r, arr[i].state);
            }
            return 0;
        }
        if (strcmp(id, "arp") == 0) {
            tul_arp_t arr[TUL_MAX_ARP];
            size_t n = tul_os_list_arp(arr, TUL_MAX_ARP);
            size_t pos = (size_t)snprintf(out, out_cap, "%-16s %-20s %-16s\n", "IP", "MAC", "IFACE");
            for (size_t i = 0U; i < n && pos + 64U < out_cap; ++i) {
                pos += (size_t)snprintf(out + pos, out_cap - pos, "%-16s %-20s %-16s\n",
                                        arr[i].ip, arr[i].mac, arr[i].iface);
            }
            return 0;
        }
    }

    if (strcmp(cmd, "nat") == 0 || strcmp(cmd, "wan") == 0) {
        const char *host = NULL;
        int ext = 0;
        for (size_t i = 1U; i < nt; ++i) {
            if (strcmp(tok[i], "ext") == 0 || strcmp(tok[i], "--ext") == 0) ext = 1;
            else if (tul_validate_ipv4(tok[i])) host = tok[i];
        }
        if (json_mode) {
            return tul_net_probe_wan_opts(host, ext, out, out_cap);
        }
        tul_nat_report_t r;
        if (tul_net_probe_nat(host, ext, &r) != 0) return -1;
        snprintf(out, out_cap,
            "Gateway:       %s\n"
            "UPnP Found:    %s\n"
            "Location:      %s\n"
            "Control URL:   %s\n"
            "Service URN:   %s\n"
            "UPnP WAN IP:   %s\n"
            "UPnP Status:   %s (uptime=%lus)\n"
            "Egress IP:     %s\n"
            "NAT Verdict:   %s",
            r.gateway, r.upnp_found ? "YES" : "NO",
            r.upnp_location[0] ? r.upnp_location : "-",
            r.upnp_control[0] ? r.upnp_control : "-",
            r.upnp_urn[0] ? r.upnp_urn : "-",
            r.upnp_wan_ip[0] ? r.upnp_wan_ip : "(empty)",
            r.upnp_conn_status[0] ? r.upnp_conn_status : "-", r.upnp_uptime,
            r.egress_found ? r.egress_ip : "(not queried; run: nat ext)",
            r.nat_verdict);
        return 0;
    }

    if (strcmp(cmd, "dns") == 0 && nt >= 2U) {
        tul_dns_result_t r;
        (void)tul_net_probe_dns(tok[1], &r);
        if (json_mode) {
            snprintf(out, out_cap, "{\"host\":\"%s\",\"ok\":%s,\"ip\":\"%s\",\"latency_ms\":%.2f}",
                     r.host, r.ok ? "true" : "false", r.resolved_ip, r.latency_ms);
        } else {
            snprintf(out, out_cap, "DNS %s -> %s (%s, %.2f ms)",
                     r.host, r.resolved_ip, r.ok ? "OK" : "FAIL", r.latency_ms);
        }
        return r.ok ? 0 : -1;
    }

    if (strcmp(cmd, "port") == 0 && nt >= 3U) {
        int port = atoi(tok[2]);
        tul_port_result_t r;
        if (tul_net_probe_tcp_port(tok[1], port, 1500, &r) != 0) {
            snprintf(out, out_cap, "TCP probe failed for %s:%d", tok[1], port);
            return -1;
        }
        if (json_mode) {
            snprintf(out, out_cap, "{\"host\":\"%s\",\"port\":%d,\"open\":%s,\"latency_ms\":%.2f}",
                     r.host, r.port, r.open ? "true" : "false", r.latency_ms);
        } else {
            snprintf(out, out_cap, "TCP %s:%d -> %s (%.2f ms)",
                     r.host, r.port, r.open ? "OPEN" : "CLOSED/FILTERED", r.latency_ms);
        }
        return 0;
    }

    if (strcmp(cmd, "cidr") == 0 && nt >= 2U) {
        tul_cidr_info_t c;
        if (!tul_parse_cidr(tok[1], &c)) {
            snprintf(out, out_cap, "Invalid CIDR: %s (example: 192.168.0.139/24)", tok[1]);
            return -1;
        }
        char ns[16], ms[16], ws[16], bs[16], fs[16], ls[16];
        tul_format_ipv4(c.network, ns); tul_format_ipv4(c.mask, ms);
        tul_format_ipv4(c.wildcard, ws); tul_format_ipv4(c.broadcast, bs);
        tul_format_ipv4(c.first_host, fs); tul_format_ipv4(c.last_host, ls);
        if (json_mode) {
            snprintf(out, out_cap,
                "{\"cidr\":\"%s\",\"network\":\"%s\",\"mask\":\"%s\",\"wildcard\":\"%s\","
                "\"broadcast\":\"%s\",\"first\":\"%s\",\"last\":\"%s\",\"hosts\":%llu,\"scope\":\"%s\"}",
                tok[1], ns, ms, ws, bs, fs, ls,
                (unsigned long long)c.usable_hosts, tul_ipv4_scope(c.network));
        } else {
            snprintf(out, out_cap,
                "CIDR:          %s\n"
                "Network:       %s/%d\n"
                "Subnet Mask:   %s\n"
                "Cisco Wildcard:%s\n"
                "Broadcast:     %s\n"
                "Usable Range:  %s - %s (%llu hosts)\n"
                "Scope:         %s",
                tok[1], ns, c.prefix, ms, ws, bs, fs, ls,
                (unsigned long long)c.usable_hosts, tul_ipv4_scope(c.network));
        }
        return 0;
    }

    if (strcmp(cmd, "mac") == 0 && nt >= 2U) {
        int ok = tul_validate_mac(tok[1]);
        snprintf(out, out_cap, ok ? "MAC %s -> VALID" : "MAC %s -> INVALID", tok[1]);
        return ok ? 0 : -1;
    }

    if (strcmp(cmd, "ja4") == 0 && nt >= 2U) {
        tul_ja4_info_t j;
        if (!tul_parse_ja4(tok[1], &j)) {
            snprintf(out, out_cap, "Invalid JA4 fingerprint: %s", tok[1]);
            return -1;
        }
        snprintf(out, out_cap,
            "JA4:        %s [VALID]\n"
            "Transport:  %s\n"
            "Version:    %s\n"
            "SNI Mode:   %s\n"
            "Ciphers:    %d | Extensions: %d | ALPN: %s\n"
            "Hash B:     %s\n"
            "Hash C:     %s",
            tok[1], (j.proto == 't') ? "TCP" : (j.proto == 'q') ? "QUIC" : "DTLS",
            j.tls_ver, (j.sni_mode == 'd') ? "Domain (d)" : "IP (i)",
            j.cipher_count, j.ext_count, j.alpn, j.hash_b, j.hash_c);
        return 0;
    }

    if (strcmp(cmd, "b64") == 0 && nt >= 2U) {
        char b64[256];
        tul_base64_encode((const uint8_t *)tok[1], strlen(tok[1]), b64, sizeof(b64));
        snprintf(out, out_cap, "Base64: %s", b64);
        return 0;
    }

    if (strcmp(cmd, "rtbh") == 0 && nt >= 2U) {
        const char *comm = (nt >= 3U) ? tok[2] : "65535:666";
        if (tul_gen_rtbh_ios(tok[1], comm, out, out_cap) != 0) {
            snprintf(out, out_cap, "Invalid RTBH arguments (usage: rtbh <ip/prefix> [asn:val])");
            return -1;
        }
        return 0;
    }

    if (strcmp(cmd, "flowspec") == 0 && nt >= 2U) {
        const char *pr = (nt >= 3U) ? tok[2] : "udp";
        int prt = (nt >= 4U) ? atoi(tok[3]) : 0;
        if (tul_gen_flowspec_ios(tok[1], pr, prt, out, out_cap) != 0) {
            snprintf(out, out_cap, "Invalid FlowSpec args (usage: flowspec <cidr> [udp|tcp|any] [port])");
            return -1;
        }
        return 0;
    }

    if (strcmp(cmd, "cisco") == 0 && nt >= 2U) {
        tul_cisco_cfg_t cfg;
        (void)tul_cisco_cfg_from_env(&cfg);
        long code = 0L;
        if (strcmp(tok[1], "static-route") == 0 && nt >= 3U) {
            const char *mask_opt = (nt >= 4U) ? tok[3] : NULL;
            return tul_cisco_query_static_route(&cfg, tok[2], mask_opt, out, out_cap, &code);
        }
        return tul_cisco_query(&cfg, tok[1], out, out_cap, &code);
    }

    snprintf(out, out_cap, "[BLOCKED/UNKNOWN] '%s' is not in the read-only allowlist (type 'help')", cmd);
    return -1;
}

/* ---- Direct-terminal c99.php-style 4-zone TUI ---- */

static void set_output_text(tui_state_t *st, const char *text)
{
    st->out_count = 0U;
    if (!text) return;
    const char *p = text;
    while (*p && st->out_count < MAX_LINES) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len >= LINE_CAP) len = LINE_CAP - 1U;
        memcpy(st->out_lines[st->out_count], p, len);
        st->out_lines[st->out_count][len] = '\0';
        ++st->out_count;
        p = nl ? nl + 1 : p + len;
    }
    tul_sha256_hex((const uint8_t *)text, strlen(text), st->receipt_sha);
}

static void refresh_local_data(tui_state_t *st)
{
    tul_os_get_telemetry(&st->telem);
    st->iface_count = tul_os_list_ifaces(st->ifaces, TUL_MAX_IFACES);
    st->socket_count = tul_os_list_sockets(st->sockets, TUL_MAX_SOCKETS);
    st->route_count = tul_os_list_routes(st->routes, TUL_MAX_ROUTES);
    st->arp_count = tul_os_list_arp(st->arps, TUL_MAX_ARP);
    st->cisco_configured = tul_cisco_cfg_from_env(&st->cisco_cfg);
    char sum[512];
    if (tul_os_exec_readonly("summary", sum, sizeof(sum)) == 0) {
        tul_sha256_hex((const uint8_t *)sum, strlen(sum), st->receipt_sha);
    }
}

static void print_rule(int cols)
{
    fputs(C_BG_DARK C_FG_GRAY, stdout);
    for (int i = 0; i < cols; ++i) fputc('-', stdout);
    fputs(C_RESET "\n", stdout);
}

static void render_tui(const tui_state_t *st)
{
    int rows = 24, cols = 100;
    tul_term_get_size(&rows, &cols);
    if (cols < 60) cols = 60;
    if (rows < 16) rows = 16;

    time_t now = time(NULL);
    struct tm *utc = gmtime(&now);
    char tbuf[32] = "00:00:00Z";
    if (utc) strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%SZ", utc);

    fputs("\033[H\033[2J", stdout);

    /* ZONE 1: Top Telemetry Header (c99.php style) */
    printf(C_BG_RED C_FG_WHITE " TUL-NETSHELL v1.0 [C99] " C_BG_BAR C_FG_GREEN
           " READ-ONLY DIAGNOSTIC SHELL " C_FG_GRAY "| " C_FG_TEXT "UTC: %s " C_RESET "\033[K\n", tbuf);
    printf(C_BG_DARK C_FG_GRAY " System: " C_FG_TEXT "%s" C_FG_GRAY " | User: " C_FG_GREEN
           "uid=%u(%s)" C_FG_GRAY " | Host: " C_FG_WHITE "%s" C_RESET "\033[K\n",
           st->telem.os_name, st->telem.uid, st->telem.user, st->telem.hostname);
    printf(C_BG_DARK C_FG_GRAY " NIC: " C_FG_LIME "%s" C_FG_TEXT " (%s)" C_FG_GRAY
           " | GW: " C_FG_CYAN "%s" C_FG_GRAY " | NAT: " "%s%s" C_FG_GRAY
           " | Cisco: " C_FG_TEXT "%s" C_RESET "\033[K\n",
           st->telem.primary_iface, st->telem.local_ip, st->telem.default_gw,
           st->nat_loaded ? (strstr(st->nat.nat_verdict, "DOUBLE") ? C_FG_RED : C_FG_GREEN) : C_FG_AMBER,
           st->nat_loaded ? st->nat.nat_verdict : "UNPROBED(press 5)",
           st->cisco_configured ? st->cisco_cfg.host : "unset");

    /* ZONE 2: Module Tabs Bar */
    fputs(C_BG_BAR " ", stdout);
    for (int i = 0; i < TAB_COUNT; ++i) {
        if (i == st->active_tab) {
            printf(C_BG_RED C_FG_WHITE " %s " C_BG_BAR " ", k_tab_names[i]);
        } else {
            printf(C_FG_TEXT " %s " C_FG_GRAY "|", k_tab_names[i]);
        }
    }
    fputs(C_RESET "\033[K\n", stdout);
    print_rule(cols);

    /* ZONE 3: Central Diagnostic Table / Output Viewport */
    int body_rows = rows - 9;
    if (body_rows < 5) body_rows = 5;
    int printed = 0;

    if (st->active_tab == TAB_IFACES) {
        printf(C_BG_HDR C_FG_WHITE " %-16s %-18s %-6s %-12s %-12s %-10s" C_RESET "\033[K\n",
               "INTERFACE", "IPV4/CIDR", "STATE", "RX BYTES", "TX BYTES", "PKTS");
        ++printed;
        for (size_t i = (size_t)st->scroll; i < st->iface_count && printed < body_rows; ++i, ++printed) {
            char rx[24], tx[24], ipm[24];
            fmt_bytes(st->ifaces[i].rx_bytes, rx);
            fmt_bytes(st->ifaces[i].tx_bytes, tx);
            if (strcmp(st->ifaces[i].ipv4, "-") != 0)
                snprintf(ipm, sizeof(ipm), "%s/%d", st->ifaces[i].ipv4, st->ifaces[i].prefix);
            else
                snprintf(ipm, sizeof(ipm), "-");
            printf(C_BG_DARK " " C_FG_CYAN "%-16s" C_FG_TEXT " %-18s %s%-6s" C_FG_TEXT " %-12s %-12s %llu/%llu" C_RESET "\033[K\n",
                   st->ifaces[i].name, ipm,
                   st->ifaces[i].is_up ? C_FG_GREEN : C_FG_RED,
                   st->ifaces[i].is_up ? "UP" : "DOWN",
                   rx, tx,
                   (unsigned long long)st->ifaces[i].rx_packets,
                   (unsigned long long)st->ifaces[i].tx_packets);
        }
    } else if (st->active_tab == TAB_SOCKETS) {
        printf(C_BG_HDR C_FG_WHITE " %-5s %-22s %-22s %-13s %-10s" C_RESET "\033[K\n",
               "PROTO", "LOCAL ADDRESS", "REMOTE ADDRESS", "STATE", "INODE");
        ++printed;
        for (size_t i = (size_t)st->scroll; i < st->socket_count && printed < body_rows; ++i, ++printed) {
            char l[24], r[24];
            snprintf(l, sizeof(l), "%s:%u", st->sockets[i].local_ip, (unsigned)st->sockets[i].local_port);
            snprintf(r, sizeof(r), "%s:%u", st->sockets[i].remote_ip, (unsigned)st->sockets[i].remote_port);
            const char *sc = (strcmp(st->sockets[i].state, "LISTEN") == 0) ? C_FG_AMBER
                           : (strcmp(st->sockets[i].state, "ESTABLISHED") == 0) ? C_FG_GREEN : C_FG_GRAY;
            printf(C_BG_DARK " " C_FG_CYAN "%-5s" C_FG_TEXT " %-22s %-22s %s%-13s" C_FG_GRAY " %-10llu" C_RESET "\033[K\n",
                   st->sockets[i].proto, l, r, sc, st->sockets[i].state,
                   (unsigned long long)st->sockets[i].inode);
        }
    } else if (st->active_tab == TAB_ROUTES) {
        printf(C_BG_HDR C_FG_WHITE " %-16s %-16s %-16s %-16s %-8s %-10s" C_RESET "\033[K\n",
               "IFACE", "DESTINATION", "GATEWAY", "NETMASK", "METRIC", "ROLE");
        ++printed;
        for (size_t i = (size_t)st->scroll; i < st->route_count && printed < body_rows; ++i, ++printed) {
            printf(C_BG_DARK " " C_FG_CYAN "%-16s" C_FG_TEXT " %-16s %-16s %-16s %-8d %s%s" C_RESET "\033[K\n",
                   st->routes[i].iface, st->routes[i].dest, st->routes[i].gateway, st->routes[i].mask,
                   st->routes[i].metric,
                   st->routes[i].is_default ? C_FG_GREEN : C_FG_GRAY,
                   st->routes[i].is_default ? "DEFAULT" : "LOCAL/NET");
        }
    } else if (st->active_tab == TAB_ARP) {
        printf(C_BG_HDR C_FG_WHITE " %-18s %-20s %-16s %-8s" C_RESET "\033[K\n",
               "IP ADDRESS", "MAC ADDRESS", "INTERFACE", "FLAGS");
        ++printed;
        for (size_t i = (size_t)st->scroll; i < st->arp_count && printed < body_rows; ++i, ++printed) {
            printf(C_BG_DARK " " C_FG_LIME "%-18s" C_FG_TEXT " %-20s %-16s 0x%x" C_RESET "\033[K\n",
                   st->arps[i].ip, st->arps[i].mac, st->arps[i].iface, st->arps[i].flags);
        }
    } else if (st->active_tab == TAB_NAT) {
        printf(C_BG_HDR C_FG_WHITE " :: UPnP IGD / SSDP / Double-NAT Diagnostics ::" C_RESET "\033[K\n");
        ++printed;
        if (!st->nat_loaded) {
            printf(C_BG_DARK " " C_FG_AMBER "Type 'nat' or 'nat ext' below (or press 'r') to run live SSDP/UPnP probe." C_RESET "\033[K\n");
            ++printed;
        } else {
            printf(C_BG_DARK " " C_FG_GRAY "Gateway:     " C_FG_WHITE "%s" C_RESET "\033[K\n", st->nat.gateway); ++printed;
            printf(C_BG_DARK " " C_FG_GRAY "UPnP IGD:    " "%s%s" C_FG_TEXT "  (%s)" C_RESET "\033[K\n",
                   st->nat.upnp_found ? C_FG_GREEN : C_FG_RED,
                   st->nat.upnp_found ? "DISCOVERED" : "NOT FOUND",
                   st->nat.upnp_location[0] ? st->nat.upnp_location : "-"); ++printed;
            printf(C_BG_DARK " " C_FG_GRAY "Control:     " C_FG_CYAN "%s" C_FG_GRAY " | URN: " C_FG_TEXT "%s" C_RESET "\033[K\n",
                   st->nat.upnp_control[0] ? st->nat.upnp_control : "-",
                   st->nat.upnp_urn[0] ? st->nat.upnp_urn : "-"); ++printed;
            printf(C_BG_DARK " " C_FG_GRAY "UPnP WAN IP: " C_FG_TEXT "%s" C_FG_GRAY " | Status: " C_FG_LIME "%s" C_FG_GRAY " (uptime=%lus)" C_RESET "\033[K\n",
                   st->nat.upnp_wan_ip[0] ? st->nat.upnp_wan_ip : "(empty - private/double-NAT)",
                   st->nat.upnp_conn_status[0] ? st->nat.upnp_conn_status : "-", st->nat.upnp_uptime); ++printed;
            printf(C_BG_DARK " " C_FG_GRAY "Egress IP:   " C_FG_GREEN "%s" C_RESET "\033[K\n",
                   st->nat.egress_found ? st->nat.egress_ip : "(run 'nat ext' to check)"); ++printed;
            printf(C_BG_DARK " " C_FG_GRAY "NAT Verdict: " C_BG_RED C_FG_WHITE " %s " C_RESET "\033[K\n",
                   st->nat.nat_verdict); ++printed;
        }
    } else if (st->active_tab == TAB_CISCO) {
        printf(C_BG_HDR C_FG_WHITE " :: Cisco IOS-XE RESTCONF (Read-Only) & RFC 5635/8955 Tools ::" C_RESET "\033[K\n");
        ++printed;
        printf(C_BG_DARK " " C_FG_GRAY "Target Host: " C_FG_TEXT "%s:%d (TLS verify=%s)" C_RESET "\033[K\n",
               st->cisco_configured ? st->cisco_cfg.host : "(unset: export TUL_CISCO_HOST=...)",
               st->cisco_cfg.port, st->cisco_cfg.verify_tls ? "STRICT" : "INSECURE"); ++printed;
        printf(C_BG_DARK " " C_FG_LIME "Commands: " C_FG_TEXT "cisco interfaces | interfaces-oper | routes | static-routes | hostname" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_LIME "RFC 8040: " C_FG_TEXT "cisco static-route 203.0.113.0/24  (multi-key =prefix,mask)" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_LIME "RFC Gen:  " C_FG_TEXT "rtbh 203.0.113.0/24 65535:666 | flowspec 203.0.113.0/24 udp 53" C_RESET "\033[K\n"); ++printed;
    } else if (st->active_tab == TAB_UTIL) {
        printf(C_BG_HDR C_FG_WHITE " :: TUL Network Utilities (CIDR / JA4 / MAC / Base64 / DNS / TCP) ::" C_RESET "\033[K\n");
        ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "cidr 192.168.0.139/24" C_FG_GRAY "       -> subnet, Cisco wildcard, host range" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1" C_FG_GRAY " -> validate & decode JA4" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "dns cisco.com" C_FG_GRAY "               -> live DNS A resolution + latency" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "port 192.168.0.1 1900" C_FG_GRAY "       -> non-blocking TCP port reachability" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "mac aabb.ccdd.eeff" C_FG_GRAY "          -> validate IEEE or Cisco MAC format" C_RESET "\033[K\n"); ++printed;
        printf(C_BG_DARK " " C_FG_CYAN "b64 hello" C_FG_GRAY "                   -> Base64 encode" C_RESET "\033[K\n"); ++printed;
    } else {
        printf(C_BG_HDR C_FG_WHITE " :: Command Output :: (%zu lines)" C_RESET "\033[K\n", st->out_count);
        ++printed;
        for (size_t i = (size_t)st->scroll; i < st->out_count && printed < body_rows; ++i, ++printed) {
            printf(C_BG_DARK " " C_FG_TEXT "%s" C_RESET "\033[K\n", st->out_lines[i]);
        }
    }

    while (printed < body_rows) {
        fputs(C_BG_DARK "\033[K\n", stdout);
        ++printed;
    }

    /* Status + SHA-256 Receipt bar */
    printf(C_BG_BAR C_FG_LIME " %s " C_FG_GRAY "| SHA256: %.16s | [Tab] tabs [PgUp/Dn] scroll [r] refresh" C_RESET "\033[K\n",
           st->status_msg, st->receipt_sha[0] ? st->receipt_sha : "-");

    /* ZONE 4: Bottom :: Command execute :: Prompt Bar (c99.php style) */
    printf(C_BG_DARK C_FG_RED " :: Command execute :: " C_FG_GRAY "(read-only allowlist | type 'help' or 'quit')" C_RESET "\033[K\n");
    printf(C_BG_BAR C_FG_GREEN " tul> " C_FG_WHITE "%s" C_RESET "\033[K", st->input);
    fflush(stdout);
}

int tul_tui_run(void)
{
    if (!tul_term_is_tty()) {
        char buf[8192];
        (void)tul_exec_command("summary", 0, buf, sizeof(buf));
        puts(buf);
        return 0;
    }

    tui_state_t *st = (tui_state_t *)calloc(1U, sizeof(*st));
    if (!st) return 1;
    snprintf(st->status_msg, sizeof(st->status_msg), "Ready (strict read-only C99 shell)");
    refresh_local_data(st);

    if (tul_term_enter_raw() != 0) {
        free(st);
        return 1;
    }

    int dirty = 1;
    while (!tul_term_interrupted()) {
        if (tul_term_resized()) dirty = 1;
        if (dirty) {
            render_tui(st);
            dirty = 0;
        }
        int k = tul_term_read_key();
        if (k == TUL_KEY_NONE) continue;

        if (k == TUL_KEY_CTRL_C || k == TUL_KEY_CTRL_D) break;
        if (k == TUL_KEY_CTRL_L) { dirty = 1; continue; }
        if (k == TUL_KEY_TAB) {
            st->active_tab = (st->active_tab + 1) % TAB_COUNT;
            st->scroll = 0;
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_PGUP) {
            if (st->scroll > 0) st->scroll -= 5;
            if (st->scroll < 0) st->scroll = 0;
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_PGDN) {
            st->scroll += 5;
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_UP && st->hist_count > 0) {
            if (st->hist_pos > 0) --st->hist_pos;
            snprintf(st->input, sizeof(st->input), "%s", st->history[st->hist_pos]);
            st->input_len = strlen(st->input);
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_DOWN && st->hist_count > 0) {
            if (st->hist_pos + 1 < st->hist_count) {
                ++st->hist_pos;
                snprintf(st->input, sizeof(st->input), "%s", st->history[st->hist_pos]);
                st->input_len = strlen(st->input);
            } else {
                st->hist_pos = st->hist_count;
                st->input[0] = '\0';
                st->input_len = 0U;
            }
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_BACKSPACE) {
            if (st->input_len > 0U) {
                st->input[--st->input_len] = '\0';
                dirty = 1;
            }
            continue;
        }
        if (st->input_len == 0U && k >= '1' && k <= '8') {
            st->active_tab = k - '1';
            st->scroll = 0;
            if (st->active_tab == TAB_NAT && !st->nat_loaded) {
                snprintf(st->status_msg, sizeof(st->status_msg), "Probing SSDP/UPnP...");
                render_tui(st);
                if (tul_net_probe_nat(NULL, 0, &st->nat) == 0) {
                    st->nat_loaded = 1;
                    snprintf(st->status_msg, sizeof(st->status_msg), "NAT verdict: %s", st->nat.nat_verdict);
                }
            }
            dirty = 1;
            continue;
        }
        if (st->input_len == 0U && k == 'r') {
            refresh_local_data(st);
            if (st->active_tab == TAB_NAT) {
                if (tul_net_probe_nat(NULL, 1, &st->nat) == 0) st->nat_loaded = 1;
            }
            snprintf(st->status_msg, sizeof(st->status_msg), "Refreshed live OS telemetry");
            dirty = 1;
            continue;
        }
        if (k == TUL_KEY_ENTER) {
            if (st->input_len == 0U) continue;
            if (st->hist_count < HIST_MAX) {
                snprintf(st->history[st->hist_count++], sizeof(st->history[0]), "%s", st->input);
            }
            st->hist_pos = st->hist_count;

            char outbuf[16384];
            int rc = tul_exec_command(st->input, 0, outbuf, sizeof(outbuf));
            if (rc == 1) break;
            if (strncmp(st->input, "nat", 3U) == 0 || strncmp(st->input, "/nat", 4U) == 0) {
                int ext = (strstr(st->input, "ext") != NULL);
                if (tul_net_probe_nat(NULL, ext, &st->nat) == 0) st->nat_loaded = 1;
                st->active_tab = TAB_NAT;
            } else {
                set_output_text(st, outbuf);
                st->active_tab = TAB_OUTPUT;
            }
            st->scroll = 0;
            snprintf(st->status_msg, sizeof(st->status_msg), "%.120s -> %s",
                     st->input, rc == 0 ? "OK" : "ERR/BLOCKED");
            st->input[0] = '\0';
            st->input_len = 0U;
            dirty = 1;
            continue;
        }
        if (k >= 32 && k < 127 && st->input_len + 1U < sizeof(st->input)) {
            st->input[st->input_len++] = (char)k;
            st->input[st->input_len] = '\0';
            dirty = 1;
        }
    }

    tul_term_leave_raw();
    free(st);
    return 0;
}

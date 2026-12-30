#include "mcp_server.h"
#include "cisco_cli_ssh.h"
#include "cisco_cloud.h"
#include "cisco_fmc.h"
#include "cisco_ise.h"
#include "cisco_restconf.h"
#include "cisco_support.h"
#include "net_probe.h"
#include "netconf_ssh.h"
#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int is_json_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Scan JSON skipping string literals to locate `"key" : <value>`.
 * Returns pointer to the first non-whitespace char of the value, or NULL. */
static const char *find_json_key_value(const char *json, const char *key)
{
    if (!json || !key || key[0] == '\0') {
        return NULL;
    }
    size_t klen = strlen(key);
    const char *p = json;
    while (*p != '\0') {
        if (*p != '"') {
            p++;
            continue;
        }
        const char *kstart = p + 1;
        p++;
        int has_escape = 0;
        while (*p != '\0' && *p != '"') {
            if (*p == '\\') {
                has_escape = 1;
                if (p[1] == '\0') {
                    return NULL;
                }
                p += 2;
            } else {
                p++;
            }
        }
        if (*p != '"') {
            return NULL;
        }
        size_t slen = (size_t)(p - kstart);
        p++; /* consume closing quote */

        const char *after = p;
        while (is_json_ws(*after)) {
            after++;
        }
        if (*after == ':') {
            /* This string was an object key */
            if (!has_escape && slen == klen && memcmp(kstart, key, klen) == 0) {
                after++; /* consume ':' */
                while (is_json_ws(*after)) {
                    after++;
                }
                return after;
            }
        }
    }
    return NULL;
}

static int extract_json_str(const char *json, const char *key, char *out, size_t cap)
{
    if (!json || !key || !out || cap == 0U) {
        return -1;
    }
    out[0] = '\0';
    const char *p = find_json_key_value(json, key);
    if (!p || *p != '"') {
        return -1;
    }
    p++;
    size_t j = 0U;
    while (*p != '\0' && *p != '"') {
        char ch;
        if (*p == '\\') {
            p++;
            switch (*p) {
            case '"':  ch = '"'; break;
            case '\\': ch = '\\'; break;
            case '/':  ch = '/'; break;
            case 'b':  ch = '\b'; break;
            case 'f':  ch = '\f'; break;
            case 'n':  ch = '\n'; break;
            case 'r':  ch = '\r'; break;
            case 't':  ch = '\t'; break;
            default:
                out[0] = '\0';
                return -1;
            }
            p++;
        } else if ((unsigned char)*p < 0x20U) {
            out[0] = '\0';
            return -1;
        } else {
            ch = *p++;
        }
        if (j + 1U >= cap) {
            out[0] = '\0';
            return -1; /* fail closed on truncation */
        }
        out[j++] = ch;
    }
    if (*p != '"') {
        out[0] = '\0';
        return -1;
    }
    out[j] = '\0';
    return 0;
}

static int extract_json_i64(const char *json, const char *key, long long *out_val)
{
    if (!json || !key || !out_val) {
        return -1;
    }
    const char *p = find_json_key_value(json, key);
    if (!p) {
        return -1;
    }
    const char *start = p;
    if (*p == '-') {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return -1;
    }
    while (isdigit((unsigned char)*p)) {
        p++;
    }
    if (*p != '\0' && *p != ',' && *p != '}' && *p != ']' && !is_json_ws(*p)) {
        return -1; /* reject floats or trailing garbage */
    }
    errno = 0;
    char *endp = NULL;
    long long v = strtoll(start, &endp, 10);
    if (errno == ERANGE || endp != p) {
        return -1;
    }
    *out_val = v;
    return 0;
}

static int extract_json_int(const char *json, const char *key, int *out_val)
{
    if (!out_val) {
        return -1;
    }
    long long v = 0;
    if (extract_json_i64(json, key, &v) != 0 || v < (long long)INT_MIN || v > (long long)INT_MAX) {
        return -1;
    }
    *out_val = (int)v;
    return 0;
}

static void extract_json_id(const char *json, char *id_out, size_t cap)
{
    if (!id_out || cap == 0U) {
        return;
    }
    long long iv = 0;
    char sv[64];
    if (extract_json_i64(json, "id", &iv) == 0) {
        snprintf(id_out, cap, "%lld", iv);
    } else if (extract_json_str(json, "id", sv, sizeof(sv)) == 0) {
        char esc[128];
        tul_json_escape(sv, esc, sizeof(esc));
        snprintf(id_out, cap, "\"%s\"", esc);
    } else {
        snprintf(id_out, cap, "null");
    }
}

static int check_auth_token_ex(const char *line, int bearer_present, const char *bearer_tok)
{
    const char *expected = getenv("TUL_MCP_TOKEN");
    if (!expected || expected[0] == '\0') {
        return 1;
    }
    if (bearer_present) {
        if (!bearer_tok || bearer_tok[0] == '\0') {
            return 0;
        }
        return tul_ct_streq(expected, bearer_tok);
    }
    char got[512];
    memset(got, 0, sizeof(got));
    int ok = 0;
    if (extract_json_str(line, "auth_token", got, sizeof(got)) == 0 && got[0] != '\0') {
        ok = tul_ct_streq(expected, got);
    }
    tul_secure_wipe(got, sizeof(got));
    return ok;
}

static int format_tool_result(const char *id_json, const char *payload_text,
                              int is_err, char *resp_out, size_t resp_cap)
{
    if (!id_json || !resp_out || resp_cap == 0U) {
        return -1;
    }
    const char *src = payload_text ? payload_text : "";
    char *esc = (char *)malloc(16384U);
    if (!esc) {
        int fn = snprintf(resp_out, resp_cap,
                          "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32603,\"message\":\"Out of memory\"}}",
                          id_json);
        return (fn > 0 && (size_t)fn < resp_cap) ? 0 : -1;
    }
    tul_json_escape(src, esc, 16384U);
    int n = snprintf(resp_out, resp_cap,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":%s,"
                     "\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]}}",
                     id_json, is_err ? "true" : "false", esc);
    free(esc);
    if (n < 0 || (size_t)n >= resp_cap) {
        int en = snprintf(resp_out, resp_cap,
                          "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32603,\"message\":\"Response exceeds buffer capacity\"}}",
                          id_json);
        return (en > 0 && (size_t)en < resp_cap) ? 0 : -1;
    }
    return 0;
}

static int handle_line_internal(const char *line, int bearer_present, const char *bearer_tok,
                                const char *ise_auth_hdr, const char *fmc_auth_hdr,
                                const char *dnac_auth_hdr, const char *meraki_key_hdr,
                                char *resp_out, size_t resp_cap, int *out_unauth)
{
    if (out_unauth) {
        *out_unauth = 0;
    }
    if (!line || !resp_out || resp_cap == 0U) {
        return -1;
    }
    resp_out[0] = '\0';

    char id_json[140];
    extract_json_id(line, id_json, sizeof(id_json));

    char method[64] = {0};
    if (extract_json_str(line, "method", method, sizeof(method)) != 0) {
        int n = snprintf(resp_out, resp_cap,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}",
                         id_json);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -1;
    }

    if (!check_auth_token_ex(line, bearer_present, bearer_tok)) {
        if (out_unauth) {
            *out_unauth = 1;
        }
        int n = snprintf(resp_out, resp_cap,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32001,\"message\":\"Unauthorized: invalid auth_token\"}}",
                         id_json);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -1;
    }

    if (strncmp(method, "notifications/", 14U) == 0) {
        resp_out[0] = '\0';
        return 0;
    }

    if (strcmp(method, "ping") == 0) {
        int n = snprintf(resp_out, resp_cap, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}", id_json);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -1;
    }

    if (strcmp(method, "initialize") == 0) {
        int n = snprintf(resp_out, resp_cap,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{"
                         "\"protocolVersion\":\"2025-11-25\","
                         "\"capabilities\":{\"tools\":{\"listChanged\":false}},"
                         "\"serverInfo\":{\"name\":\"tul-netshell\",\"version\":\"2.0.0\"}}}",
                         id_json);
        return (n > 0 && (size_t)n < resp_cap) ? 0 : -1;
    }

    if (strcmp(method, "tools/list") == 0) {
        static const char *const k_tools[] = {
            "{\"name\":\"tul_interfaces\",\"description\":\"Read Linux interfaces and RX/TX counters (read-only)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}",
            "{\"name\":\"tul_routes\",\"description\":\"Read Linux IPv4 routing table\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}",
            "{\"name\":\"tul_sockets\",\"description\":\"Read active TCP and UDP sockets\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}",
            "{\"name\":\"tul_arp\",\"description\":\"Read Linux ARP neighbor table\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}",
            "{\"name\":\"tul_nat_probe\",\"description\":\"Probe UPnP SSDP and CGNAT with SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"check_ext\":{\"type\":\"integer\"}}}}",
            "{\"name\":\"tul_cisco_restconf\",\"description\":\"GET-only Cisco IOS-XE RESTCONF query (RFC 8040)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"resource\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"}},\"required\":[\"resource\"]}}",
            "{\"name\":\"tul_net_calc\",\"description\":\"CIDR, JA4, S-RTBH, and BGP FlowSpec previews\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\"},\"target\":{\"type\":\"string\"}},\"required\":[\"op\",\"target\"]}}",
            "{\"name\":\"tul_port_scan\",\"description\":\"Bounded non-blocking TCP port and banner scanner with SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\"},\"ports\":{\"type\":\"string\"},\"timeout_ms\":{\"type\":\"integer\"}},\"required\":[\"target\",\"ports\"]}}",
            "{\"name\":\"tul_path_diagnose\",\"description\":\"One-Shot Root Cause path correlation: Netlink route + RPF + optional IOS-XE RESTCONF\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\"},\"cisco_resource\":{\"type\":\"string\"}},\"required\":[\"target\"]}}",
            "{\"name\":\"tul_acl_audit\",\"description\":\"Offline First-Match ACL dry-run and shadowed/broad rule detector\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"src_ip\":{\"type\":\"string\"},\"dst_ip\":{\"type\":\"string\"},\"proto\":{\"type\":\"string\"},\"dst_port\":{\"type\":\"integer\"},\"rules\":{\"type\":\"string\"}},\"required\":[\"src_ip\",\"dst_ip\",\"proto\",\"dst_port\",\"rules\"]}}",
            "{\"name\":\"tul_dns_lookup\",\"description\":\"Native C99 DNS A lookup (getaddrinfo, zero subprocess) with RTT\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"hostname\":{\"type\":\"string\"}},\"required\":[\"hostname\"]}}",
            "{\"name\":\"tul_tls_inspect\",\"description\":\"Live read-only TLS/X.509 certificate inspector (Subject, Issuer, expiry, chain) with SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"host\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\"},\"verify\":{\"type\":\"integer\"}},\"required\":[\"host\"]}}",
            "{\"name\":\"tul_cisco_ise\",\"description\":\"Read-only Cisco ISE Open API/ERS/MnT query with mTLS/per-user auth and MnT circuit breaker\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"deployment-nodes\",\"certificates\",\"trusted-certs\",\"policy-sets\",\"authz-profiles\",\"mnt-version\",\"active-count\",\"active-list\",\"auth-failures\",\"auth-list\",\"session-by-mac\",\"session-by-ip\",\"session-by-user\"]},\"arg\":{\"type\":\"string\"}},\"required\":[\"op\"]}}",
            "{\"name\":\"tul_audit\",\"description\":\"One-shot terminal/JSON network audit: DNS + Netlink path/RPF + non-blocking TCP scan + live TLS cert + SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\"},\"ports\":{\"type\":\"string\"},\"timeout_ms\":{\"type\":\"integer\"}},\"required\":[\"target\"]}}",
            "{\"name\":\"tul_netconf\",\"description\":\"Read-only NETCONF/YANG over SSH (port 830, RFC 6242 1.0/1.1) via libssh2\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"capabilities\",\"get\",\"get-config\"]},\"filter\":{\"type\":\"string\",\"enum\":[\"interfaces\",\"interfaces-state\",\"routing\",\"hostname\",\"ios-interfaces\",\"bgp\",\"ospf\"]}},\"required\":[\"op\"]}}",
            "{\"name\":\"tul_cisco_cli_show\",\"description\":\"Read-only Cisco IOS/IOS-XE SSH show command (port 22, strict allowlist, hostkey SHA-256 pinning, secret redaction)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\",\"enum\":[\"show version\",\"show ip interface brief\",\"show ip route\",\"show bgp summary\",\"show ospf neighbor\",\"show interfaces\",\"show inventory\"]}},\"required\":[\"command\"]}}",
            "{\"name\":\"tul_cisco_fmc\",\"description\":\"Read-only Cisco Secure FMC REST v1 query (devices, access-policies, access-rules, network-objects, intrusion-policies, health-alerts)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"server-version\",\"domains\",\"devices\",\"access-policies\",\"access-rules\",\"network-objects\",\"intrusion-policies\",\"health-alerts\"]},\"arg\":{\"type\":\"string\"}},\"required\":[\"op\"]}}",
            "{\"name\":\"tul_cisco_support\",\"description\":\"Read-only Cisco Support APIs via OAuth2 client_credentials (PSIRT advisories, EoX lifecycle, Bug Search)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"psirt-iosxe\",\"psirt-nxos\",\"psirt-cve\",\"eox-pid\",\"eox-sn\",\"bug-id\",\"bug-iosxe\"]},\"arg\":{\"type\":\"string\"}},\"required\":[\"op\",\"arg\"]}}",
            "{\"name\":\"tul_cisco_cloud\",\"description\":\"Read-only Cisco Catalyst Center (DNAC) and Meraki Dashboard HTTPS GET queries\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"dnac-devices\",\"dnac-health\",\"dnac-site-health\",\"dnac-client-health\",\"dnac-issues\",\"meraki-orgs\",\"meraki-networks\",\"meraki-org-devices\",\"meraki-org-statuses\",\"meraki-net-devices\",\"meraki-net-clients\"]},\"arg\":{\"type\":\"string\"}},\"required\":[\"op\"]}}",
            NULL
        };
        size_t pos = 0U;
        if (tul_append_fmt(resp_out, resp_cap, &pos,
                           "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[",
                           id_json) != 0) {
            return -1;
        }
        for (int i = 0; k_tools[i] != NULL; ++i) {
            if (tul_append_fmt(resp_out, resp_cap, &pos, "%s%s", i ? "," : "", k_tools[i]) != 0) {
                return -1;
            }
        }
        if (tul_append_fmt(resp_out, resp_cap, &pos, "]}}") != 0) {
            return -1;
        }
        return 0;
    }

    if (strcmp(method, "tools/call") == 0) {
        char tool[64] = {0};
        if (extract_json_str(line, "name", tool, sizeof(tool)) != 0) {
            return format_tool_result(id_json, "Missing tool name", 1, resp_out, resp_cap);
        }
        char out[8192];
        out[0] = '\0';
        int rc = -1;

        if (strcmp(tool, "tul_interfaces") == 0) {
            tul_iface_t ifs[TUL_MAX_IFACES];
            int n = 0;
            if (tul_get_ifaces(ifs, TUL_MAX_IFACES, &n) == 0) {
                size_t p = 0U;
                int ok = (tul_append_fmt(out, sizeof(out), &p, "{\"count\":%d,\"interfaces\":[", n) == 0);
                for (int i = 0; i < n && ok; ++i) {
                    char esc_n[80];
                    tul_json_escape(ifs[i].name, esc_n, sizeof(esc_n));
                    ok = (tul_append_fmt(out, sizeof(out), &p,
                                         "%s{\"name\":\"%s\",\"ipv4\":\"%s\",\"up\":%s}",
                                         i ? "," : "", esc_n, ifs[i].ipv4,
                                         ifs[i].up ? "true" : "false") == 0);
                }
                if (ok && tul_append_fmt(out, sizeof(out), &p, "]}") == 0) {
                    rc = 0;
                } else {
                    snprintf(out, sizeof(out), "{\"error\":\"interface list exceeds output buffer\"}");
                }
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"failed to enumerate network interfaces\"}");
            }
        } else if (strcmp(tool, "tul_routes") == 0) {
            tul_route_t rt[TUL_MAX_ROUTES];
            int n = 0;
            if (tul_get_routes(rt, TUL_MAX_ROUTES, &n) == 0) {
                size_t p = 0U;
                int ok = (tul_append_fmt(out, sizeof(out), &p, "{\"count\":%d,\"routes\":[", n) == 0);
                for (int i = 0; i < n && ok; ++i) {
                    char esc_if[80];
                    tul_json_escape(rt[i].iface, esc_if, sizeof(esc_if));
                    ok = (tul_append_fmt(out, sizeof(out), &p,
                                         "%s{\"iface\":\"%s\",\"dest\":\"%s\",\"gw\":\"%s\",\"mask\":\"%s\"}",
                                         i ? "," : "", esc_if, rt[i].dest, rt[i].gateway, rt[i].mask) == 0);
                }
                if (ok && tul_append_fmt(out, sizeof(out), &p, "]}") == 0) {
                    rc = 0;
                } else {
                    snprintf(out, sizeof(out), "{\"error\":\"route table exceeds output buffer\"}");
                }
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"failed to read routing table\"}");
            }
        } else if (strcmp(tool, "tul_sockets") == 0) {
            tul_socket_t sk[TUL_MAX_SOCKETS];
            int n = 0;
            if (tul_get_sockets(sk, TUL_MAX_SOCKETS, &n) == 0) {
                snprintf(out, sizeof(out), "{\"socket_count\":%d}", n);
                rc = 0;
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"failed to read socket table\"}");
            }
        } else if (strcmp(tool, "tul_arp") == 0) {
            tul_arp_t arp[TUL_MAX_ARP];
            int n = 0;
            if (tul_get_arp(arp, TUL_MAX_ARP, &n) == 0) {
                snprintf(out, sizeof(out), "{\"arp_count\":%d}", n);
                rc = 0;
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"failed to read ARP table\"}");
            }
        } else if (strcmp(tool, "tul_nat_probe") == 0) {
            int ext = 0;
            (void)extract_json_int(line, "check_ext", &ext);
            rc = tul_probe_nat(NULL, ext != 0, out, sizeof(out), 1);
            if (rc != 0 && out[0] == '\0') {
                snprintf(out, sizeof(out), "{\"error\":\"NAT probe failed\"}");
            }
        } else if (strcmp(tool, "tul_cisco_restconf") == 0) {
            char res[64] = {0}, arg[64] = {0};
            if (extract_json_str(line, "resource", res, sizeof(res)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_cisco_query(res, arg[0] ? arg : NULL, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing resource parameter\"}");
            }
        } else if (strcmp(tool, "tul_net_calc") == 0) {
            char op[32] = {0}, target[128] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0 &&
                extract_json_str(line, "target", target, sizeof(target)) == 0) {
                if (strcmp(op, "cidr") == 0) {
                    tul_cidr_info_t ci;
                    if (tul_calc_cidr(target, &ci) == 0) {
                        snprintf(out, sizeof(out),
                                 "{\"network\":\"%s/%d\",\"netmask\":\"%s\",\"wildcard\":\"%s\",\"scope\":\"%s\"}",
                                 ci.network, ci.prefix, ci.netmask, ci.wildcard, ci.scope);
                        rc = 0;
                    }
                } else if (strcmp(op, "rtbh") == 0) {
                    rc = tul_preview_rtbh(target, NULL, out, sizeof(out));
                } else if (strcmp(op, "flowspec") == 0) {
                    rc = tul_preview_flowspec(target, "tcp", 443, out, sizeof(out));
                } else if (strcmp(op, "ja4") == 0) {
                    tul_ja4_info_t j;
                    if (tul_decode_ja4(target, &j) == 0) {
                        snprintf(out, sizeof(out), "{\"version\":\"%s\",\"alpn\":\"%s\"}", j.version, j.alpn);
                        rc = 0;
                    }
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "{\"error\":\"Invalid op or target for tul_net_calc\"}");
            }
        } else if (strcmp(tool, "tul_port_scan") == 0) {
            char target[64] = {0}, pspec[256] = {0};
            int tmo = 400;
            int tmo_bad = 0;
            if (find_json_key_value(line, "timeout_ms") != NULL &&
                (extract_json_int(line, "timeout_ms", &tmo) != 0 || tmo <= 0 || tmo > 60000)) {
                tmo_bad = 1;
            }
            if (!tmo_bad &&
                extract_json_str(line, "target", target, sizeof(target)) == 0 &&
                extract_json_str(line, "ports", pspec, sizeof(pspec)) == 0 &&
                !tul_has_shell_metachar(target) && !tul_has_shell_metachar(pspec)) {
                uint16_t ports[TUL_MAX_SCAN_PORTS];
                int pcount = 0;
                tul_scan_report_t rep;
                if (tul_parse_port_list(pspec, ports, TUL_MAX_SCAN_PORTS, &pcount) == 0 &&
                    tul_tcp_scan(target, ports, pcount, tmo, 16, &rep) == 0) {
                    rc = tul_format_scan_report(&rep, out, sizeof(out), 1);
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "{\"error\":\"Invalid scan parameters\"}");
            }
        } else if (strcmp(tool, "tul_path_diagnose") == 0) {
            char target[64] = {0}, cres[64] = {0};
            if (extract_json_str(line, "target", target, sizeof(target)) == 0 &&
                !tul_has_shell_metachar(target)) {
                (void)extract_json_str(line, "cisco_resource", cres, sizeof(cres));
                tul_route_hop_t hop;
                if (tul_route_lookup_v4(target, &hop) == 0) {
                    char cisco_buf[2048] = "skipped";
                    if (cres[0] != '\0') {
                        long code = 0;
                        if (tul_cisco_query(cres, NULL, cisco_buf, sizeof(cisco_buf), &code) != 0) {
                            snprintf(cisco_buf, sizeof(cisco_buf), "unavailable");
                        }
                    }
                    char esc_c[4096], esc_oif[80];
                    tul_json_escape(cisco_buf, esc_c, sizeof(esc_c));
                    tul_json_escape(hop.oif_name, esc_oif, sizeof(esc_oif));
                    char raw_body[512];
                    snprintf(raw_body, sizeof(raw_body), "%s|%s|%s|%s|%d",
                             hop.dst_ip, hop.source, hop.oif_name, hop.gateway, hop.rpf_ok);
                    char sha[65];
                    tul_sha256_hex((const uint8_t *)raw_body, strlen(raw_body), sha);
                    snprintf(out, sizeof(out),
                             "{\"dst_ip\":\"%s\",\"route_source\":\"%s\",\"oif\":\"%s\","
                             "\"gateway\":\"%s\",\"table\":%u,\"rpf_ok\":%s,"
                             "\"cisco_state\":\"%s\",\"sha256\":\"%s\"}",
                             hop.dst_ip, hop.source, esc_oif, hop.gateway,
                             (unsigned)hop.table_id, hop.rpf_ok ? "true" : "false",
                             esc_c, sha);
                    rc = 0;
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "{\"error\":\"Path diagnosis failed\"}");
            }
        } else if (strcmp(tool, "tul_acl_audit") == 0) {
            char sip[64] = {0}, dip[64] = {0}, proto[16] = {0}, rspec[4096] = {0};
            int dport = -1;
            if (extract_json_str(line, "src_ip", sip, sizeof(sip)) != 0 ||
                extract_json_str(line, "dst_ip", dip, sizeof(dip)) != 0 ||
                extract_json_str(line, "proto", proto, sizeof(proto)) != 0 ||
                extract_json_int(line, "dst_port", &dport) != 0 ||
                extract_json_str(line, "rules", rspec, sizeof(rspec)) != 0) {
                snprintf(out, sizeof(out),
                         "{\"error\":\"acl_validation_failed\",\"code\":\"missing_or_invalid_params\","
                         "\"detail\":\"src_ip, dst_ip, proto, dst_port (int), and rules (<4096B) are required\"}");
            } else {
                tul_acl_rule_t rules[TUL_MAX_ACL_RULES];
                int rcount = 0;
                tul_acl_audit_t aud;
                if (tul_parse_acl_rules_ex(rspec, rules, TUL_MAX_ACL_RULES, &rcount,
                                           out, sizeof(out)) == 0 &&
                    tul_acl_audit_and_simulate_ex(rules, rcount, sip, dip, proto, dport,
                                                  &aud, out, sizeof(out)) == 0) {
                    size_t p = 0U;
                    int ok = (tul_append_fmt(out, sizeof(out), &p,
                                             "{\"verdict\":\"%s\",\"matched_rule\":%d,\"reason\":\"%s\","
                                             "\"broad_permits\":%d,\"shadowed_rules\":%d,"
                                             "\"broad_indices\":[",
                                             aud.verdict_permit ? "permit" : "deny", aud.matched_index,
                                             aud.verdict_reason, aud.broad_permit_count,
                                             aud.shadowed_count) == 0);
                    for (int bi = 0; bi < aud.broad_permit_count && ok; ++bi) {
                        ok = (tul_append_fmt(out, sizeof(out), &p, "%s%d",
                                             bi ? "," : "", aud.broad_indices[bi]) == 0);
                    }
                    if (ok) {
                        ok = (tul_append_fmt(out, sizeof(out), &p, "],\"shadowed_pairs\":[") == 0);
                    }
                    for (int si = 0; si < aud.shadowed_count && ok; ++si) {
                        ok = (tul_append_fmt(out, sizeof(out), &p,
                                             "%s{\"rule\":%d,\"shadowed_by\":%d}",
                                             si ? "," : "", aud.shadowed_indices[si],
                                             aud.shadowed_by[si]) == 0);
                    }
                    if (ok && tul_append_fmt(out, sizeof(out), &p, "]}") == 0) {
                        rc = 0;
                    } else {
                        snprintf(out, sizeof(out),
                                 "{\"error\":\"acl_audit_failed\",\"detail\":\"output buffer overflow\"}");
                    }
                }
            }
        } else if (strcmp(tool, "tul_dns_lookup") == 0) {
            char host[256] = {0};
            if (extract_json_str(line, "hostname", host, sizeof(host)) == 0 &&
                !tul_has_shell_metachar(host)) {
                char ip[64] = {0};
                double rtt = 0.0;
                if (tul_probe_dns(host, ip, sizeof(ip), &rtt) == 0) {
                    char esc_h[320];
                    tul_json_escape(host, esc_h, sizeof(esc_h));
                    snprintf(out, sizeof(out),
                             "{\"hostname\":\"%s\",\"ipv4\":\"%s\",\"rtt_ms\":%.2f}",
                             esc_h, ip, rtt);
                    rc = 0;
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "{\"error\":\"DNS lookup failed\"}");
            }
        } else if (strcmp(tool, "tul_tls_inspect") == 0) {
            char host[256] = {0};
            int port = 443;
            int verify = 1;
            int bad_int = 0;
            if (find_json_key_value(line, "port") != NULL &&
                (extract_json_int(line, "port", &port) != 0 || port < 1 || port > 65535)) {
                bad_int = 1;
            }
            if (find_json_key_value(line, "verify") != NULL &&
                extract_json_int(line, "verify", &verify) != 0) {
                bad_int = 1;
            }
            if (bad_int) {
                snprintf(out, sizeof(out),
                         "{\"error\":\"Invalid port or verify parameter for tul_tls_inspect\","
                         "\"code\":\"INVALID_PORT\"}");
            } else if (extract_json_str(line, "host", host, sizeof(host)) == 0) {
                rc = tul_probe_tls_cert(host, port, verify != 0, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out),
                         "{\"error\":\"Missing host parameter\",\"code\":\"MISSING_HOST\"}");
            }
        } else if (strcmp(tool, "tul_cisco_ise") == 0) {
            char op[64] = {0}, arg[128] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_ise_query(op, arg[0] ? arg : NULL, ise_auth_hdr, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing op parameter for tul_cisco_ise\"}");
            }
        } else if (strcmp(tool, "tul_audit") == 0) {
            char target[256] = {0}, ports[256] = {0};
            int tmo = 350;
            int bad_tmo = 0;
            if (find_json_key_value(line, "timeout_ms") != NULL &&
                (extract_json_int(line, "timeout_ms", &tmo) != 0 || tmo <= 0 || tmo > 60000)) {
                bad_tmo = 1;
            }
            if (bad_tmo) {
                snprintf(out, sizeof(out), "{\"error\":\"Invalid timeout_ms parameter for tul_audit\"}");
            } else if (extract_json_str(line, "target", target, sizeof(target)) == 0) {
                (void)extract_json_str(line, "ports", ports, sizeof(ports));
                rc = tul_run_target_audit(target, ports[0] ? ports : NULL, tmo, out, sizeof(out), 1);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing target parameter for tul_audit\"}");
            }
        } else if (strcmp(tool, "tul_netconf") == 0) {
            char op[32] = {0}, flt[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "filter", flt, sizeof(flt));
                rc = tul_netconf_query(op, flt[0] ? flt : NULL, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing op parameter for tul_netconf\"}");
            }
        } else if (strcmp(tool, "tul_cisco_cli_show") == 0) {
            char cmd[128] = {0};
            if (extract_json_str(line, "command", cmd, sizeof(cmd)) == 0) {
                rc = tul_cisco_cli_show(cmd, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing command parameter for tul_cisco_cli_show\"}");
            }
        } else if (strcmp(tool, "tul_cisco_fmc") == 0) {
            char op[64] = {0}, arg[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_fmc_query(op, arg[0] ? arg : NULL, fmc_auth_hdr, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing op parameter for tul_cisco_fmc\"}");
            }
        } else if (strcmp(tool, "tul_cisco_support") == 0) {
            char op[32] = {0}, arg[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0 &&
                extract_json_str(line, "arg", arg, sizeof(arg)) == 0) {
                long code = 0;
                rc = tul_support_query(op, arg, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing op or arg parameter for tul_cisco_support\"}");
            }
        } else if (strcmp(tool, "tul_cisco_cloud") == 0) {
            char op[32] = {0}, arg[96] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_cloud_query(op, arg[0] ? arg : NULL, dnac_auth_hdr, meraki_key_hdr,
                                     out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "{\"error\":\"Missing op parameter for tul_cisco_cloud\"}");
            }
        } else {
            snprintf(out, sizeof(out), "Unknown tool: %s", tool);
        }

        if (rc != 0 && out[0] == '\0') {
            snprintf(out, sizeof(out), "{\"error\":\"Tool execution failed\"}");
        }
        return format_tool_result(id_json, out, rc != 0, resp_out, resp_cap);
    }

    int mn = snprintf(resp_out, resp_cap,
                      "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",
                      id_json);
    return (mn > 0 && (size_t)mn < resp_cap) ? 0 : -1;
}

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap)
{
    return handle_line_internal(line, 0, NULL, NULL, NULL, NULL, NULL, resp_out, resp_cap, NULL);
}

static int serve_stdio_loop(int emit_banner)
{
    char line[8192];
    char resp[16384];
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    if (emit_banner) {
        fprintf(stderr, "tul-netshell: MCP stdio server ready (read-only)\n");
        fflush(stderr);
    }
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1U && line[len - 1U] != '\n') {
            int ch;
            while ((ch = fgetc(stdin)) != EOF && ch != '\n') {
                /* drain oversized request line to keep JSON-RPC framing synchronized */
            }
            tul_secure_wipe(line, sizeof(line));
            printf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Request line too large\"}}\n");
            fflush(stdout);
            continue;
        }
        while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0U) {
            continue;
        }
        if (tul_mcp_handle_line(line, resp, sizeof(resp)) == 0 && resp[0] != '\0') {
            printf("%s\n", resp);
            fflush(stdout);
        }
        tul_secure_wipe(line, sizeof(line));
    }
    return 0;
}

int tul_mcp_serve_stdio(void)
{
    return serve_stdio_loop(1);
}

int tul_mcp_serve_pipe(void)
{
    return serve_stdio_loop(0);
}

/* ---- Pure C99 MCP Streamable HTTP (2025-11-25) on 127.0.0.1 ---- */

static volatile sig_atomic_t g_http_stop = 0;

static void http_sig_handler(int sig)
{
    (void)sig;
    g_http_stop = 1;
}

/* Bounded byte-sequence search (does not require NUL termination) */
static const char *find_bytes(const char *hay, size_t hay_len, const char *needle, size_t nlen)
{
    if (!hay || !needle || nlen == 0U || hay_len < nlen) {
        return NULL;
    }
    for (size_t i = 0U; i + nlen <= hay_len; ++i) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

/* Returns: 0 = found (exact, never truncated), -1 = not found, -2 = oversized or duplicate */
static int parse_http_header_val(const char *headers, size_t hdr_len,
                                 const char *name, char *out, size_t cap)
{
    if (!headers || !name || !out || cap == 0U) {
        return -1;
    }
    out[0] = '\0';
    size_t nlen = strlen(name);
    const char *p = headers;
    const char *end = headers + hdr_len;
    int found = 0;

    /* Skip request line on line 1 */
    const char *first_eol = (const char *)memchr(p, '\n', (size_t)(end - p));
    if (!first_eol) {
        return -1;
    }
    p = first_eol + 1;

    while (p < end) {
        const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t line_len = eol ? (size_t)(eol - p) : (size_t)(end - p);
        while (line_len > 0U && (p[line_len - 1U] == '\r' || p[line_len - 1U] == '\n')) {
            line_len--;
        }
        if (line_len > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            if (found) {
                tul_secure_wipe(out, cap);
                return -2; /* duplicate header */
            }
            const char *v = p + nlen + 1U;
            size_t vlen = line_len - nlen - 1U;
            while (vlen > 0U && (*v == ' ' || *v == '\t')) {
                v++;
                vlen--;
            }
            while (vlen > 0U && (v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) {
                vlen--;
            }
            if (vlen >= cap) {
                out[0] = '\0';
                return -2; /* fail closed: never silently truncate */
            }
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            found = 1;
        }
        if (!eol) {
            break;
        }
        p = eol + 1;
    }
    return found ? 0 : -1;
}

static int parse_http_request_line(const char *raw_req, size_t hdr_len,
                                   char *method, size_t mcap,
                                   char *path, size_t pcap)
{
    const char *eol = (const char *)memchr(raw_req, '\n', hdr_len);
    size_t llen = eol ? (size_t)(eol - raw_req) : hdr_len;
    if (llen > 0U && raw_req[llen - 1U] == '\r') {
        llen--;
    }
    if (llen == 0U || llen >= 512U) {
        return -1;
    }
    char line[512];
    memcpy(line, raw_req, llen);
    line[llen] = '\0';

    char *sp1 = strchr(line, ' ');
    if (!sp1 || sp1 == line) {
        return -1;
    }
    size_t mlen = (size_t)(sp1 - line);
    if (mlen >= mcap) {
        return -1;
    }
    memcpy(method, line, mlen);
    method[mlen] = '\0';

    char *pstart = sp1 + 1;
    char *sp2 = strchr(pstart, ' ');
    if (!sp2 || sp2 == pstart) {
        return -1;
    }
    size_t plen = (size_t)(sp2 - pstart);
    if (plen >= pcap) {
        return -1;
    }
    memcpy(path, pstart, plen);
    path[plen] = '\0';

    const char *ver = sp2 + 1;
    if (strcmp(ver, "HTTP/1.1") != 0 && strcmp(ver, "HTTP/1.0") != 0) {
        return -1;
    }
    return 0;
}

static int write_http_response(char *out, size_t cap, int status, const char *reason,
                               const char *content_type, const char *session_id,
                               const char *body)
{
    size_t blen = body ? strlen(body) : 0U;
    int n = snprintf(out, cap,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "MCP-Protocol-Version: 2025-11-25\r\n"
        "%s%s%s"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization, X-ISE-Authorization, X-FMC-Authorization, X-DNAC-Authorization, X-Meraki-API-Key\r\n"
        "Access-Control-Expose-Headers: Mcp-Session-Id, MCP-Protocol-Version\r\n"
        "\r\n"
        "%s",
        status, reason,
        content_type ? content_type : "application/json",
        blen,
        session_id ? "Mcp-Session-Id: " : "",
        session_id ? session_id : "",
        session_id ? "\r\n" : "",
        body ? body : "");
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int tul_mcp_handle_http(const char *raw_req, size_t raw_len, char *http_out, size_t http_cap)
{
    if (!raw_req || raw_len == 0U || !http_out || http_cap < 512U) {
        return -1;
    }
    if (memchr(raw_req, '\0', raw_len) != NULL) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"embedded NUL byte rejected\"}");
    }

    const char *hdr_end = find_bytes(raw_req, raw_len, "\r\n\r\n", 4U);
    size_t sep_len = 4U;
    if (!hdr_end) {
        hdr_end = find_bytes(raw_req, raw_len, "\n\n", 2U);
        sep_len = 2U;
    }
    if (!hdr_end) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"malformed http headers\"}");
    }
    size_t hdr_len = (size_t)(hdr_end - raw_req);
    const char *body = hdr_end + sep_len;
    size_t body_avail = (raw_len > hdr_len + sep_len) ? (raw_len - hdr_len - sep_len) : 0U;

    char method[16] = {0}, path[128] = {0};
    if (parse_http_request_line(raw_req, hdr_len, method, sizeof(method), path, sizeof(path)) != 0) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"malformed request line\"}");
    }
    /* Strip optional query string */
    char *q = strchr(path, '?');
    if (q) {
        *q = '\0';
    }

    if (strcmp(method, "OPTIONS") == 0) {
        return write_http_response(http_out, http_cap, 204, "No Content",
                                   "text/plain", NULL, "");
    }

    if (strcmp(method, "GET") == 0 && (strcmp(path, "/") == 0 || strcmp(path, "/health") == 0)) {
        return write_http_response(
            http_out, http_cap, 200, "OK", "application/json", NULL,
            "{\"service\":\"tul-netshell\",\"version\":\"2.0.0\","
            "\"transport\":\"streamable-http\",\"endpoint\":\"/mcp\","
            "\"tools\":19,\"read_only\":true}");
    }

    if (strcmp(path, "/mcp") != 0 && strcmp(path, "/mcp/") != 0) {
        return write_http_response(http_out, http_cap, 404, "Not Found",
                                   "application/json", NULL, "{\"error\":\"not found; use /mcp\"}");
    }

    if (strcmp(method, "GET") == 0) {
        return write_http_response(
            http_out, http_cap, 406, "Not Acceptable", "application/json", NULL,
            "{\"error\":\"Streamable HTTP MCP endpoint expects POST JSON-RPC 2.0\"}");
    }

    if (strcmp(method, "DELETE") == 0) {
        return write_http_response(http_out, http_cap, 204, "No Content",
                                   "text/plain", NULL, "");
    }

    if (strcmp(method, "POST") != 0) {
        return write_http_response(http_out, http_cap, 405, "Method Not Allowed",
                                   "application/json", NULL, "{\"error\":\"method not allowed\"}");
    }

    /* Reject Transfer-Encoding to eliminate CL.TE / TE.CL request smuggling */
    char te_hdr[64] = {0};
    if (parse_http_header_val(raw_req, hdr_len, "Transfer-Encoding", te_hdr, sizeof(te_hdr)) != -1) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"Transfer-Encoding not supported\"}");
    }

    char cl_hdr[32] = {0};
    size_t body_len = body_avail;
    int cl_rc = parse_http_header_val(raw_req, hdr_len, "Content-Length", cl_hdr, sizeof(cl_hdr));
    if (cl_rc == -2) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"duplicate or oversized Content-Length\"}");
    }
    if (cl_rc == 0) {
        long cl = 0;
        if (tul_parse_int_strict(cl_hdr, 0L, 1048576L, &cl) != 0) {
            return write_http_response(http_out, http_cap, 400, "Bad Request",
                                       "application/json", NULL, "{\"error\":\"malformed Content-Length\"}");
        }
        if (cl > 16383L) {
            return write_http_response(http_out, http_cap, 413, "Payload Too Large",
                                       "application/json", NULL, "{\"error\":\"payload too large\"}");
        }
        if ((size_t)cl > body_avail) {
            return write_http_response(http_out, http_cap, 400, "Bad Request",
                                       "application/json", NULL, "{\"error\":\"incomplete HTTP body\"}");
        }
        body_len = (size_t)cl;
    }
    if (body_len == 0U || body_len >= 16384U) {
        return write_http_response(http_out, http_cap, (body_len >= 16384U) ? 413 : 400,
                                   (body_len >= 16384U) ? "Payload Too Large" : "Bad Request",
                                   "application/json", NULL, "{\"error\":\"empty or oversized JSON body\"}");
    }

    /* Optional HTTP Authorization: Bearer <token> mapped to TUL_MCP_TOKEN */
    char auth_hdr[512] = {0};
    int bearer_present = 0;
    const char *bearer = NULL;
    int auth_rc = parse_http_header_val(raw_req, hdr_len, "Authorization", auth_hdr, sizeof(auth_hdr));
    if (auth_rc == -2) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"invalid Authorization header\"}");
    }
    if (auth_rc == 0 && strncasecmp(auth_hdr, "Bearer", 6U) == 0 &&
        (auth_hdr[6] == ' ' || auth_hdr[6] == '\t' || auth_hdr[6] == '\0')) {
        bearer_present = 1;
        bearer = auth_hdr + 6U;
        while (*bearer == ' ' || *bearer == '\t') {
            bearer++;
        }
    }

    /* Optional per-user Cisco credential headers (never logged or stored) */
    const char *ise_hdr_name = getenv("ISE_CREDENTIAL_HEADER_NAME");
    if (!ise_hdr_name || ise_hdr_name[0] == '\0') {
        ise_hdr_name = "X-ISE-Authorization";
    }
    char ise_auth[320] = {0};
    const char *ise_auth_ptr = NULL;
    int ise_rc = parse_http_header_val(raw_req, hdr_len, ise_hdr_name, ise_auth, sizeof(ise_auth));
    if (ise_rc == -2) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"invalid ISE credential header\"}");
    }
    if (ise_rc == 0 && ise_auth[0] != '\0') {
        ise_auth_ptr = ise_auth;
    }

    char fmc_auth[320] = {0};
    const char *fmc_auth_ptr = NULL;
    int fmc_rc = parse_http_header_val(raw_req, hdr_len, "X-FMC-Authorization", fmc_auth, sizeof(fmc_auth));
    if (fmc_rc == -2) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"invalid FMC credential header\"}");
    }
    if (fmc_rc == 0 && fmc_auth[0] != '\0') {
        fmc_auth_ptr = fmc_auth;
    }

    char dnac_auth[320] = {0};
    const char *dnac_auth_ptr = NULL;
    int dnac_rc = parse_http_header_val(raw_req, hdr_len, "X-DNAC-Authorization", dnac_auth, sizeof(dnac_auth));
    if (dnac_rc == -2) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
        tul_secure_wipe(dnac_auth, sizeof(dnac_auth));
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"invalid DNAC credential header\"}");
    }
    if (dnac_rc == 0 && dnac_auth[0] != '\0') {
        dnac_auth_ptr = dnac_auth;
    }

    char meraki_key[256] = {0};
    const char *meraki_key_ptr = NULL;
    int mk_rc = parse_http_header_val(raw_req, hdr_len, "X-Meraki-API-Key", meraki_key, sizeof(meraki_key));
    if (mk_rc == -2) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
        tul_secure_wipe(dnac_auth, sizeof(dnac_auth));
        tul_secure_wipe(meraki_key, sizeof(meraki_key));
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"invalid Meraki API key header\"}");
    }
    if (mk_rc == 0 && meraki_key[0] != '\0') {
        meraki_key_ptr = meraki_key;
    }

    char *json_body = (char *)malloc(body_len + 1U);
    if (!json_body) {
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
        tul_secure_wipe(dnac_auth, sizeof(dnac_auth));
        tul_secure_wipe(meraki_key, sizeof(meraki_key));
        return -1;
    }
    memcpy(json_body, body, body_len);
    json_body[body_len] = '\0';

    char *rpc_resp = (char *)malloc(16384U);
    if (!rpc_resp) {
        tul_secure_wipe(json_body, body_len);
        free(json_body);
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
        tul_secure_wipe(ise_auth, sizeof(ise_auth));
        tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
        tul_secure_wipe(dnac_auth, sizeof(dnac_auth));
        tul_secure_wipe(meraki_key, sizeof(meraki_key));
        return -1;
    }
    rpc_resp[0] = '\0';
    int unauth = 0;
    int rc = handle_line_internal(json_body, bearer_present, bearer, ise_auth_ptr, fmc_auth_ptr,
                                  dnac_auth_ptr, meraki_key_ptr, rpc_resp, 16384U, &unauth);
    tul_secure_wipe(json_body, body_len);
    free(json_body);
    tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
    tul_secure_wipe(ise_auth, sizeof(ise_auth));
    tul_secure_wipe(fmc_auth, sizeof(fmc_auth));
    tul_secure_wipe(dnac_auth, sizeof(dnac_auth));
    tul_secure_wipe(meraki_key, sizeof(meraki_key));

    int out_n = -1;
    if (rc != 0) {
        out_n = write_http_response(http_out, http_cap, 500, "Internal Server Error",
                                    "application/json", NULL, "{\"error\":\"internal rpc error\"}");
    } else if (unauth) {
        out_n = write_http_response(http_out, http_cap, 401, "Unauthorized",
                                    "application/json", NULL, rpc_resp);
    } else if (rpc_resp[0] == '\0') {
        out_n = write_http_response(http_out, http_cap, 202, "Accepted",
                                    "application/json", "tul-netshell-local-v2", "");
    } else {
        out_n = write_http_response(http_out, http_cap, 200, "OK",
                                    "application/json", "tul-netshell-local-v2", rpc_resp);
    }
    free(rpc_resp);
    return out_n;
}

static int send_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int tul_mcp_serve_http(int port)
{
    if (port < 1 || port > 65535) {
        fprintf(stderr, "tul-netshell: invalid HTTP port %d\n", port);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = http_sig_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    g_http_stop = 0;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* strictly 127.0.0.1 */

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind 127.0.0.1");
        close(srv);
        return 1;
    }
    if (listen(srv, 16) != 0) {
        perror("listen");
        close(srv);
        return 1;
    }

    fprintf(stderr,
            "tul-netshell: MCP Streamable HTTP ready at http://127.0.0.1:%d/mcp (read-only, loopback-only)\n",
            port);
    fflush(stderr);

    char *req_buf = (char *)malloc(24576U);
    char *resp_buf = (char *)malloc(24576U);
    if (!req_buf || !resp_buf) {
        free(req_buf);
        free(resp_buf);
        close(srv);
        return 1;
    }

    while (!g_http_stop) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cli, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        size_t total = 0U;
        size_t expected_total = 0U;
        while (total + 1U < 24576U) {
            ssize_t n = recv(cli, req_buf + total, 24575U - total, 0);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            total += (size_t)n;
            req_buf[total] = '\0';

            const char *hend = find_bytes(req_buf, total, "\r\n\r\n", 4U);
            size_t sep = 4U;
            if (!hend) {
                hend = find_bytes(req_buf, total, "\n\n", 2U);
                sep = 2U;
            }
            if (hend) {
                if (expected_total == 0U) {
                    size_t hlen = (size_t)(hend - req_buf);
                    char cl_hdr[32] = {0};
                    long cl = 0L;
                    int cl_rc = parse_http_header_val(req_buf, hlen, "Content-Length", cl_hdr, sizeof(cl_hdr));
                    if (cl_rc == 0) {
                        if (tul_parse_int_strict(cl_hdr, 0L, 16383L, &cl) != 0) {
                            /* Malformed or oversized Content-Length: dispatch immediately for 400/413 */
                            break;
                        }
                    } else if (cl_rc == -2) {
                        break;
                    }
                    expected_total = hlen + sep + (size_t)cl;
                    if (expected_total > 24575U) {
                        break;
                    }
                }
                if (total >= expected_total) {
                    break;
                }
            }
        }

        if (total > 0U) {
            int out_len = tul_mcp_handle_http(req_buf, total, resp_buf, 24576U);
            if (out_len > 0) {
                (void)send_all(cli, resp_buf, (size_t)out_len);
            }
            tul_secure_wipe(req_buf, total);
        }
        close(cli);
    }

    free(req_buf);
    free(resp_buf);
    close(srv);
    return 0;
}


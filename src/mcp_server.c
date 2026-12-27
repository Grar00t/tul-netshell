#include "mcp_server.h"
#include "cisco_restconf.h"
#include "net_probe.h"
#include "os_bridge.h"
#include "tul_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal, strict JSON value extraction helpers for JSON-RPC 2.0 frames. */
static const char *find_json_key(const char *json, const char *key)
{
    if (!json || !key) return NULL;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        const char *after = p + strlen(pat);
        while (*after && isspace((unsigned char)*after)) ++after;
        if (*after == ':') {
            ++after;
            while (*after && isspace((unsigned char)*after)) ++after;
            return after;
        }
        p += strlen(pat);
    }
    return NULL;
}

static int extract_json_string(const char *json, const char *key, char *out, size_t cap)
{
    const char *v = find_json_key(json, key);
    if (!v || *v != '"' || !out || cap == 0U) return 0;
    ++v;
    size_t pos = 0U;
    while (*v && *v != '"' && pos + 1U < cap) {
        if (*v == '\\' && v[1]) {
            ++v;
            if (*v == 'n') out[pos++] = '\n';
            else if (*v == 'r') out[pos++] = '\r';
            else if (*v == 't') out[pos++] = '\t';
            else out[pos++] = *v;
        } else {
            out[pos++] = *v;
        }
        ++v;
    }
    if (*v != '"') return 0;
    out[pos] = '\0';
    return 1;
}

static int extract_json_id_raw(const char *json, char *out, size_t cap)
{
    const char *v = find_json_key(json, "id");
    if (!v || !out || cap < 8U) {
        if (out && cap >= 5U) strcpy(out, "null");
        return 0;
    }
    if (*v == '"') {
        size_t pos = 0U;
        out[pos++] = *v++;
        while (*v && *v != '"' && pos + 2U < cap) {
            if (*v == '\\' && v[1]) {
                out[pos++] = *v++;
            }
            out[pos++] = *v++;
        }
        if (*v == '"') out[pos++] = '"';
        out[pos] = '\0';
        return 1;
    }
    if (*v == '-' || isdigit((unsigned char)*v)) {
        size_t pos = 0U;
        while ((*v == '-' || isdigit((unsigned char)*v)) && pos + 1U < cap) {
            out[pos++] = *v++;
        }
        out[pos] = '\0';
        return 1;
    }
    strcpy(out, "null");
    return 0;
}

static int extract_json_bool(const char *json, const char *key, int default_val)
{
    const char *v = find_json_key(json, key);
    if (!v) return default_val;
    if (strncmp(v, "true", 4U) == 0) return 1;
    if (strncmp(v, "false", 5U) == 0) return 0;
    return default_val;
}

static int extract_json_int(const char *json, const char *key, int default_val)
{
    const char *v = find_json_key(json, key);
    if (!v || (!isdigit((unsigned char)*v) && *v != '-')) return default_val;
    return atoi(v);
}

static int ct_streq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    size_t la = strlen(a), lb = strlen(b);
    size_t maxl = (la > lb) ? la : lb;
    unsigned char diff = (unsigned char)(la != lb);
    for (size_t i = 0U; i < maxl; ++i) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0U;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0U;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0U;
}

static int mcp_auth_ok(const char *line)
{
    const char *req_tok = getenv("TUL_MCP_TOKEN");
    if (!req_tok || req_tok[0] == '\0') return 1;
    char got[256] = "";
    if (!extract_json_string(line, "auth_token", got, sizeof(got))) {
        return 0;
    }
    return ct_streq(req_tok, got);
}

static int wrap_tool_text(const char *id_raw, const char *text, int is_error, char *out, size_t cap)
{
    char *esc = (char *)malloc(cap);
    if (!esc) return -1;
    tul_json_escape(text, esc, cap);
    int n = snprintf(out, cap,
        "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":%s,"
        "\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]}}",
        id_raw, is_error ? "true" : "false", esc);
    free(esc);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap)
{
    if (!line || !resp_out || resp_cap < 256U) return -1;
    while (*line && isspace((unsigned char)*line)) ++line;
    if (*line == '\0') return 0;

    if (*line != '{') {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}");
        return 1;
    }

    char id_raw[64];
    int has_id = extract_json_id_raw(line, id_raw, sizeof(id_raw));

    char method[64];
    if (!extract_json_string(line, "method", method, sizeof(method))) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}",
                 id_raw);
        return 1;
    }

    /* Notifications have no id and require no response. */
    if (!has_id || strncmp(method, "notifications/", 14U) == 0) {
        return 0;
    }

    /* Optional local-client token gate (set TUL_MCP_TOKEN to lock MCP to an authorized local host). */
    if (!mcp_auth_ok(line)) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32001,\"message\":\"Unauthorized: valid TUL_MCP_TOKEN required\"}}",
                 id_raw);
        return 1;
    }

    if (strcmp(method, "initialize") == 0) {
        snprintf(resp_out, resp_cap,
            "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{"
            "\"protocolVersion\":\"2025-11-25\","
            "\"capabilities\":{\"tools\":{}},"
            "\"serverInfo\":{\"name\":\"tul-netshell\",\"version\":\"1.0.0\"}}}",
            id_raw);
        return 1;
    }

    if (strcmp(method, "ping") == 0) {
        snprintf(resp_out, resp_cap, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}", id_raw);
        return 1;
    }

    if (strcmp(method, "tools/list") == 0) {
        snprintf(resp_out, resp_cap,
            "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":["
            "{\"name\":\"tul_interfaces\",\"description\":\"Read-only local network interfaces and RX/TX counters\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"tul_routes\",\"description\":\"Read-only IPv4 routing table and default gateway\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"tul_sockets\",\"description\":\"Read-only active TCP/UDP sockets\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"tul_arp\",\"description\":\"Read-only ARP neighbor table\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"tul_nat_probe\",\"description\":\"Read-only SSDP/UPnP IGD and double-NAT probe with SHA-256 receipt\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
            "\"host\":{\"type\":\"string\"},\"include_external\":{\"type\":\"boolean\"}}}},"
            "{\"name\":\"tul_cisco_restconf\",\"description\":\"Read-only Cisco IOS-XE RESTCONF query (interfaces, interfaces-oper, routes, static-routes, static-route, hostname)\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"resource\":{\"type\":\"string\",\"enum\":[\"interfaces\",\"interfaces-oper\",\"routes\",\"static-routes\",\"static-route\",\"hostname\"]},\"prefix\":{\"type\":\"string\",\"description\":\"CIDR or dotted IPv4 prefix when resource=static-route\"},\"mask\":{\"type\":\"string\",\"description\":\"Optional dotted mask when prefix is not CIDR\"}},\"required\":[\"resource\"]}},"
            "{\"name\":\"tul_net_calc\",\"description\":\"CIDR subnet calculator, JA4 TLS fingerprint validator, and RFC 5635 RTBH / RFC 8955 FlowSpec preview\","
            "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\",\"enum\":[\"cidr\",\"ja4\",\"rtbh\",\"flowspec\"]},\"value\":{\"type\":\"string\"},\"proto\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\"}},\"required\":[\"op\",\"value\"]}}"
            "]}}",
            id_raw);
        return 1;
    }

    if (strcmp(method, "tools/call") == 0) {
        char tool[64];
        if (!extract_json_string(line, "name", tool, sizeof(tool))) {
            snprintf(resp_out, resp_cap,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Missing tool name\"}}",
                     id_raw);
            return 1;
        }
        char *payload = (char *)malloc(32768U);
        if (!payload) return -1;
        payload[0] = '\0';
        int is_err = 0;

        if (strcmp(tool, "tul_interfaces") == 0) {
            is_err = (tul_os_exec_readonly("interfaces", payload, 32768U) != 0);
        } else if (strcmp(tool, "tul_routes") == 0) {
            is_err = (tul_os_exec_readonly("routes", payload, 32768U) != 0);
        } else if (strcmp(tool, "tul_sockets") == 0) {
            is_err = (tul_os_exec_readonly("sockets", payload, 32768U) != 0);
        } else if (strcmp(tool, "tul_arp") == 0) {
            is_err = (tul_os_exec_readonly("arp", payload, 32768U) != 0);
        } else if (strcmp(tool, "tul_nat_probe") == 0) {
            char host[64] = "";
            (void)extract_json_string(line, "host", host, sizeof(host));
            int ext = extract_json_bool(line, "include_external", 0);
            is_err = (tul_net_probe_wan_opts(host[0] ? host : NULL, ext, payload, 32768U) != 0);
        } else if (strcmp(tool, "tul_cisco_restconf") == 0) {
            char res[64] = "";
            if (!extract_json_string(line, "resource", res, sizeof(res))) {
                snprintf(payload, 32768U, "{\"error\":\"missing resource\"}");
                is_err = 1;
            } else if (strcmp(res, "static-route") == 0) {
                char pfx[64] = "", msk[64] = "";
                (void)extract_json_string(line, "prefix", pfx, sizeof(pfx));
                (void)extract_json_string(line, "mask", msk, sizeof(msk));
                tul_cisco_cfg_t cfg;
                (void)tul_cisco_cfg_from_env(&cfg);
                is_err = (tul_cisco_query_static_route(&cfg, pfx, msk[0] ? msk : NULL, payload, 32768U, NULL) != 0);
            } else {
                tul_cisco_cfg_t cfg;
                (void)tul_cisco_cfg_from_env(&cfg);
                is_err = (tul_cisco_query(&cfg, res, payload, 32768U, NULL) != 0);
            }
        } else if (strcmp(tool, "tul_net_calc") == 0) {
            char op[32] = "", val[128] = "", proto[16] = "udp";
            if (!extract_json_string(line, "op", op, sizeof(op)) ||
                !extract_json_string(line, "value", val, sizeof(val))) {
                snprintf(payload, 32768U, "{\"error\":\"missing op or value\"}");
                is_err = 1;
            } else if (strcmp(op, "cidr") == 0) {
                tul_cidr_info_t c;
                if (tul_parse_cidr(val, &c)) {
                    char ns[16], ms[16], ws[16], bs[16], fs[16], ls[16];
                    tul_format_ipv4(c.network, ns); tul_format_ipv4(c.mask, ms);
                    tul_format_ipv4(c.wildcard, ws); tul_format_ipv4(c.broadcast, bs);
                    tul_format_ipv4(c.first_host, fs); tul_format_ipv4(c.last_host, ls);
                    snprintf(payload, 32768U,
                        "{\"cidr\":\"%s\",\"network\":\"%s\",\"mask\":\"%s\",\"wildcard\":\"%s\","
                        "\"broadcast\":\"%s\",\"first_host\":\"%s\",\"last_host\":\"%s\","
                        "\"usable_hosts\":%llu,\"scope\":\"%s\"}",
                        val, ns, ms, ws, bs, fs, ls,
                        (unsigned long long)c.usable_hosts, tul_ipv4_scope(c.network));
                } else {
                    snprintf(payload, 32768U, "{\"error\":\"invalid cidr\"}");
                    is_err = 1;
                }
            } else if (strcmp(op, "ja4") == 0) {
                tul_ja4_info_t j;
                if (tul_parse_ja4(val, &j)) {
                    snprintf(payload, 32768U,
                        "{\"valid\":true,\"proto\":\"%c\",\"tls\":\"%s\",\"sni\":\"%s\","
                        "\"ciphers\":%d,\"extensions\":%d,\"alpn\":\"%s\",\"hash_b\":\"%s\",\"hash_c\":\"%s\"}",
                        j.proto, j.tls_ver, (j.sni_mode == 'd') ? "domain" : "ip",
                        j.cipher_count, j.ext_count, j.alpn, j.hash_b, j.hash_c);
                } else {
                    snprintf(payload, 32768U, "{\"valid\":false,\"error\":\"invalid JA4 format\"}");
                    is_err = 1;
                }
            } else if (strcmp(op, "rtbh") == 0) {
                is_err = (tul_gen_rtbh_ios(val, "65535:666", payload, 32768U) != 0);
                if (is_err) snprintf(payload, 32768U, "{\"error\":\"invalid cidr for rtbh\"}");
            } else if (strcmp(op, "flowspec") == 0) {
                (void)extract_json_string(line, "proto", proto, sizeof(proto));
                int port = extract_json_int(line, "port", 0);
                is_err = (tul_gen_flowspec_ios(val, proto, port, payload, 32768U) != 0);
                if (is_err) snprintf(payload, 32768U, "{\"error\":\"invalid args for flowspec\"}");
            } else {
                snprintf(payload, 32768U, "{\"error\":\"unsupported op\"}");
                is_err = 1;
            }
        } else {
            free(payload);
            snprintf(resp_out, resp_cap,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Unknown tool\"}}",
                     id_raw);
            return 1;
        }

        int rc = wrap_tool_text(id_raw, payload, is_err, resp_out, resp_cap);
        free(payload);
        return rc;
    }

    snprintf(resp_out, resp_cap,
             "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",
             id_raw);
    return 1;
}

int tul_mcp_run_stdio(void)
{
    char line[8192];
    char *resp = (char *)malloc(65536U);
    if (!resp) return 1;
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        int rc = tul_mcp_handle_line(line, resp, 65536U);
        if (rc == 1) {
            fputs(resp, stdout);
            fputc('\n', stdout);
            fflush(stdout);
        }
    }
    free(resp);
    return 0;
}

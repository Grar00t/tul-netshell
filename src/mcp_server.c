#include "mcp_server.h"
#include "cisco_restconf.h"
#include "net_probe.h"
#include "os_bridge.h"
#include "tul_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int extract_json_str(const char *json, const char *key, char *out, size_t cap)
{
    if (!json || !key || !out || cap == 0) {
        return -1;
    }
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) {
        return -1;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') {
        p++;
    }
    if (*p != '"') {
        return -1;
    }
    p++;
    size_t j = 0;
    while (*p != '\0' && *p != '"' && j + 1U < cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
        }
        out[j++] = *p++;
    }
    out[j] = '\0';
    return (*p == '"') ? 0 : -1;
}

static int extract_json_int(const char *json, const char *key, int *out_val)
{
    if (!json || !key || !out_val) {
        return -1;
    }
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) {
        return -1;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') {
        p++;
    }
    if (*p != '-' && !isdigit((unsigned char)*p)) {
        return -1;
    }
    *out_val = (int)strtol(p, NULL, 10);
    return 0;
}

static void extract_json_id(const char *json, char *id_out, size_t cap)
{
    int iv = 0;
    char sv[64];
    if (extract_json_int(json, "id", &iv) == 0) {
        snprintf(id_out, cap, "%d", iv);
    } else if (extract_json_str(json, "id", sv, sizeof(sv)) == 0) {
        char esc[128];
        tul_json_escape(sv, esc, sizeof(esc));
        snprintf(id_out, cap, "\"%s\"", esc);
    } else {
        snprintf(id_out, cap, "null");
    }
}

static int check_auth_token(const char *line)
{
    const char *expected = getenv("TUL_MCP_TOKEN");
    if (!expected || expected[0] == '\0') {
        return 1;
    }
    char got[256];
    if (extract_json_str(line, "auth_token", got, sizeof(got)) != 0) {
        return 0;
    }
    return tul_ct_streq(expected, got);
}

static void format_tool_result(const char *id_json, const char *payload_text,
                               int is_err, char *resp_out, size_t resp_cap)
{
    char esc[12288];
    tul_json_escape(payload_text, esc, sizeof(esc));
    snprintf(resp_out, resp_cap,
             "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":%s,"
             "\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]}}",
             id_json, is_err ? "true" : "false", esc);
}

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap)
{
    if (!line || !resp_out || resp_cap == 0) {
        return -1;
    }
    char id_json[140];
    extract_json_id(line, id_json, sizeof(id_json));

    char method[64] = {0};
    if (extract_json_str(line, "method", method, sizeof(method)) != 0) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}",
                 id_json);
        return 0;
    }

    if (strcmp(method, "notifications/initialized") == 0) {
        resp_out[0] = '\0';
        return 0;
    }

    if (!check_auth_token(line)) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32001,\"message\":\"Unauthorized: invalid auth_token\"}}",
                 id_json);
        return 0;
    }

    if (strcmp(method, "initialize") == 0) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{"
                 "\"protocolVersion\":\"2025-11-25\","
                 "\"capabilities\":{\"tools\":{\"listChanged\":false}},"
                 "\"serverInfo\":{\"name\":\"tul-netshell\",\"version\":\"2.0.0\"}}}",
                 id_json);
        return 0;
    }

    if (strcmp(method, "tools/list") == 0) {
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":["
                 "{\"name\":\"tul_interfaces\",\"description\":\"Read Linux interfaces and RX/TX counters (read-only)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                 "{\"name\":\"tul_routes\",\"description\":\"Read Linux IPv4 routing table\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                 "{\"name\":\"tul_sockets\",\"description\":\"Read active TCP and UDP sockets\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                 "{\"name\":\"tul_arp\",\"description\":\"Read Linux ARP neighbor table\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                 "{\"name\":\"tul_nat_probe\",\"description\":\"Probe UPnP SSDP and CGNAT with SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"check_ext\":{\"type\":\"integer\"}}}},"
                 "{\"name\":\"tul_cisco_restconf\",\"description\":\"GET-only Cisco IOS-XE RESTCONF query (RFC 8040)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"resource\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"}},\"required\":[\"resource\"]}},"
                 "{\"name\":\"tul_net_calc\",\"description\":\"CIDR, JA4, S-RTBH, and BGP FlowSpec previews\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\"},\"target\":{\"type\":\"string\"}},\"required\":[\"op\",\"target\"]}},"
                 "{\"name\":\"tul_port_scan\",\"description\":\"Bounded non-blocking TCP port and banner scanner with SHA-256 receipt\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\"},\"ports\":{\"type\":\"string\"},\"timeout_ms\":{\"type\":\"integer\"}},\"required\":[\"target\",\"ports\"]}},"
                 "{\"name\":\"tul_path_diagnose\",\"description\":\"One-Shot Root Cause path correlation: Netlink route + RPF + optional IOS-XE RESTCONF\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\"},\"cisco_resource\":{\"type\":\"string\"}},\"required\":[\"target\"]}},"
                 "{\"name\":\"tul_acl_audit\",\"description\":\"Offline First-Match ACL dry-run and shadowed/broad rule detector\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"src_ip\":{\"type\":\"string\"},\"dst_ip\":{\"type\":\"string\"},\"proto\":{\"type\":\"string\"},\"dst_port\":{\"type\":\"integer\"},\"rules\":{\"type\":\"string\"}},\"required\":[\"src_ip\",\"dst_ip\",\"proto\",\"dst_port\",\"rules\"]}}"
                 "]}}",
                 id_json);
        return 0;
    }

    if (strcmp(method, "tools/call") == 0) {
        char tool[64] = {0};
        if (extract_json_str(line, "name", tool, sizeof(tool)) != 0) {
            format_tool_result(id_json, "Missing tool name", 1, resp_out, resp_cap);
            return 0;
        }
        char out[8192];
        int rc = -1;

        if (strcmp(tool, "tul_interfaces") == 0) {
            tul_iface_t ifs[TUL_MAX_IFACES];
            int n = 0;
            if (tul_get_ifaces(ifs, TUL_MAX_IFACES, &n) == 0) {
                size_t p = (size_t)snprintf(out, sizeof(out), "{\"count\":%d,\"interfaces\":[", n);
                for (int i = 0; i < n && p + 128U < sizeof(out); ++i) {
                    p += (size_t)snprintf(out + p, sizeof(out) - p,
                                          "%s{\"name\":\"%s\",\"ipv4\":\"%s\",\"up\":%s}",
                                          i ? "," : "", ifs[i].name, ifs[i].ipv4,
                                          ifs[i].up ? "true" : "false");
                }
                snprintf(out + p, sizeof(out) - p, "]}");
                rc = 0;
            }
        } else if (strcmp(tool, "tul_routes") == 0) {
            tul_route_t rt[TUL_MAX_ROUTES];
            int n = 0;
            if (tul_get_routes(rt, TUL_MAX_ROUTES, &n) == 0) {
                size_t p = (size_t)snprintf(out, sizeof(out), "{\"count\":%d,\"routes\":[", n);
                for (int i = 0; i < n && p + 128U < sizeof(out); ++i) {
                    p += (size_t)snprintf(out + p, sizeof(out) - p,
                                          "%s{\"iface\":\"%s\",\"dest\":\"%s\",\"gw\":\"%s\",\"mask\":\"%s\"}",
                                          i ? "," : "", rt[i].iface, rt[i].dest, rt[i].gateway, rt[i].mask);
                }
                snprintf(out + p, sizeof(out) - p, "]}");
                rc = 0;
            }
        } else if (strcmp(tool, "tul_sockets") == 0) {
            tul_socket_t sk[TUL_MAX_SOCKETS];
            int n = 0;
            if (tul_get_sockets(sk, TUL_MAX_SOCKETS, &n) == 0) {
                snprintf(out, sizeof(out), "{\"socket_count\":%d}", n);
                rc = 0;
            }
        } else if (strcmp(tool, "tul_arp") == 0) {
            tul_arp_t arp[TUL_MAX_ARP];
            int n = 0;
            if (tul_get_arp(arp, TUL_MAX_ARP, &n) == 0) {
                snprintf(out, sizeof(out), "{\"arp_count\":%d}", n);
                rc = 0;
            }
        } else if (strcmp(tool, "tul_nat_probe") == 0) {
            int ext = 0;
            (void)extract_json_int(line, "check_ext", &ext);
            rc = tul_probe_nat(NULL, ext != 0, out, sizeof(out), 1);
        } else if (strcmp(tool, "tul_cisco_restconf") == 0) {
            char res[64] = {0}, arg[64] = {0};
            if (extract_json_str(line, "resource", res, sizeof(res)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_cisco_query(res, arg[0] ? arg : NULL, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "Missing resource parameter");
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
                snprintf(out, sizeof(out), "Invalid op or target for tul_net_calc");
            }
        } else if (strcmp(tool, "tul_port_scan") == 0) {
            char target[64] = {0}, pspec[256] = {0};
            int tmo = 400;
            (void)extract_json_int(line, "timeout_ms", &tmo);
            if (extract_json_str(line, "target", target, sizeof(target)) == 0 &&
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
                snprintf(out, sizeof(out), "Invalid scan parameters");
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
                    char esc_c[4096];
                    tul_json_escape(cisco_buf, esc_c, sizeof(esc_c));
                    char raw_body[512];
                    snprintf(raw_body, sizeof(raw_body), "%s|%s|%s|%s|%d",
                             hop.dst_ip, hop.source, hop.oif_name, hop.gateway, hop.rpf_ok);
                    char sha[65];
                    tul_sha256_hex((const uint8_t *)raw_body, strlen(raw_body), sha);
                    snprintf(out, sizeof(out),
                             "{\"dst_ip\":\"%s\",\"route_source\":\"%s\",\"oif\":\"%s\","
                             "\"gateway\":\"%s\",\"table\":%u,\"rpf_ok\":%s,"
                             "\"cisco_state\":\"%s\",\"sha256\":\"%s\"}",
                             hop.dst_ip, hop.source, hop.oif_name, hop.gateway,
                             (unsigned)hop.table_id, hop.rpf_ok ? "true" : "false",
                             esc_c, sha);
                    rc = 0;
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "Path diagnosis failed");
            }
        } else if (strcmp(tool, "tul_acl_audit") == 0) {
            char sip[64] = {0}, dip[64] = {0}, proto[16] = {0}, rspec[2048] = {0};
            int dport = -1;
            if (extract_json_str(line, "src_ip", sip, sizeof(sip)) == 0 &&
                extract_json_str(line, "dst_ip", dip, sizeof(dip)) == 0 &&
                extract_json_str(line, "proto", proto, sizeof(proto)) == 0 &&
                extract_json_int(line, "dst_port", &dport) == 0 &&
                extract_json_str(line, "rules", rspec, sizeof(rspec)) == 0) {
                tul_acl_rule_t rules[TUL_MAX_ACL_RULES];
                int rcount = 0;
                tul_acl_audit_t aud;
                if (tul_parse_acl_rules(rspec, rules, TUL_MAX_ACL_RULES, &rcount) == 0 &&
                    tul_acl_audit_and_simulate(rules, rcount, sip, dip, proto, dport, &aud) == 0) {
                    snprintf(out, sizeof(out),
                             "{\"verdict\":\"%s\",\"matched_rule\":%d,\"reason\":\"%s\","
                             "\"broad_permits\":%d,\"shadowed_rules\":%d}",
                             aud.verdict_permit ? "permit" : "deny", aud.matched_index,
                             aud.verdict_reason, aud.broad_permit_count, aud.shadowed_count);
                    rc = 0;
                }
            }
            if (rc != 0) {
                snprintf(out, sizeof(out), "ACL audit failed");
            }
        } else {
            snprintf(out, sizeof(out), "Unknown tool: %s", tool);
        }

        format_tool_result(id_json, out, rc != 0, resp_out, resp_cap);
        return 0;
    }

    snprintf(resp_out, resp_cap,
             "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",
             id_json);
    return 0;
}

int tul_mcp_serve_stdio(void)
{
    char line[8192];
    char resp[16384];
    fprintf(stderr, "tul-netshell: MCP stdio server ready (read-only)\n");
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0U) {
            continue;
        }
        if (tul_mcp_handle_line(line, resp, sizeof(resp)) == 0 && resp[0] != '\0') {
            printf("%s\n", resp);
            fflush(stdout);
        }
    }
    return 0;
}


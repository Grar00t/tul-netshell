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
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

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

static int check_auth_token_ex(const char *line, const char *bearer_tok)
{
    const char *expected = getenv("TUL_MCP_TOKEN");
    if (!expected || expected[0] == '\0') {
        return 1;
    }
    if (bearer_tok && bearer_tok[0] != '\0' && tul_ct_streq(expected, bearer_tok)) {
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

static int handle_line_internal(const char *line, const char *bearer_tok,
                                const char *ise_auth_hdr, const char *fmc_auth_hdr,
                                const char *dnac_auth_hdr, const char *meraki_key_hdr,
                                char *resp_out, size_t resp_cap, int *out_unauth)
{
    if (out_unauth) {
        *out_unauth = 0;
    }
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

    if (strncmp(method, "notifications/", 14U) == 0) {
        resp_out[0] = '\0';
        return 0;
    }

    if (!check_auth_token_ex(line, bearer_tok)) {
        if (out_unauth) {
            *out_unauth = 1;
        }
        snprintf(resp_out, resp_cap,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32001,\"message\":\"Unauthorized: invalid auth_token\"}}",
                 id_json);
        return 0;
    }

    if (strcmp(method, "ping") == 0) {
        snprintf(resp_out, resp_cap, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}", id_json);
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
        size_t pos = (size_t)snprintf(resp_out, resp_cap,
                                      "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[",
                                      id_json);
        for (int i = 0; k_tools[i] != NULL && pos + 8U < resp_cap; ++i) {
            int n = snprintf(resp_out + pos, resp_cap - pos, "%s%s", i ? "," : "", k_tools[i]);
            if (n < 0 || (size_t)n >= resp_cap - pos) {
                break;
            }
            pos += (size_t)n;
        }
        snprintf(resp_out + pos, resp_cap - pos, "]}}");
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
                snprintf(out, sizeof(out), "DNS lookup failed");
            }
        } else if (strcmp(tool, "tul_tls_inspect") == 0) {
            char host[256] = {0};
            int port = 443;
            int verify = 1;
            (void)extract_json_int(line, "port", &port);
            (void)extract_json_int(line, "verify", &verify);
            if (extract_json_str(line, "host", host, sizeof(host)) == 0) {
                rc = tul_probe_tls_cert(host, port, verify != 0, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out), "Missing host parameter");
            }
        } else if (strcmp(tool, "tul_cisco_ise") == 0) {
            char op[64] = {0}, arg[128] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_ise_query(op, arg[0] ? arg : NULL, ise_auth_hdr, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "Missing op parameter for tul_cisco_ise");
            }
        } else if (strcmp(tool, "tul_audit") == 0) {
            char target[256] = {0}, ports[256] = {0};
            int tmo = 350;
            (void)extract_json_int(line, "timeout_ms", &tmo);
            if (extract_json_str(line, "target", target, sizeof(target)) == 0) {
                (void)extract_json_str(line, "ports", ports, sizeof(ports));
                rc = tul_run_target_audit(target, ports[0] ? ports : NULL, tmo, out, sizeof(out), 1);
            } else {
                snprintf(out, sizeof(out), "Missing target parameter for tul_audit");
            }
        } else if (strcmp(tool, "tul_netconf") == 0) {
            char op[32] = {0}, flt[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "filter", flt, sizeof(flt));
                rc = tul_netconf_query(op, flt[0] ? flt : NULL, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out), "Missing op parameter for tul_netconf");
            }
        } else if (strcmp(tool, "tul_cisco_cli_show") == 0) {
            char cmd[128] = {0};
            if (extract_json_str(line, "command", cmd, sizeof(cmd)) == 0) {
                rc = tul_cisco_cli_show(cmd, out, sizeof(out));
            } else {
                snprintf(out, sizeof(out), "Missing command parameter for tul_cisco_cli_show");
            }
        } else if (strcmp(tool, "tul_cisco_fmc") == 0) {
            char op[64] = {0}, arg[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_fmc_query(op, arg[0] ? arg : NULL, fmc_auth_hdr, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "Missing op parameter for tul_cisco_fmc");
            }
        } else if (strcmp(tool, "tul_cisco_support") == 0) {
            char op[32] = {0}, arg[64] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0 &&
                extract_json_str(line, "arg", arg, sizeof(arg)) == 0) {
                long code = 0;
                rc = tul_support_query(op, arg, out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "Missing op or arg parameter for tul_cisco_support");
            }
        } else if (strcmp(tool, "tul_cisco_cloud") == 0) {
            char op[32] = {0}, arg[96] = {0};
            if (extract_json_str(line, "op", op, sizeof(op)) == 0) {
                (void)extract_json_str(line, "arg", arg, sizeof(arg));
                long code = 0;
                rc = tul_cloud_query(op, arg[0] ? arg : NULL, dnac_auth_hdr, meraki_key_hdr,
                                     out, sizeof(out), &code);
            } else {
                snprintf(out, sizeof(out), "Missing op parameter for tul_cisco_cloud");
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

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap)
{
    return handle_line_internal(line, NULL, NULL, NULL, NULL, NULL, resp_out, resp_cap, NULL);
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

/* ---- Pure C99 MCP Streamable HTTP (2025-11-25) on 127.0.0.1 ---- */

static volatile sig_atomic_t g_http_stop = 0;

static void http_sig_handler(int sig)
{
    (void)sig;
    g_http_stop = 1;
}

static int parse_http_header_val(const char *headers, size_t hdr_len,
                                 const char *name, char *out, size_t cap)
{
    size_t nlen = strlen(name);
    const char *p = headers;
    const char *end = headers + hdr_len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = eol ? (size_t)(eol - p) : (size_t)(end - p);
        while (line_len > 0 && (p[line_len - 1U] == '\r' || p[line_len - 1U] == '\n')) {
            line_len--;
        }
        if (line_len > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1U;
            size_t vlen = line_len - nlen - 1U;
            while (vlen > 0 && (*v == ' ' || *v == '\t')) {
                v++;
                vlen--;
            }
            if (vlen >= cap) {
                vlen = cap - 1U;
            }
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return 0;
        }
        if (!eol) {
            break;
        }
        p = eol + 1;
    }
    return -1;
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
    if (!raw_req || raw_len == 0 || !http_out || http_cap < 512U) {
        return -1;
    }

    const char *hdr_end = strstr(raw_req, "\r\n\r\n");
    size_t sep_len = 4U;
    if (!hdr_end) {
        hdr_end = strstr(raw_req, "\n\n");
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
    if (sscanf(raw_req, "%15s %127s", method, path) != 2) {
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

    char cl_hdr[32] = {0};
    size_t body_len = body_avail;
    if (parse_http_header_val(raw_req, hdr_len, "Content-Length", cl_hdr, sizeof(cl_hdr)) == 0) {
        long cl = strtol(cl_hdr, NULL, 10);
        if (cl < 0 || cl > 65535L) {
            return write_http_response(http_out, http_cap, 413, "Payload Too Large",
                                       "application/json", NULL, "{\"error\":\"payload too large\"}");
        }
        if ((size_t)cl <= body_avail) {
            body_len = (size_t)cl;
        }
    }
    if (body_len == 0U || body_len >= 16384U) {
        return write_http_response(http_out, http_cap, 400, "Bad Request",
                                   "application/json", NULL, "{\"error\":\"empty or oversized JSON body\"}");
    }

    char *json_body = (char *)malloc(body_len + 1U);
    if (!json_body) {
        return -1;
    }
    memcpy(json_body, body, body_len);
    json_body[body_len] = '\0';

    /* Optional HTTP Authorization: Bearer <token> mapped to TUL_MCP_TOKEN */
    char auth_hdr[300] = {0};
    const char *bearer = NULL;
    if (parse_http_header_val(raw_req, hdr_len, "Authorization", auth_hdr, sizeof(auth_hdr)) == 0 &&
        strncasecmp(auth_hdr, "Bearer ", 7U) == 0) {
        bearer = auth_hdr + 7U;
        while (*bearer == ' ' || *bearer == '\t') {
            bearer++;
        }
    }

    /* Optional per-user Cisco ISE credential header (never logged or stored) */
    const char *ise_hdr_name = getenv("ISE_CREDENTIAL_HEADER_NAME");
    if (!ise_hdr_name || ise_hdr_name[0] == '\0') {
        ise_hdr_name = "X-ISE-Authorization";
    }
    char ise_auth[320] = {0};
    const char *ise_auth_ptr = NULL;
    if (parse_http_header_val(raw_req, hdr_len, ise_hdr_name, ise_auth, sizeof(ise_auth)) == 0 &&
        ise_auth[0] != '\0') {
        ise_auth_ptr = ise_auth;
    }

    char fmc_auth[320] = {0};
    const char *fmc_auth_ptr = NULL;
    if (parse_http_header_val(raw_req, hdr_len, "X-FMC-Authorization", fmc_auth, sizeof(fmc_auth)) == 0 &&
        fmc_auth[0] != '\0') {
        fmc_auth_ptr = fmc_auth;
    }

    char dnac_auth[320] = {0};
    const char *dnac_auth_ptr = NULL;
    if (parse_http_header_val(raw_req, hdr_len, "X-DNAC-Authorization", dnac_auth, sizeof(dnac_auth)) == 0 &&
        dnac_auth[0] != '\0') {
        dnac_auth_ptr = dnac_auth;
    }

    char meraki_key[256] = {0};
    const char *meraki_key_ptr = NULL;
    if (parse_http_header_val(raw_req, hdr_len, "X-Meraki-API-Key", meraki_key, sizeof(meraki_key)) == 0 &&
        meraki_key[0] != '\0') {
        meraki_key_ptr = meraki_key;
    }

    char *rpc_resp = (char *)malloc(16384U);
    if (!rpc_resp) {
        free(json_body);
        return -1;
    }
    rpc_resp[0] = '\0';
    int unauth = 0;
    int rc = handle_line_internal(json_body, bearer, ise_auth_ptr, fmc_auth_ptr,
                                  dnac_auth_ptr, meraki_key_ptr, rpc_resp, 16384U, &unauth);
    free(json_body);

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
            if (n <= 0) {
                break;
            }
            total += (size_t)n;
            req_buf[total] = '\0';

            const char *hend = strstr(req_buf, "\r\n\r\n");
            size_t sep = 4U;
            if (!hend) {
                hend = strstr(req_buf, "\n\n");
                sep = 2U;
            }
            if (hend) {
                if (expected_total == 0U) {
                    size_t hlen = (size_t)(hend - req_buf);
                    char cl_hdr[32] = {0};
                    long cl = 0;
                    if (parse_http_header_val(req_buf, hlen, "Content-Length", cl_hdr, sizeof(cl_hdr)) == 0) {
                        cl = strtol(cl_hdr, NULL, 10);
                        if (cl < 0 || cl > 20000L) {
                            cl = 0;
                        }
                    }
                    expected_total = hlen + sep + (size_t)cl;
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
        }
        close(cli);
    }

    free(req_buf);
    free(resp_buf);
    close(srv);
    return 0;
}


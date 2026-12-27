#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0U) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void proc_hex_ipv4_to_str(uint32_t le_ip, char out[16])
{
    /* /proc/net/{route,tcp,udp} stores IPv4 in little-endian host byte order on x86. */
    struct in_addr addr;
    addr.s_addr = le_ip;
    const char *res = inet_ntop(AF_INET, &addr, out, 16);
    if (!res) copy_str(out, 16U, "0.0.0.0");
}

static const char *linux_tcp_state_name(unsigned st)
{
    switch (st) {
    case 0x01U: return "ESTABLISHED";
    case 0x02U: return "SYN_SENT";
    case 0x03U: return "SYN_RECV";
    case 0x04U: return "FIN_WAIT1";
    case 0x05U: return "FIN_WAIT2";
    case 0x06U: return "TIME_WAIT";
    case 0x07U: return "CLOSE";
    case 0x08U: return "CLOSE_WAIT";
    case 0x09U: return "LAST_ACK";
    case 0x0AU: return "LISTEN";
    case 0x0BU: return "CLOSING";
    default:    return "UNKNOWN";
    }
}

static char *read_whole_file(const char *path, size_t max_bytes)
{
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    size_t cap = 4096U;
    size_t len = 0U;
    char *buf = (char *)malloc(cap);
    if (!buf) { fclose(f); return NULL; }
    for (;;) {
        if (len + 1024U >= cap) {
            if (cap >= max_bytes) break;
            size_t ncap = cap * 2U;
            if (ncap > max_bytes) ncap = max_bytes;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) { free(buf); fclose(f); return NULL; }
            buf = nb;
            cap = ncap;
        }
        size_t got = fread(buf + len, 1U, cap - len - 1U, f);
        len += got;
        if (got == 0U) break;
    }
    buf[len] = '\0';
    fclose(f);
    return buf;
}

size_t tul_parse_proc_route_text(const char *text, tul_route_t *out, size_t max_count)
{
    if (!text || !out || max_count == 0U) return 0U;
    size_t count = 0U;
    const char *p = text;
    /* Skip header line */
    const char *nl = strchr(p, '\n');
    if (!nl) return 0U;
    p = nl + 1;

    while (*p && count < max_count) {
        const char *end = strchr(p, '\n');
        size_t l = end ? (size_t)(end - p) : strlen(p);
        char line[256];
        if (l >= sizeof(line)) l = sizeof(line) - 1U;
        memcpy(line, p, l);
        line[l] = '\0';
        p = end ? end + 1 : p + l;

        char iface[32];
        unsigned long dest = 0UL, gw = 0UL, flags = 0UL, mask = 0UL;
        int refcnt = 0, use = 0, metric = 0;
        int parsed = sscanf(line, "%31s %lx %lx %lx %d %d %d %lx",
                            iface, &dest, &gw, &flags, &refcnt, &use, &metric, &mask);
        if (parsed == 8) {
            tul_route_t *r = &out[count++];
            memset(r, 0, sizeof(*r));
            copy_str(r->iface, sizeof(r->iface), iface);
            proc_hex_ipv4_to_str((uint32_t)dest, r->dest);
            proc_hex_ipv4_to_str((uint32_t)gw, r->gateway);
            proc_hex_ipv4_to_str((uint32_t)mask, r->mask);
            r->flags = (unsigned)flags;
            r->metric = metric;
            r->is_default = (dest == 0UL && mask == 0UL && (flags & 0x2UL) != 0UL) ? 1 : 0;
        }
    }
    return count;
}

size_t tul_parse_proc_net_text(const char *text, const char *proto, tul_socket_t *out, size_t max_count)
{
    if (!text || !proto || !out || max_count == 0U) return 0U;
    size_t count = 0U;
    const char *p = text;
    const char *nl = strchr(p, '\n');
    if (!nl) return 0U;
    p = nl + 1;

    while (*p && count < max_count) {
        const char *end = strchr(p, '\n');
        size_t l = end ? (size_t)(end - p) : strlen(p);
        char line[256];
        if (l >= sizeof(line)) l = sizeof(line) - 1U;
        memcpy(line, p, l);
        line[l] = '\0';
        p = end ? end + 1 : p + l;

        unsigned sl = 0U, lport = 0U, rport = 0U, st = 0U;
        unsigned long lip = 0UL, rip = 0UL, txq = 0UL, rxq = 0UL, tr = 0UL, tm = 0UL, retr = 0UL, uid = 0UL, tout = 0UL, inode = 0UL;
        int parsed = sscanf(line, " %u: %lx:%x %lx:%x %x %lx:%lx %lx:%lx %lx %lu %lu %lu",
                            &sl, &lip, &lport, &rip, &rport, &st,
                            &txq, &rxq, &tr, &tm, &retr, &uid, &tout, &inode);
        if (parsed >= 6) {
            tul_socket_t *s = &out[count++];
            memset(s, 0, sizeof(*s));
            copy_str(s->proto, sizeof(s->proto), proto);
            proc_hex_ipv4_to_str((uint32_t)lip, s->local_ip);
            s->local_port = (uint16_t)lport;
            proc_hex_ipv4_to_str((uint32_t)rip, s->remote_ip);
            s->remote_port = (uint16_t)rport;
            if (strcmp(proto, "UDP") == 0) {
                copy_str(s->state, sizeof(s->state), (st == 0x07U) ? "UNCONN" : "ESTAB");
            } else {
                copy_str(s->state, sizeof(s->state), linux_tcp_state_name(st));
            }
            s->inode = (parsed >= 14) ? (uint64_t)inode : 0ULL;
        }
    }
    return count;
}

size_t tul_parse_proc_arp_text(const char *text, tul_arp_t *out, size_t max_count)
{
    if (!text || !out || max_count == 0U) return 0U;
    size_t count = 0U;
    const char *p = text;
    const char *nl = strchr(p, '\n');
    if (!nl) return 0U;
    p = nl + 1;

    while (*p && count < max_count) {
        const char *end = strchr(p, '\n');
        size_t l = end ? (size_t)(end - p) : strlen(p);
        char line[256];
        if (l >= sizeof(line)) l = sizeof(line) - 1U;
        memcpy(line, p, l);
        line[l] = '\0';
        p = end ? end + 1 : p + l;

        char ip[32], hw[16], fl[16], mac[32], mask[32], dev[32];
        if (sscanf(line, "%31s %15s %15s %31s %31s %31s", ip, hw, fl, mac, mask, dev) == 6) {
            if (!tul_validate_ipv4(ip)) continue;
            tul_arp_t *a = &out[count++];
            memset(a, 0, sizeof(*a));
            copy_str(a->ip, sizeof(a->ip), ip);
            copy_str(a->mac, sizeof(a->mac), mac);
            copy_str(a->iface, sizeof(a->iface), dev);
            a->flags = (unsigned)strtoul(fl, NULL, 0);
        }
    }
    return count;
}

static void load_proc_net_dev_stats(tul_iface_t *ifaces, size_t count)
{
    char *text = read_whole_file("/proc/net/dev", 65536U);
    if (!text) return;
    const char *p = text;
    for (int skip = 0; skip < 2 && p; ++skip) {
        const char *nl = strchr(p, '\n');
        p = nl ? nl + 1 : NULL;
    }
    while (p && *p) {
        const char *end = strchr(p, '\n');
        size_t l = end ? (size_t)(end - p) : strlen(p);
        char line[256];
        if (l >= sizeof(line)) l = sizeof(line) - 1U;
        memcpy(line, p, l);
        line[l] = '\0';
        p = end ? end + 1 : p + l;

        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *name = line;
        while (*name && isspace((unsigned char)*name)) ++name;
        unsigned long long rx_b = 0ULL, rx_p = 0ULL, d1, d2, d3, d4, d5, d6;
        unsigned long long tx_b = 0ULL, tx_p = 0ULL;
        if (sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &rx_b, &rx_p, &d1, &d2, &d3, &d4, &d5, &d6, &tx_b, &tx_p) >= 10) {
            for (size_t i = 0U; i < count; ++i) {
                if (strcmp(ifaces[i].name, name) == 0) {
                    ifaces[i].rx_bytes = (uint64_t)rx_b;
                    ifaces[i].rx_packets = (uint64_t)rx_p;
                    ifaces[i].tx_bytes = (uint64_t)tx_b;
                    ifaces[i].tx_packets = (uint64_t)tx_p;
                }
            }
        }
    }
    free(text);
}

static int mask_to_prefix(uint32_t host_mask)
{
    int p = 0;
    for (int i = 31; i >= 0; --i) {
        if ((host_mask & (1U << i)) != 0U) ++p;
        else break;
    }
    return p;
}

size_t tul_os_list_ifaces(tul_iface_t *out, size_t max_count)
{
    if (!out || max_count == 0U) return 0U;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0U;

    size_t count = 0U;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        /* Find or add entry by name */
        size_t idx = count;
        for (size_t i = 0U; i < count; ++i) {
            if (strcmp(out[i].name, ifa->ifa_name) == 0) { idx = i; break; }
        }
        if (idx == count) {
            if (count >= max_count) continue;
            memset(&out[idx], 0, sizeof(out[idx]));
            copy_str(out[idx].name, sizeof(out[idx].name), ifa->ifa_name);
            copy_str(out[idx].ipv4, sizeof(out[idx].ipv4), "-");
            copy_str(out[idx].netmask, sizeof(out[idx].netmask), "-");
            out[idx].is_up = (ifa->ifa_flags & IFF_UP) ? 1 : 0;
            out[idx].is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) ? 1 : 0;
            ++count;
        }
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
            inet_ntop(AF_INET, &sin->sin_addr, out[idx].ipv4, sizeof(out[idx].ipv4));
            if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
                const struct sockaddr_in *nm = (const struct sockaddr_in *)(const void *)ifa->ifa_netmask;
                inet_ntop(AF_INET, &nm->sin_addr, out[idx].netmask, sizeof(out[idx].netmask));
                out[idx].prefix = mask_to_prefix(ntohl(nm->sin_addr.s_addr));
            }
        }
    }
    freeifaddrs(ifap);
    load_proc_net_dev_stats(out, count);
    return count;
}

size_t tul_os_list_routes(tul_route_t *out, size_t max_count)
{
    char *text = read_whole_file("/proc/net/route", 65536U);
    if (!text) return 0U;
    size_t n = tul_parse_proc_route_text(text, out, max_count);
    free(text);
    return n;
}

size_t tul_os_list_sockets(tul_socket_t *out, size_t max_count)
{
    if (!out || max_count == 0U) return 0U;
    size_t total = 0U;
    char *tcp = read_whole_file("/proc/net/tcp", 131072U);
    if (tcp) {
        total += tul_parse_proc_net_text(tcp, "TCP", out + total, max_count - total);
        free(tcp);
    }
    if (total < max_count) {
        char *udp = read_whole_file("/proc/net/udp", 131072U);
        if (udp) {
            total += tul_parse_proc_net_text(udp, "UDP", out + total, max_count - total);
            free(udp);
        }
    }
    return total;
}

size_t tul_os_list_arp(tul_arp_t *out, size_t max_count)
{
    char *text = read_whole_file("/proc/net/arp", 65536U);
    if (!text) return 0U;
    size_t n = tul_parse_proc_arp_text(text, out, max_count);
    free(text);
    return n;
}

int tul_os_get_telemetry(tul_telemetry_t *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (gethostname(out->hostname, sizeof(out->hostname) - 1U) != 0) {
        copy_str(out->hostname, sizeof(out->hostname), "unknown");
    }
    struct utsname u;
    if (uname(&u) == 0) {
        snprintf(out->os_name, sizeof(out->os_name), "%.16s %.28s (%.12s)", u.sysname, u.release, u.machine);
    } else {
        copy_str(out->os_name, sizeof(out->os_name), "Linux");
    }
    out->uid = (unsigned)getuid();
    struct passwd *pw = getpwuid(getuid());
    copy_str(out->user, sizeof(out->user), pw ? pw->pw_name : "user");
    copy_str(out->primary_iface, sizeof(out->primary_iface), "-");
    copy_str(out->local_ip, sizeof(out->local_ip), "-");
    copy_str(out->default_gw, sizeof(out->default_gw), "-");

    tul_route_t routes[TUL_MAX_ROUTES];
    size_t nr = tul_os_list_routes(routes, TUL_MAX_ROUTES);
    for (size_t i = 0U; i < nr; ++i) {
        if (routes[i].is_default) {
            copy_str(out->default_gw, sizeof(out->default_gw), routes[i].gateway);
            copy_str(out->primary_iface, sizeof(out->primary_iface), routes[i].iface);
            break;
        }
    }
    tul_iface_t ifaces[TUL_MAX_IFACES];
    size_t ni = tul_os_list_ifaces(ifaces, TUL_MAX_IFACES);
    for (size_t i = 0U; i < ni; ++i) {
        if (strcmp(ifaces[i].name, out->primary_iface) == 0 && strcmp(ifaces[i].ipv4, "-") != 0) {
            copy_str(out->local_ip, sizeof(out->local_ip), ifaces[i].ipv4);
            break;
        }
    }
    if (strcmp(out->local_ip, "-") == 0) {
        for (size_t i = 0U; i < ni; ++i) {
            if (!ifaces[i].is_loopback && ifaces[i].is_up && strcmp(ifaces[i].ipv4, "-") != 0) {
                copy_str(out->primary_iface, sizeof(out->primary_iface), ifaces[i].name);
                copy_str(out->local_ip, sizeof(out->local_ip), ifaces[i].ipv4);
                break;
            }
        }
    }
    return 0;
}

static size_t append_fmt(char *buf, size_t pos, size_t cap, const char *s)
{
    if (!buf || pos >= cap) return pos;
    size_t n = strlen(s);
    if (pos + n >= cap) n = cap - pos - 1U;
    memcpy(buf + pos, s, n);
    buf[pos + n] = '\0';
    return pos + n;
}

int tul_os_exec_readonly(const char *cmd_id, char *out, size_t out_cap)
{
    if (!cmd_id || !out || out_cap < 32U) return -1;
    out[0] = '\0';
    size_t pos = 0U;
    char tmp[512];

    if (strcmp(cmd_id, "summary") == 0) {
        tul_telemetry_t t;
        tul_os_get_telemetry(&t);
        char eh[128], eo[128], eu[128];
        tul_json_escape(t.hostname, eh, sizeof(eh));
        tul_json_escape(t.os_name, eo, sizeof(eo));
        tul_json_escape(t.user, eu, sizeof(eu));
        snprintf(out, out_cap,
            "{\"hostname\":\"%s\",\"os\":\"%s\",\"user\":\"%s\",\"uid\":%u,"
            "\"primary_iface\":\"%s\",\"local_ip\":\"%s\",\"default_gw\":\"%s\"}",
            eh, eo, eu, t.uid, t.primary_iface, t.local_ip, t.default_gw);
        return 0;
    }

    if (strcmp(cmd_id, "interfaces") == 0) {
        tul_iface_t ifaces[TUL_MAX_IFACES];
        size_t n = tul_os_list_ifaces(ifaces, TUL_MAX_IFACES);
        pos = append_fmt(out, pos, out_cap, "{\"interfaces\":[");
        for (size_t i = 0U; i < n; ++i) {
            snprintf(tmp, sizeof(tmp),
                "%s{\"name\":\"%.31s\",\"ipv4\":\"%.15s\",\"prefix\":%d,\"up\":%s,"
                "\"rx_bytes\":%llu,\"tx_bytes\":%llu}",
                i ? "," : "", ifaces[i].name, ifaces[i].ipv4, ifaces[i].prefix,
                ifaces[i].is_up ? "true" : "false",
                (unsigned long long)ifaces[i].rx_bytes,
                (unsigned long long)ifaces[i].tx_bytes);
            pos = append_fmt(out, pos, out_cap, tmp);
        }
        append_fmt(out, pos, out_cap, "]}");
        return 0;
    }

    if (strcmp(cmd_id, "routes") == 0) {
        tul_route_t routes[TUL_MAX_ROUTES];
        size_t n = tul_os_list_routes(routes, TUL_MAX_ROUTES);
        pos = append_fmt(out, pos, out_cap, "{\"routes\":[");
        for (size_t i = 0U; i < n; ++i) {
            snprintf(tmp, sizeof(tmp),
                "%s{\"iface\":\"%.31s\",\"dest\":\"%.15s\",\"gateway\":\"%.15s\",\"mask\":\"%.15s\","
                "\"metric\":%d,\"default\":%s}",
                i ? "," : "", routes[i].iface, routes[i].dest, routes[i].gateway,
                routes[i].mask, routes[i].metric, routes[i].is_default ? "true" : "false");
            pos = append_fmt(out, pos, out_cap, tmp);
        }
        append_fmt(out, pos, out_cap, "]}");
        return 0;
    }

    if (strcmp(cmd_id, "sockets") == 0) {
        tul_socket_t socks[TUL_MAX_SOCKETS];
        size_t n = tul_os_list_sockets(socks, TUL_MAX_SOCKETS);
        pos = append_fmt(out, pos, out_cap, "{\"sockets\":[");
        for (size_t i = 0U; i < n; ++i) {
            snprintf(tmp, sizeof(tmp),
                "%s{\"proto\":\"%.7s\",\"local\":\"%.15s:%u\",\"remote\":\"%.15s:%u\",\"state\":\"%.15s\"}",
                i ? "," : "", socks[i].proto, socks[i].local_ip, (unsigned)socks[i].local_port,
                socks[i].remote_ip, (unsigned)socks[i].remote_port, socks[i].state);
            pos = append_fmt(out, pos, out_cap, tmp);
        }
        append_fmt(out, pos, out_cap, "]}");
        return 0;
    }

    if (strcmp(cmd_id, "arp") == 0) {
        tul_arp_t entries[TUL_MAX_ARP];
        size_t n = tul_os_list_arp(entries, TUL_MAX_ARP);
        pos = append_fmt(out, pos, out_cap, "{\"arp\":[");
        for (size_t i = 0U; i < n; ++i) {
            snprintf(tmp, sizeof(tmp),
                "%s{\"ip\":\"%.15s\",\"mac\":\"%.19s\",\"iface\":\"%.31s\",\"flags\":%u}",
                i ? "," : "", entries[i].ip, entries[i].mac, entries[i].iface, entries[i].flags);
            pos = append_fmt(out, pos, out_cap, tmp);
        }
        append_fmt(out, pos, out_cap, "]}");
        return 0;
    }

    /* Anything outside the strict read-only allowlist is rejected. */
    return -1;
}

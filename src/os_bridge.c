#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <unistd.h>

static void proc_ipv4_hex_to_str(uint32_t le_val, char *buf, size_t cap)
{
    struct in_addr addr;
    addr.s_addr = le_val;
    if (!inet_ntop(AF_INET, &addr, buf, (socklen_t)cap)) {
        snprintf(buf, cap, "0.0.0.0");
    }
}

int tul_get_ifaces(tul_iface_t *out, int max_count, int *out_count)
{
    if (!out || max_count <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        return -1;
    }

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) {
            continue;
        }
        int idx = -1;
        for (int i = 0; i < *out_count; ++i) {
            if (strcmp(out[i].name, ifa->ifa_name) == 0) {
                idx = i;
                break;
            }
        }
        if (idx == -1) {
            if (*out_count >= max_count) {
                continue;
            }
            idx = (*out_count)++;
            memset(&out[idx], 0, sizeof(out[idx]));
            snprintf(out[idx].name, sizeof(out[idx].name), "%s", ifa->ifa_name);
            snprintf(out[idx].ipv4, sizeof(out[idx].ipv4), "none");
            out[idx].up = (ifa->ifa_flags & IFF_UP) ? 1 : 0;
        }
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
            inet_ntop(AF_INET, &sa->sin_addr, out[idx].ipv4, sizeof(out[idx].ipv4));
        }
    }
    freeifaddrs(ifap);

    FILE *fp = fopen("/proc/net/dev", "r");
    if (fp) {
        char line[512];
        int line_no = 0;
        while (fgets(line, sizeof(line), fp)) {
            if (++line_no <= 2) {
                continue;
            }
            char *colon = strchr(line, ':');
            if (!colon) {
                continue;
            }
            *colon = '\0';
            char *ifn = line;
            while (*ifn == ' ' || *ifn == '\t') {
                ifn++;
            }
            size_t iflen = strlen(ifn);
            while (iflen > 0U && (ifn[iflen - 1U] == ' ' || ifn[iflen - 1U] == '\t')) {
                ifn[--iflen] = '\0';
            }
            unsigned long long rxb = 0, rp = 0, re = 0, rd = 0, rf = 0, rfr = 0, rc = 0, rm = 0;
            unsigned long long txb = 0, tp = 0, te = 0, td = 0;
            int got = sscanf(colon + 1,
                             "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                             &rxb, &rp, &re, &rd, &rf, &rfr, &rc, &rm,
                             &txb, &tp, &te, &td);
            if (got >= 9) {
                for (int i = 0; i < *out_count; ++i) {
                    if (strcmp(out[i].name, ifn) == 0) {
                        out[i].rx_bytes = (uint64_t)rxb;
                        out[i].rx_packets = (uint64_t)rp;
                        out[i].rx_errors = (uint64_t)re;
                        out[i].rx_dropped = (uint64_t)rd;
                        out[i].tx_bytes = (uint64_t)txb;
                        if (got >= 12) {
                            out[i].tx_packets = (uint64_t)tp;
                            out[i].tx_errors = (uint64_t)te;
                            out[i].tx_dropped = (uint64_t)td;
                        }
                        break;
                    }
                }
            }
        }
        fclose(fp);
    }
    return 0;
}

int tul_get_routes(tul_route_t *out, int max_count, int *out_count)
{
    if (!out || max_count <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) {
        return -1;
    }
    char line[512];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) {
            first = 0;
            continue;
        }
        if (*out_count >= max_count) {
            break;
        }
        char ifn[32];
        unsigned int dst = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
        if (sscanf(line, "%31s %x %x %x %u %u %u %x",
                   ifn, &dst, &gw, &flags, &ref, &use, &metric, &mask) == 8) {
            tul_route_t *r = &out[(*out_count)++];
            memset(r, 0, sizeof(*r));
            snprintf(r->iface, sizeof(r->iface), "%s", ifn);
            proc_ipv4_hex_to_str((uint32_t)dst, r->dest, sizeof(r->dest));
            proc_ipv4_hex_to_str((uint32_t)gw, r->gateway, sizeof(r->gateway));
            proc_ipv4_hex_to_str((uint32_t)mask, r->mask, sizeof(r->mask));
            r->is_default = (dst == 0U && mask == 0U) ? 1 : 0;
        }
    }
    fclose(fp);
    return 0;
}

static const char *tcp_state_name(unsigned int st)
{
    switch (st) {
    case 1: return "ESTABLISHED";
    case 2: return "SYN_SENT";
    case 3: return "SYN_RECV";
    case 4: return "FIN_WAIT1";
    case 5: return "FIN_WAIT2";
    case 6: return "TIME_WAIT";
    case 7: return "CLOSE";
    case 8: return "CLOSE_WAIT";
    case 9: return "LAST_ACK";
    case 10: return "LISTEN";
    case 11: return "CLOSING";
    default: return "UNKNOWN";
    }
}

static void parse_proc_sock_file(const char *path, const char *proto,
                                 tul_socket_t *out, int max_count, int *out_count)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return;
    }
    char line[512];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) {
            first = 0;
            continue;
        }
        if (*out_count >= max_count) {
            break;
        }
        unsigned int sl = 0, la = 0, lp = 0, ra = 0, rp = 0, st = 0;
        if (sscanf(line, "%u: %x:%x %x:%x %x", &sl, &la, &lp, &ra, &rp, &st) == 6) {
            tul_socket_t *s = &out[(*out_count)++];
            char lbuf[32], rbuf[32];
            proc_ipv4_hex_to_str((uint32_t)la, lbuf, sizeof(lbuf));
            proc_ipv4_hex_to_str((uint32_t)ra, rbuf, sizeof(rbuf));
            snprintf(s->proto, sizeof(s->proto), "%s", proto);
            snprintf(s->local_addr, sizeof(s->local_addr), "%s:%u", lbuf, lp);
            snprintf(s->remote_addr, sizeof(s->remote_addr), "%s:%u", rbuf, rp);
            snprintf(s->state, sizeof(s->state), "%s", tcp_state_name(st));
        }
    }
    fclose(fp);
}

int tul_get_sockets(tul_socket_t *out, int max_count, int *out_count)
{
    if (!out || max_count <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    parse_proc_sock_file("/proc/net/tcp", "tcp", out, max_count, out_count);
    parse_proc_sock_file("/proc/net/udp", "udp", out, max_count, out_count);
    return 0;
}

int tul_get_arp(tul_arp_t *out, int max_count, int *out_count)
{
    if (!out || max_count <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) {
        return -1;
    }
    char line[512];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) {
            first = 0;
            continue;
        }
        if (*out_count >= max_count) {
            break;
        }
        char ip[32], hw[16], flags[16], mac[32], mask[16], dev[32];
        if (sscanf(line, "%31s %15s %15s %31s %15s %31s",
                   ip, hw, flags, mac, mask, dev) == 6) {
            tul_arp_t *a = &out[(*out_count)++];
            snprintf(a->ip, sizeof(a->ip), "%s", ip);
            snprintf(a->mac, sizeof(a->mac), "%s", mac);
            snprintf(a->iface, sizeof(a->iface), "%s", dev);
        }
    }
    fclose(fp);
    return 0;
}

int tul_get_summary(char *buf, size_t cap, int as_json)
{
    if (!buf || cap == 0) {
        return -1;
    }
    char host[128] = "unknown";
    if (gethostname(host, sizeof(host) - 1U) != 0) {
        snprintf(host, sizeof(host), "unknown");
    }
    host[sizeof(host) - 1U] = '\0';
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);
    const char *user = "unknown";
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_name) {
        user = pw->pw_name;
    }

    tul_route_t routes[TUL_MAX_ROUTES];
    int rcount = 0;
    const char *gw = "none";
    const char *pif = "none";
    if (tul_get_routes(routes, TUL_MAX_ROUTES, &rcount) == 0) {
        for (int i = 0; i < rcount; ++i) {
            if (routes[i].is_default) {
                gw = routes[i].gateway;
                pif = routes[i].iface;
                break;
            }
        }
    }

    if (as_json) {
        char e_host[256], e_sys[128], e_rel[128], e_user[128], e_pif[64], e_gw[64];
        tul_json_escape(host, e_host, sizeof(e_host));
        tul_json_escape(uts.sysname, e_sys, sizeof(e_sys));
        tul_json_escape(uts.release, e_rel, sizeof(e_rel));
        tul_json_escape(user, e_user, sizeof(e_user));
        tul_json_escape(pif, e_pif, sizeof(e_pif));
        tul_json_escape(gw, e_gw, sizeof(e_gw));
        snprintf(buf, cap,
                 "{\"host\":\"%s\",\"os\":\"%s %s\",\"user\":\"%s\","
                 "\"primary_iface\":\"%s\",\"gateway\":\"%s\"}",
                 e_host, e_sys, e_rel, e_user, e_pif, e_gw);
    } else {
        snprintf(buf, cap,
                 "Host:      %s\nOS:        %s %s\nUser:      %s\n"
                 "Interface: %s\nGateway:   %s",
                 host, uts.sysname, uts.release, user, pif, gw);
    }
    return 0;
}

static int netlink_route_lookup(uint32_t dst_net_order, tul_route_hop_t *out)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
        struct rtattr rta;
        uint32_t dst;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg) + RTA_LENGTH(sizeof(uint32_t)));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = 1U;
    req.rtm.rtm_family = AF_INET;
    req.rtm.rtm_dst_len = 32;
    req.rta.rta_type = RTA_DST;
    req.rta.rta_len = RTA_LENGTH(sizeof(uint32_t));
    req.dst = dst_net_order;

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }

    union {
        struct nlmsghdr align_hdr;
        uint8_t raw[4096];
    } resp;
    ssize_t n;
    do {
        n = recv(fd, resp.raw, sizeof(resp.raw), 0);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) {
        return -1;
    }

    struct nlmsghdr *nlh = &resp.align_hdr;
    if (!NLMSG_OK(nlh, (size_t)n) ||
        nlh->nlmsg_type != RTM_NEWROUTE ||
        nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) {
        return -1;
    }
    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
    int attrlen = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg)));
    out->table_id = rtm->rtm_table;
    snprintf(out->source, sizeof(out->source), "netlink");
    snprintf(out->gateway, sizeof(out->gateway), "direct");
    snprintf(out->pref_src, sizeof(out->pref_src), "0.0.0.0");
    snprintf(out->oif_name, sizeof(out->oif_name), "unknown");

    for (struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
        unsigned short rtype = (unsigned short)(rta->rta_type & NLA_TYPE_MASK);
        if (rtype == RTA_GATEWAY && RTA_PAYLOAD(rta) >= 4U) {
            struct in_addr g;
            memcpy(&g, RTA_DATA(rta), 4U);
            inet_ntop(AF_INET, &g, out->gateway, sizeof(out->gateway));
        } else if (rtype == RTA_PREFSRC && RTA_PAYLOAD(rta) >= 4U) {
            struct in_addr s;
            memcpy(&s, RTA_DATA(rta), 4U);
            inet_ntop(AF_INET, &s, out->pref_src, sizeof(out->pref_src));
        } else if (rtype == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(int)) {
            int oif = 0;
            memcpy(&oif, RTA_DATA(rta), sizeof(int));
            char ifname[IF_NAMESIZE];
            if (oif > 0 && if_indextoname((unsigned int)oif, ifname)) {
                snprintf(out->oif_name, sizeof(out->oif_name), "%s", ifname);
            }
        } else if (rtype == RTA_TABLE && RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
            memcpy(&out->table_id, RTA_DATA(rta), sizeof(uint32_t));
        }
    }
    out->found = 1;
    return 0;
}

int tul_route_lookup_v4(const char *dst_ip, tul_route_hop_t *out)
{
    if (!dst_ip || !out) {
        return -1;
    }
    uint32_t host_ip = 0;
    if (tul_parse_ipv4(dst_ip, &host_ip) != 0) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    snprintf(out->dst_ip, sizeof(out->dst_ip), "%s", dst_ip);
    uint32_t net_ip = htonl(host_ip);

    if (netlink_route_lookup(net_ip, out) == 0) {
        out->rpf_ok = (strcmp(out->oif_name, "unknown") != 0) ? 1 : 0;
        return 0;
    }

    tul_route_t routes[TUL_MAX_ROUTES];
    int rcount = 0;
    if (tul_get_routes(routes, TUL_MAX_ROUTES, &rcount) != 0) {
        return -1;
    }
    uint32_t best_mask = 0;
    int best_idx = -1;
    for (int i = 0; i < rcount; ++i) {
        uint32_t d = 0, m = 0;
        if (tul_parse_ipv4(routes[i].dest, &d) == 0 &&
            tul_parse_ipv4(routes[i].mask, &m) == 0) {
            if ((host_ip & m) == (d & m)) {
                if (best_idx == -1 || m >= best_mask) {
                    best_mask = m;
                    best_idx = i;
                }
            }
        }
    }
    if (best_idx == -1) {
        return -1;
    }
    out->found = 1;
    out->table_id = 254;
    out->rpf_ok = 1;
    snprintf(out->source, sizeof(out->source), "proc");
    snprintf(out->oif_name, sizeof(out->oif_name), "%s", routes[best_idx].iface);
    snprintf(out->gateway, sizeof(out->gateway), "%s",
             strcmp(routes[best_idx].gateway, "0.0.0.0") == 0 ? "direct" : routes[best_idx].gateway);
    snprintf(out->pref_src, sizeof(out->pref_src), "0.0.0.0");
    return 0;
}

/* ---- /proc/net/{snmp,netstat,softnet_stat} paired key-value parsers ---- */

static int read_proc_file(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2U) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    size_t n = fread(buf, 1, cap - 1U, fp);
    int io_err = ferror(fp);
    fclose(fp);
    buf[n] = '\0';
    return (!io_err && n > 0U) ? 0 : -1;
}

typedef void (*kv_sink_fn)(const char *section, const char *key, uint64_t val, void *ctx);

static int parse_proc_u64_token(const char *vt, uint64_t *out_val)
{
    if (!vt || vt[0] == '\0' || !out_val) {
        return -1;
    }
    if (vt[0] == '-') {
        /* Linux /proc/net/snmp emits signed -1 for Tcp: MaxConn; clamp valid negative ints to 0 */
        if (!isdigit((unsigned char)vt[1])) {
            return -1;
        }
        for (const char *q = vt + 1; *q != '\0'; ++q) {
            if (!isdigit((unsigned char)*q)) {
                return -1;
            }
        }
        *out_val = 0ULL;
        return 0;
    }
    for (const char *q = vt; *q != '\0'; ++q) {
        if (!isdigit((unsigned char)*q)) {
            return -1;
        }
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long parsed = strtoull(vt, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') {
        return -1;
    }
    *out_val = (uint64_t)parsed;
    return 0;
}

static int parse_paired_proc_table(const char *buf, kv_sink_fn sink, void *ctx)
{
    if (!buf || !sink) {
        return -1;
    }
    int pairs_found = 0;
    const char *p = buf;
    while (*p != '\0') {
        const char *nl1 = strchr(p, '\n');
        size_t len1 = nl1 ? (size_t)(nl1 - p) : strlen(p);
        const char *p2 = nl1 ? (nl1 + 1) : (p + len1);
        if (*p2 == '\0') {
            break;
        }
        const char *nl2 = strchr(p2, '\n');
        size_t len2 = nl2 ? (size_t)(nl2 - p2) : strlen(p2);

        const char *c1 = (const char *)memchr(p, ':', len1);
        const char *c2 = (const char *)memchr(p2, ':', len2);
        int matched = 0;
        if (c1 && c2) {
            size_t sl1 = (size_t)(c1 - p);
            size_t sl2 = (size_t)(c2 - p2);
            if (sl1 > 0U && sl1 == sl2 && sl1 < 31U && memcmp(p, p2, sl1) == 0) {
                char sec[32];
                memcpy(sec, p, sl1);
                sec[sl1] = '\0';

                size_t kl = len1 - sl1 - 1U;
                size_t vl = len2 - sl2 - 1U;
                char *kbuf = (char *)malloc(kl + 1U);
                char *vbuf = (char *)malloc(vl + 1U);
                if (!kbuf || !vbuf) {
                    free(kbuf);
                    free(vbuf);
                    return -1;
                }
                memcpy(kbuf, c1 + 1, kl);
                kbuf[kl] = '\0';
                memcpy(vbuf, c2 + 1, vl);
                vbuf[vl] = '\0';

                char *sk = NULL, *sv = NULL;
                char *kt = strtok_r(kbuf, " \t\r", &sk);
                char *vt = strtok_r(vbuf, " \t\r", &sv);
                int valid_vals = 0;
                while (kt && vt) {
                    uint64_t uval = 0ULL;
                    if (parse_proc_u64_token(vt, &uval) == 0) {
                        sink(sec, kt, uval, ctx);
                        valid_vals++;
                    }
                    kt = strtok_r(NULL, " \t\r", &sk);
                    vt = strtok_r(NULL, " \t\r", &sv);
                }
                free(kbuf);
                free(vbuf);
                if (valid_vals > 0) {
                    pairs_found++;
                    matched = 1;
                }
            }
        }
        /* On mismatch, advance by 1 line so a stray line cannot desynchronize subsequent pairs */
        p = matched ? (nl2 ? (nl2 + 1) : (p2 + len2)) : p2;
    }
    return (pairs_found > 0) ? 0 : -1;
}

static void snmp_sink(const char *sec, const char *key, uint64_t val, void *ctx)
{
    tul_snmp_stats_t *s = (tul_snmp_stats_t *)ctx;
    if (strcmp(sec, "Ip") == 0) {
        if (strcmp(key, "InReceives") == 0) s->ip_in_receives = val;
        else if (strcmp(key, "InHdrErrors") == 0) s->ip_in_hdr_errors = val;
        else if (strcmp(key, "InAddrErrors") == 0) s->ip_in_addr_errors = val;
        else if (strcmp(key, "ForwDatagrams") == 0) s->ip_forw_datagrams = val;
        else if (strcmp(key, "InDiscards") == 0) s->ip_in_discards = val;
        else if (strcmp(key, "OutDiscards") == 0) s->ip_out_discards = val;
        else if (strcmp(key, "OutNoRoutes") == 0) s->ip_out_no_routes = val;
    } else if (strcmp(sec, "Icmp") == 0) {
        if (strcmp(key, "InMsgs") == 0) s->icmp_in_msgs = val;
        else if (strcmp(key, "InErrors") == 0) s->icmp_in_errors = val;
        else if (strcmp(key, "OutMsgs") == 0) s->icmp_out_msgs = val;
    } else if (strcmp(sec, "Tcp") == 0) {
        if (strcmp(key, "ActiveOpens") == 0) s->tcp_active_opens = val;
        else if (strcmp(key, "PassiveOpens") == 0) s->tcp_passive_opens = val;
        else if (strcmp(key, "AttemptFails") == 0) s->tcp_attempt_fails = val;
        else if (strcmp(key, "EstabResets") == 0) s->tcp_estab_resets = val;
        else if (strcmp(key, "CurrEstab") == 0) s->tcp_curr_estab = val;
        else if (strcmp(key, "InSegs") == 0) s->tcp_in_segs = val;
        else if (strcmp(key, "OutSegs") == 0) s->tcp_out_segs = val;
        else if (strcmp(key, "RetransSegs") == 0) s->tcp_retrans_segs = val;
        else if (strcmp(key, "InErrs") == 0) s->tcp_in_errs = val;
        else if (strcmp(key, "OutRsts") == 0) s->tcp_out_rsts = val;
    } else if (strcmp(sec, "Udp") == 0) {
        if (strcmp(key, "InDatagrams") == 0) s->udp_in_datagrams = val;
        else if (strcmp(key, "NoPorts") == 0) s->udp_no_ports = val;
        else if (strcmp(key, "InErrors") == 0) s->udp_in_errors = val;
        else if (strcmp(key, "OutDatagrams") == 0) s->udp_out_datagrams = val;
        else if (strcmp(key, "RcvbufErrors") == 0) s->udp_rcvbuf_errors = val;
        else if (strcmp(key, "SndbufErrors") == 0) s->udp_sndbuf_errors = val;
    }
}

int tul_parse_snmp_buf(const char *buf, tul_snmp_stats_t *out)
{
    if (!buf || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    return parse_paired_proc_table(buf, snmp_sink, out);
}

int tul_get_snmp_stats(tul_snmp_stats_t *out)
{
    char *buf = (char *)malloc(32768U);
    if (!buf) {
        return -1;
    }
    int rc = read_proc_file("/proc/net/snmp", buf, 32768U);
    if (rc == 0) {
        rc = tul_parse_snmp_buf(buf, out);
    }
    free(buf);
    return rc;
}

static void netstat_sink(const char *sec, const char *key, uint64_t val, void *ctx)
{
    tul_netstat_ext_t *n = (tul_netstat_ext_t *)ctx;
    if (strcmp(sec, "TcpExt") == 0) {
        if (strcmp(key, "SyncookiesSent") == 0) n->syncookies_sent = val;
        else if (strcmp(key, "SyncookiesRecv") == 0) n->syncookies_recv = val;
        else if (strcmp(key, "SyncookiesFailed") == 0) n->syncookies_failed = val;
        else if (strcmp(key, "ListenOverflows") == 0) n->listen_overflows = val;
        else if (strcmp(key, "ListenDrops") == 0) n->listen_drops = val;
        else if (strcmp(key, "TCPTimeouts") == 0) n->tcp_timeouts = val;
        else if (strcmp(key, "TCPRetransFail") == 0) n->tcp_retrans_fail = val;
        else if (strcmp(key, "TCPSynRetrans") == 0) n->tcp_syn_retrans = val;
        else if (strcmp(key, "TCPAbortOnTimeout") == 0) n->tcp_abort_on_timeout = val;
        else if (strcmp(key, "TCPBacklogDrop") == 0) n->tcp_backlog_drop = val;
    } else if (strcmp(sec, "IpExt") == 0) {
        if (strcmp(key, "InNoRoutes") == 0) n->ip_in_no_routes = val;
        else if (strcmp(key, "InTruncatedPkts") == 0) n->ip_in_truncated_pkts = val;
        else if (strcmp(key, "InCsumErrors") == 0) n->ip_in_csum_errors = val;
        else if (strcmp(key, "InOctets") == 0) n->ip_in_octets = val;
        else if (strcmp(key, "OutOctets") == 0) n->ip_out_octets = val;
    }
}

int tul_parse_netstat_buf(const char *buf, tul_netstat_ext_t *out)
{
    if (!buf || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    return parse_paired_proc_table(buf, netstat_sink, out);
}

int tul_get_netstat_ext(tul_netstat_ext_t *out)
{
    char *buf = (char *)malloc(65536U);
    if (!buf) {
        return -1;
    }
    int rc = read_proc_file("/proc/net/netstat", buf, 65536U);
    if (rc == 0) {
        rc = tul_parse_netstat_buf(buf, out);
    }
    free(buf);
    return rc;
}

int tul_parse_softnet_buf(const char *buf, tul_softnet_cpu_t *out, int max_cpus, int *out_count)
{
    if (!buf || !out || max_cpus <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    const char *p = buf;
    int cpu = 0;
    while (*p != '\0' && *out_count < max_cpus) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0U && len < 512U) {
            char line[512];
            memcpy(line, p, len);
            line[len] = '\0';
            int hex_ok = 1;
            for (size_t i = 0U; i < len; ++i) {
                unsigned char c = (unsigned char)line[i];
                if (!(isxdigit(c) || c == ' ' || c == '\t' || c == '\r')) {
                    hex_ok = 0;
                    break;
                }
            }
            unsigned long long c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0, c5 = 0;
            unsigned long long c6 = 0, c7 = 0, c8 = 0, c9 = 0, c10 = 0;
            int got = hex_ok ? sscanf(line,
                                      "%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx",
                                      &c0, &c1, &c2, &c3, &c4, &c5, &c6, &c7, &c8, &c9, &c10)
                             : 0;
            if (got >= 3) {
                tul_softnet_cpu_t *st = &out[(*out_count)++];
                memset(st, 0, sizeof(*st));
                st->cpu_id = cpu;
                st->processed = (uint64_t)c0;
                st->dropped = (uint64_t)c1;
                st->time_squeeze = (uint64_t)c2;
                st->cpu_collision = (got >= 9) ? (uint64_t)c8 : 0ULL;
                st->received_rps = (got >= 10) ? (uint64_t)c9 : 0ULL;
                st->flow_limit_count = (got >= 11) ? (uint64_t)c10 : 0ULL;
                cpu++;
            }
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return (*out_count > 0) ? 0 : -1;
}

int tul_get_softnet_stats(tul_softnet_cpu_t *out, int max_cpus, int *out_count)
{
    char *buf = (char *)malloc(32768U);
    if (!buf) {
        return -1;
    }
    int rc = read_proc_file("/proc/net/softnet_stat", buf, 32768U);
    if (rc == 0) {
        rc = tul_parse_softnet_buf(buf, out, max_cpus, out_count);
    }
    free(buf);
    return rc;
}

/* ---- Pure Netlink RTM_GETLINK (IFLA_XDP + IFLA_STATS64) & bpf() telemetry ---- */

static const char *xdp_mode_str(uint8_t mode)
{
    switch (mode) {
    case XDP_ATTACHED_NONE:  return "none";
    case XDP_ATTACHED_DRV:   return "native-drv";
    case XDP_ATTACHED_SKB:   return "generic-skb";
    case XDP_ATTACHED_HW:    return "hw-offload";
    case XDP_ATTACHED_MULTI: return "multi";
    default:                 return "unknown";
    }
}

static void probe_bpf_prog_info(tul_xdp_status_t *st)
{
    if (!st || st->prog_id == 0U) {
        return;
    }
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_id = st->prog_id;
    long fd = syscall(__NR_bpf, BPF_PROG_GET_FD_BY_ID, &attr, sizeof(attr));
    if (fd < 0) {
        st->bpf_info_ok = 0;
        return;
    }

    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)fd;
    attr.info.info_len = (uint32_t)sizeof(info);
    attr.info.info = (uint64_t)(uintptr_t)&info;
    if (syscall(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0) {
        st->bpf_info_ok = 1;
        snprintf(st->prog_name, sizeof(st->prog_name), "%.15s", info.name);
        st->bpf_run_cnt = (uint64_t)info.run_cnt;
        st->bpf_run_time_ns = (uint64_t)info.run_time_ns;
    }
    close((int)fd);
}

static void parse_xdp_nested(const struct rtattr *xdp_rta, tul_xdp_status_t *st)
{
    int rem = (int)RTA_PAYLOAD(xdp_rta);
    const struct rtattr *sub = (const struct rtattr *)RTA_DATA(xdp_rta);
    for (; RTA_OK(sub, rem); sub = RTA_NEXT(sub, rem)) {
        unsigned short stype = (unsigned short)(sub->rta_type & NLA_TYPE_MASK);
        if (stype == IFLA_XDP_ATTACHED && RTA_PAYLOAD(sub) >= 1U) {
            uint8_t mode = 0;
            memcpy(&mode, RTA_DATA(sub), 1U);
            st->xdp_attached = mode;
            snprintf(st->xdp_mode, sizeof(st->xdp_mode), "%s", xdp_mode_str(mode));
        } else if ((stype == IFLA_XDP_PROG_ID ||
                    stype == IFLA_XDP_DRV_PROG_ID ||
                    stype == IFLA_XDP_SKB_PROG_ID ||
                    stype == IFLA_XDP_HW_PROG_ID) &&
                   RTA_PAYLOAD(sub) >= sizeof(uint32_t)) {
            uint32_t pid = 0;
            memcpy(&pid, RTA_DATA(sub), sizeof(uint32_t));
            if (pid != 0U && st->prog_id == 0U) {
                st->prog_id = pid;
            }
        }
    }
}

int tul_get_xdp_all(tul_xdp_status_t *out, int max_count, int *out_count)
{
    if (!out || max_count <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct {
        struct nlmsghdr nlh;
        struct ifinfomsg ifi;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nlh.nlmsg_type = RTM_GETLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 2U;
    req.ifi.ifi_family = AF_UNSPEC;

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc(32768U);
    if (!buf) {
        close(fd);
        return -1;
    }

    int done = 0;
    while (!done) {
        ssize_t n;
        do {
            n = recv(fd, buf, 32768U, 0);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            break;
        }
        for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
             n > 0 && NLMSG_OK(nlh, (size_t)n);
             nlh = NLMSG_NEXT(nlh, n)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_type != RTM_NEWLINK || *out_count >= max_count) {
                continue;
            }
            if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
                continue;
            }
            struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nlh);
            int attrlen = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg)));
            tul_xdp_status_t *st = &out[(*out_count)++];
            memset(st, 0, sizeof(*st));
            st->ifindex = ifi->ifi_index;
            st->up = (ifi->ifi_flags & IFF_UP) ? 1 : 0;
            snprintf(st->xdp_mode, sizeof(st->xdp_mode), "none");

            for (struct rtattr *rta = IFLA_RTA(ifi); RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
                unsigned short rtype = (unsigned short)(rta->rta_type & NLA_TYPE_MASK);
                if (rtype == IFLA_IFNAME && RTA_PAYLOAD(rta) > 0U) {
                    size_t nlen = strnlen((const char *)RTA_DATA(rta), RTA_PAYLOAD(rta));
                    if (nlen >= sizeof(st->ifname)) {
                        nlen = sizeof(st->ifname) - 1U;
                    }
                    memcpy(st->ifname, RTA_DATA(rta), nlen);
                    st->ifname[nlen] = '\0';
                } else if (rtype == IFLA_STATS64 &&
                           RTA_PAYLOAD(rta) >= sizeof(struct rtnl_link_stats64)) {
                    struct rtnl_link_stats64 s64;
                    memcpy(&s64, RTA_DATA(rta), sizeof(s64));
                    st->rx_packets = (uint64_t)s64.rx_packets;
                    st->rx_errors = (uint64_t)s64.rx_errors;
                    st->rx_dropped = (uint64_t)s64.rx_dropped;
                    st->tx_packets = (uint64_t)s64.tx_packets;
                    st->tx_dropped = (uint64_t)s64.tx_dropped;
                } else if (rtype == IFLA_XDP) {
                    parse_xdp_nested(rta, st);
                }
            }
            if (st->prog_id != 0U) {
                probe_bpf_prog_info(st);
            }
        }
    }

    free(buf);
    close(fd);
    return (*out_count > 0) ? 0 : -1;
}

int tul_get_xdp_status(const char *ifname, tul_xdp_status_t *out)
{
    if (!ifname || ifname[0] == '\0' || !out) {
        return -1;
    }
    tul_xdp_status_t all[TUL_MAX_IFACES];
    int n = 0;
    if (tul_get_xdp_all(all, TUL_MAX_IFACES, &n) != 0) {
        return -1;
    }
    for (int i = 0; i < n; ++i) {
        if (strcmp(all[i].ifname, ifname) == 0) {
            *out = all[i];
            return 0;
        }
    }
    return -1;
}


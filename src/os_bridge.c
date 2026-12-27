#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
            while (*ifn == ' ') {
                ifn++;
            }
            uint64_t rx = 0, tx = 0;
            unsigned long long rxb = 0, rp = 0, re = 0, rd = 0, rf = 0, rfr = 0, rc = 0, rm = 0;
            unsigned long long txb = 0;
            if (sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &rxb, &rp, &re, &rd, &rf, &rfr, &rc, &rm, &txb) >= 9) {
                rx = (uint64_t)rxb;
                tx = (uint64_t)txb;
                for (int i = 0; i < *out_count; ++i) {
                    if (strcmp(out[i].name, ifn) == 0) {
                        out[i].rx_bytes = rx;
                        out[i].tx_bytes = tx;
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
    gethostname(host, sizeof(host) - 1);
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
        snprintf(buf, cap,
                 "{\"host\":\"%s\",\"os\":\"%s %s\",\"user\":\"%s\","
                 "\"primary_iface\":\"%s\",\"gateway\":\"%s\"}",
                 host, uts.sysname, uts.release, user, pif, gw);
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

    uint8_t resp[4096];
    ssize_t n = recv(fd, resp, sizeof(resp), 0);
    close(fd);
    if (n <= 0) {
        return -1;
    }

    struct nlmsghdr *nlh = (struct nlmsghdr *)resp;
    if (!NLMSG_OK(nlh, (unsigned int)n) || nlh->nlmsg_type == NLMSG_ERROR) {
        return -1;
    }
    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
    int attrlen = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct rtmsg));
    out->table_id = rtm->rtm_table;
    snprintf(out->source, sizeof(out->source), "netlink");
    snprintf(out->gateway, sizeof(out->gateway), "direct");
    snprintf(out->pref_src, sizeof(out->pref_src), "0.0.0.0");
    snprintf(out->oif_name, sizeof(out->oif_name), "unknown");

    for (struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
        if (rta->rta_type == RTA_GATEWAY && RTA_PAYLOAD(rta) >= 4) {
            struct in_addr g;
            memcpy(&g, RTA_DATA(rta), 4);
            inet_ntop(AF_INET, &g, out->gateway, sizeof(out->gateway));
        } else if (rta->rta_type == RTA_PREFSRC && RTA_PAYLOAD(rta) >= 4) {
            struct in_addr s;
            memcpy(&s, RTA_DATA(rta), 4);
            inet_ntop(AF_INET, &s, out->pref_src, sizeof(out->pref_src));
        } else if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= 4) {
            int oif = 0;
            memcpy(&oif, RTA_DATA(rta), sizeof(int));
            char ifname[IF_NAMESIZE];
            if (if_indextoname((unsigned int)oif, ifname)) {
                snprintf(out->oif_name, sizeof(out->oif_name), "%s", ifname);
            }
        } else if (rta->rta_type == RTA_TABLE && RTA_PAYLOAD(rta) >= 4) {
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


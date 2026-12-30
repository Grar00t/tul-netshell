#include "net_probe.h"
#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <curl/curl.h>

static double monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

int tul_probe_dns(const char *hostname, char *ip_out, size_t ip_cap, double *rtt_ms)
{
    if (!hostname || !ip_out || ip_cap == 0 || tul_has_shell_metachar(hostname)) {
        return -1;
    }
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    double t0 = monotonic_ms();
    int rc = getaddrinfo(hostname, NULL, &hints, &res);
    double t1 = monotonic_ms();
    if (rtt_ms) {
        *rtt_ms = t1 - t0;
    }
    if (rc != 0 || !res) {
        return -1;
    }
    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &sa->sin_addr, ip_out, (socklen_t)ip_cap);
    freeaddrinfo(res);
    return 0;
}

int tul_probe_port(const char *host, uint16_t port, int timeout_ms, double *rtt_ms)
{
    if (!host || port == 0 || tul_has_shell_metachar(host)) {
        return -1;
    }
    uint16_t ports[1] = { port };
    tul_scan_report_t rep;
    if (tul_tcp_scan(host, ports, 1, timeout_ms, 1, &rep) != 0) {
        return -1;
    }
    if (rtt_ms) {
        *rtt_ms = rep.results[0].rtt_ms;
    }
    return (rep.results[0].state == TUL_PORT_OPEN) ? 0 : -1;
}

int tul_parse_port_list(const char *spec, uint16_t *ports, int max_ports, int *out_count)
{
    if (!spec || spec[0] == '\0' || !ports || max_ports <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    char buf[512];
    size_t slen = strlen(spec);
    if (slen >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, spec, slen + 1U);

    char *cursor = buf;
    while (cursor != NULL) {
        char *comma = strchr(cursor, ',');
        if (comma) {
            *comma = '\0';
        }
        if (*out_count >= max_ports) {
            *out_count = 0;
            return -1;
        }
        long p = 0L;
        if (tul_parse_int_strict(cursor, 1L, 65535L, &p) != 0) {
            *out_count = 0;
            return -1;
        }
        ports[(*out_count)++] = (uint16_t)p;
        cursor = comma ? (comma + 1) : NULL;
    }
    return (*out_count > 0) ? 0 : -1;
}

static void read_banner_now(int fd, char *banner, size_t cap)
{
    banner[0] = '\0';
    uint8_t raw[128];
    ssize_t n = recv(fd, raw, sizeof(raw) - 1U, 0);
    if (n <= 0) {
        return;
    }
    size_t j = 0;
    for (ssize_t i = 0; i < n && j + 1U < cap; ++i) {
        uint8_t c = raw[i];
        if (c == '\r' || c == '\n') {
            break;
        }
        if (c >= 0x20U && c < 0x7FU) {
            banner[j++] = (char)c;
        }
    }
    banner[j] = '\0';
}

static void collect_banners(int *open_fds, const int *open_idx, int open_cnt,
                            tul_scan_report_t *report)
{
    if (open_cnt <= 0) {
        return;
    }
    struct pollfd bpfds[32];
    int bdone[32];
    for (int i = 0; i < open_cnt; ++i) {
        bpfds[i].fd = open_fds[i];
        bpfds[i].events = POLLIN;
        bpfds[i].revents = 0;
        bdone[i] = 0;
    }
    double bdeadline = monotonic_ms() + 150.0;
    for (;;) {
        int active = 0;
        for (int i = 0; i < open_cnt; ++i) {
            if (!bdone[i]) {
                active++;
            }
        }
        if (active == 0) {
            break;
        }
        int rem = (int)(bdeadline - monotonic_ms());
        if (rem <= 0) {
            break;
        }
        int pr = poll(bpfds, (nfds_t)open_cnt, rem);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            break;
        }
        for (int i = 0; i < open_cnt; ++i) {
            if (bdone[i] || bpfds[i].revents == 0) {
                continue;
            }
            if (bpfds[i].revents & POLLIN) {
                read_banner_now(open_fds[i],
                                report->results[open_idx[i]].banner,
                                sizeof(report->results[open_idx[i]].banner));
            }
            bpfds[i].fd = -1;
            bdone[i] = 1;
        }
    }
    for (int i = 0; i < open_cnt; ++i) {
        if (open_fds[i] >= 0) {
            close(open_fds[i]);
        }
    }
}

int tul_tcp_scan(const char *ipv4, const uint16_t *ports, int port_count,
                 int timeout_ms, int max_concurrency, tul_scan_report_t *report)
{
    if (!ipv4 || !ports || port_count <= 0 || port_count > TUL_MAX_SCAN_PORTS || !report) {
        return -1;
    }
    uint32_t ip_host = 0;
    if (tul_parse_ipv4(ipv4, &ip_host) != 0) {
        return -1;
    }
    if (timeout_ms < 50) {
        timeout_ms = 50;
    } else if (timeout_ms > 5000) {
        timeout_ms = 5000;
    }
    if (max_concurrency < 1) {
        max_concurrency = 1;
    } else if (max_concurrency > 32) {
        max_concurrency = 32;
    }

    memset(report, 0, sizeof(*report));
    snprintf(report->target, sizeof(report->target), "%s", ipv4);
    report->port_count = port_count;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(ip_host);

    for (int base = 0; base < port_count; base += max_concurrency) {
        int batch = port_count - base;
        if (batch > max_concurrency) {
            batch = max_concurrency;
        }
        int fds[32];
        int open_fds[32];
        int open_idx[32];
        int open_cnt = 0;
        double start_t[32];
        int done[32];
        struct pollfd pfds[32];

        for (int i = 0; i < batch; ++i) {
            fds[i] = -1;
            done[i] = 0;
            pfds[i].fd = -1;
            pfds[i].events = POLLOUT;
            pfds[i].revents = 0;

            report->results[base + i].port = ports[base + i];
            report->results[base + i].state = TUL_PORT_FILTERED;

            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) {
                done[i] = 1;
                continue;
            }
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
                close(fd);
                done[i] = 1;
                continue;
            }
            dst.sin_port = htons(ports[base + i]);
            start_t[i] = monotonic_ms();
            int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
            if (rc == 0) {
                report->results[base + i].state = TUL_PORT_OPEN;
                report->results[base + i].rtt_ms = monotonic_ms() - start_t[i];
                open_fds[open_cnt] = fd;
                open_idx[open_cnt] = base + i;
                open_cnt++;
                done[i] = 1;
            } else if (errno != EINPROGRESS) {
                report->results[base + i].state = TUL_PORT_CLOSED;
                report->results[base + i].rtt_ms = monotonic_ms() - start_t[i];
                close(fd);
                done[i] = 1;
            } else {
                fds[i] = fd;
                pfds[i].fd = fd;
            }
        }

        double deadline = monotonic_ms() + (double)timeout_ms;
        for (;;) {
            int active = 0;
            for (int i = 0; i < batch; ++i) {
                if (!done[i]) {
                    active++;
                }
            }
            if (active == 0) {
                break;
            }
            int rem = (int)(deadline - monotonic_ms());
            if (rem <= 0) {
                break;
            }
            int pr = poll(pfds, (nfds_t)batch, rem);
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr == 0) {
                break;
            }
            double now = monotonic_ms();
            for (int i = 0; i < batch; ++i) {
                if (done[i] || pfds[i].revents == 0) {
                    continue;
                }
                int err = 0;
                socklen_t elen = sizeof(err);
                if (!(pfds[i].revents & POLLNVAL) &&
                    getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    report->results[base + i].state = TUL_PORT_OPEN;
                    report->results[base + i].rtt_ms = now - start_t[i];
                    if (open_cnt < 32) {
                        open_fds[open_cnt] = fds[i];
                        open_idx[open_cnt] = base + i;
                        open_cnt++;
                    } else {
                        close(fds[i]);
                    }
                } else {
                    report->results[base + i].state = TUL_PORT_CLOSED;
                    report->results[base + i].rtt_ms = now - start_t[i];
                    close(fds[i]);
                }
                fds[i] = -1;
                pfds[i].fd = -1;
                done[i] = 1;
            }
        }

        for (int i = 0; i < batch; ++i) {
            if (!done[i] && fds[i] >= 0) {
                report->results[base + i].state = TUL_PORT_FILTERED;
                report->results[base + i].rtt_ms = (double)timeout_ms;
                close(fds[i]);
            }
        }
        collect_banners(open_fds, open_idx, open_cnt, report);
    }

    for (int i = 0; i < report->port_count; ++i) {
        if (report->results[i].state == TUL_PORT_OPEN) {
            report->open_count++;
        } else if (report->results[i].state == TUL_PORT_CLOSED) {
            report->closed_count++;
        } else {
            report->filtered_count++;
        }
    }

    char body[4096];
    size_t bpos = 0U;
    (void)tul_append_fmt(body, sizeof(body), &bpos, "%s|%d|%d|%d",
                         report->target, report->open_count,
                         report->closed_count, report->filtered_count);
    for (int i = 0; i < report->port_count; ++i) {
        if (tul_append_fmt(body, sizeof(body), &bpos, "|%u:%d",
                           (unsigned)report->results[i].port, (int)report->results[i].state) != 0) {
            break;
        }
    }
    tul_sha256_hex((const uint8_t *)body, strlen(body), report->sha256);
    return 0;
}

int tul_format_scan_report(const tul_scan_report_t *report, char *out, size_t out_cap, int as_json)
{
    if (!report || !out || out_cap == 0U) {
        return -1;
    }
    out[0] = '\0';
    size_t pos = 0U;
    if (as_json) {
        char e_tgt[128];
        tul_json_escape(report->target, e_tgt, sizeof(e_tgt));
        if (tul_append_fmt(out, out_cap, &pos,
                           "{\"target\":\"%s\",\"open\":%d,\"closed\":%d,"
                           "\"filtered\":%d,\"ports\":[",
                           e_tgt, report->open_count,
                           report->closed_count, report->filtered_count) != 0) {
            return -1;
        }
        for (int i = 0; i < report->port_count; ++i) {
            const char *st = (report->results[i].state == TUL_PORT_OPEN) ? "open" :
                             (report->results[i].state == TUL_PORT_CLOSED) ? "closed" : "filtered";
            char esc[256];
            tul_json_escape(report->results[i].banner, esc, sizeof(esc));
            if (tul_append_fmt(out, out_cap, &pos,
                               "%s{\"port\":%u,\"state\":\"%s\",\"rtt_ms\":%.2f,\"banner\":\"%s\"}",
                               (i > 0) ? "," : "",
                               (unsigned)report->results[i].port,
                               st, report->results[i].rtt_ms, esc) != 0) {
                return -1;
            }
        }
        if (tul_append_fmt(out, out_cap, &pos, "],\"sha256\":\"%s\"}", report->sha256) != 0) {
            return -1;
        }
    } else {
        if (tul_append_fmt(out, out_cap, &pos,
                           "Scan Target: %s (open=%d closed=%d filtered=%d)\n",
                           report->target, report->open_count,
                           report->closed_count, report->filtered_count) != 0) {
            return -1;
        }
        for (int i = 0; i < report->port_count; ++i) {
            const char *st = (report->results[i].state == TUL_PORT_OPEN) ? "open" :
                             (report->results[i].state == TUL_PORT_CLOSED) ? "closed" : "filtered";
            if (tul_append_fmt(out, out_cap, &pos,
                               "  %5u/tcp  %-8s  %6.2f ms  %s\n",
                               (unsigned)report->results[i].port, st,
                               report->results[i].rtt_ms,
                               report->results[i].banner[0] ? report->results[i].banner : "-") != 0) {
                return -1;
            }
        }
        if (tul_append_fmt(out, out_cap, &pos, "SHA-256 Receipt: %s", report->sha256) != 0) {
            return -1;
        }
    }
    return 0;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} curl_mem_t;

static size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    curl_mem_t *m = (curl_mem_t *)userdata;
    if (!m || !m->buf || m->cap == 0U) {
        return 0U;
    }
    if (size != 0U && nmemb > SIZE_MAX / size) {
        return 0U;
    }
    size_t total = size * nmemb;
    size_t bytes = total;
    if (m->len >= m->cap - 1U) {
        bytes = 0U;
    } else if (bytes > m->cap - 1U - m->len) {
        bytes = m->cap - 1U - m->len;
    }
    if (bytes > 0U) {
        memcpy(m->buf + m->len, ptr, bytes);
        m->len += bytes;
        m->buf[m->len] = '\0';
    }
    return total;
}

int tul_probe_nat(const char *custom_host, int check_ext, char *out, size_t out_cap, int as_json)
{
    if (!out || out_cap == 0) {
        return -1;
    }
    char gw[64] = "none";
    if (custom_host && custom_host[0] != '\0') {
        if (tul_has_shell_metachar(custom_host)) {
            return -1;
        }
        snprintf(gw, sizeof(gw), "%s", custom_host);
    } else {
        tul_route_t routes[TUL_MAX_ROUTES];
        int rcount = 0;
        if (tul_get_routes(routes, TUL_MAX_ROUTES, &rcount) == 0) {
            for (int i = 0; i < rcount; ++i) {
                if (routes[i].is_default) {
                    snprintf(gw, sizeof(gw), "%s", routes[i].gateway);
                    break;
                }
            }
        }
    }

    int ssdp_hit = 0;
    char ssdp_server[128] = "";
    char ssdp_location[192] = "";
    int sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd >= 0) {
        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 100000;
        setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        const char *msg =
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        int sent = 0;
        struct sockaddr_in mcast;
        memset(&mcast, 0, sizeof(mcast));
        mcast.sin_family = AF_INET;
        mcast.sin_port = htons(1900);
        inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);
        if (sendto(sfd, msg, strlen(msg), 0, (struct sockaddr *)&mcast, sizeof(mcast)) > 0) {
            sent = 1;
        }
        uint32_t gw_ip = 0;
        if (tul_parse_ipv4(gw, &gw_ip) == 0) {
            struct sockaddr_in ucast;
            memset(&ucast, 0, sizeof(ucast));
            ucast.sin_family = AF_INET;
            ucast.sin_port = htons(1900);
            ucast.sin_addr.s_addr = htonl(gw_ip);
            if (sendto(sfd, msg, strlen(msg), 0, (struct sockaddr *)&ucast, sizeof(ucast)) > 0) {
                sent = 1;
            }
        }
        if (sent) {
            char rbuf[1024];
            ssize_t rn = recvfrom(sfd, rbuf, sizeof(rbuf) - 1U, 0, NULL, NULL);
            if (rn > 0) {
                rbuf[rn] = '\0';
                ssdp_hit = 1;
                char *line = rbuf;
                while (line && *line) {
                    char *eol = strstr(line, "\r\n");
                    if (!eol) {
                        eol = strchr(line, '\n');
                    }
                    if (eol) {
                        *eol = '\0';
                    }
                    if (strncasecmp(line, "SERVER:", 7) == 0 && ssdp_server[0] == '\0') {
                        const char *v = line + 7;
                        while (*v == ' ' || *v == '\t') v++;
                        snprintf(ssdp_server, sizeof(ssdp_server), "%.127s", v);
                    } else if (strncasecmp(line, "LOCATION:", 9) == 0 && ssdp_location[0] == '\0') {
                        const char *v = line + 9;
                        while (*v == ' ' || *v == '\t') v++;
                        snprintf(ssdp_location, sizeof(ssdp_location), "%.191s", v);
                    }
                    if (!eol) {
                        break;
                    }
                    line = (eol[1] == '\n') ? (eol + 2) : (eol + 1);
                }
            }
        }
        close(sfd);
    }

    char ext_ip[64] = "skipped";
    int cgnat = 0;
    if (check_ext) {
        CURL *curl = curl_easy_init();
        if (curl) {
            char ebuf[128] = {0};
            curl_mem_t mem = { ebuf, 0, sizeof(ebuf) };
            curl_easy_setopt(curl, CURLOPT_URL, "https://api.ipify.org");
            curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
            curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
            curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
            curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
            curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 2500L);
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
            if (curl_easy_perform(curl) == CURLE_OK && ebuf[0] != '\0') {
                snprintf(ext_ip, sizeof(ext_ip), "%.63s", ebuf);
                uint32_t ipn = 0;
                if (tul_parse_ipv4(ext_ip, &ipn) == 0) {
                    uint8_t o1 = (uint8_t)((ipn >> 24) & 0xFFU);
                    uint8_t o2 = (uint8_t)((ipn >> 16) & 0xFFU);
                    if (o1 == 100U && o2 >= 64U && o2 <= 127U) {
                        cgnat = 1;
                    }
                }
            } else {
                snprintf(ext_ip, sizeof(ext_ip), "unreachable");
            }
            curl_easy_cleanup(curl);
        }
    }

    char body[512];
    snprintf(body, sizeof(body), "%s|%d|%s|%d", gw, ssdp_hit, ext_ip, cgnat);
    char sha[65];
    tul_sha256_hex((const uint8_t *)body, strlen(body), sha);

    if (as_json) {
        char e_gw[128], e_ext[128], e_srv[256], e_loc[384];
        tul_json_escape(gw, e_gw, sizeof(e_gw));
        tul_json_escape(ext_ip, e_ext, sizeof(e_ext));
        tul_json_escape(ssdp_server, e_srv, sizeof(e_srv));
        tul_json_escape(ssdp_location, e_loc, sizeof(e_loc));
        snprintf(out, out_cap,
                 "{\"gateway\":\"%s\",\"upnp_ssdp\":%s,\"upnp_server\":\"%s\","
                 "\"upnp_location\":\"%s\",\"external_ip\":\"%s\","
                 "\"cgnat_detected\":%s,\"sha256\":\"%s\"}",
                 e_gw, ssdp_hit ? "true" : "false", e_srv, e_loc, e_ext,
                 cgnat ? "true" : "false", sha);
    } else {
        if (ssdp_hit && (ssdp_server[0] || ssdp_location[0])) {
            snprintf(out, out_cap,
                     "Gateway:       %s\nUPnP SSDP:     discovered\n"
                     "UPnP Server:   %s\nUPnP Location: %s\n"
                     "External IP:   %s\nCGNAT:         %s\nSHA-256:       %s",
                     gw,
                     ssdp_server[0] ? ssdp_server : "-",
                     ssdp_location[0] ? ssdp_location : "-",
                     ext_ip, cgnat ? "YES (100.64.0.0/10)" : "no", sha);
        } else {
            snprintf(out, out_cap,
                     "Gateway:     %s\nUPnP SSDP:   %s\nExternal IP: %s\n"
                     "CGNAT:       %s\nSHA-256:     %s",
                     gw, ssdp_hit ? "discovered" : "none", ext_ip,
                     cgnat ? "YES (100.64.0.0/10)" : "no", sha);
        }
    }
    return 0;
}

static size_t discard_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    (void)ptr;
    (void)userdata;
    return size * nmemb;
}

static void extract_cert_field(const struct curl_slist *slist, const char *prefix,
                               char *dst, size_t cap)
{
    size_t plen = strlen(prefix);
    for (const struct curl_slist *it = slist; it != NULL; it = it->next) {
        if (it->data && strncmp(it->data, prefix, plen) == 0) {
            snprintf(dst, cap, "%s", it->data + plen);
            return;
        }
    }
}

static int is_valid_tls_host(const char *host)
{
    if (!host || host[0] == '\0') {
        return 0;
    }
    size_t len = strlen(host);
    if (len > 253U) {
        return 0;
    }
    if (host[0] == '.' || host[0] == '-' || host[len - 1U] == '.' || host[len - 1U] == '-') {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (isalnum(c) || c == '-' || c == '.') {
            if (c == '.' && i > 0U && host[i - 1U] == '.') {
                return 0;
            }
            continue;
        }
        return 0;
    }
    return 1;
}

int tul_probe_tls_cert(const char *host, int port, int verify_peer, char *out, size_t out_cap)
{
    if (!out || out_cap < 256U) {
        if (out && out_cap > 0U) {
            out[0] = '\0';
        }
        return -1;
    }
    if (!host || host[0] == '\0') {
        snprintf(out, out_cap,
                 "{\"error\":\"missing hostname for TLS inspect\",\"code\":\"INVALID_HOST\"}");
        return -1;
    }
    if (port < 1 || port > 65535) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid TLS port %d (expected 1..65535)\",\"code\":\"INVALID_PORT\",\"port\":%d}",
                 port, port);
        return -1;
    }
    if (tul_has_shell_metachar(host) || !is_valid_tls_host(host)) {
        char esc_h[192];
        tul_json_escape(host, esc_h, sizeof(esc_h));
        snprintf(out, out_cap,
                 "{\"error\":\"invalid hostname for TLS inspect\",\"code\":\"INVALID_HOST\",\"host\":\"%s\"}",
                 esc_h);
        return -1;
    }

    char url[320];
    int un = snprintf(url, sizeof(url), "https://%s:%d/", host, port);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        snprintf(out, out_cap,
                 "{\"error\":\"TLS target URL exceeds buffer\",\"code\":\"INVALID_HOST\"}");
        return -1;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(out, out_cap,
                 "{\"error\":\"libcurl init failed\",\"code\":\"TLS_INIT_FAILED\"}");
        return -1;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_CERTINFO, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, verify_peer ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, verify_peer ? 2L : 0L);

    CURLcode res = curl_easy_perform(curl);

    char subject[256] = "";
    char issuer[256] = "";
    char start_dt[64] = "";
    char expire_dt[64] = "";
    char sig_alg[64] = "";
    int chain_len = 0;

    struct curl_certinfo *ci = NULL;
    if (curl_easy_getinfo(curl, CURLINFO_CERTINFO, &ci) == CURLE_OK && ci && ci->num_of_certs > 0) {
        chain_len = ci->num_of_certs;
        extract_cert_field(ci->certinfo[0], "Subject:", subject, sizeof(subject));
        extract_cert_field(ci->certinfo[0], "Issuer:", issuer, sizeof(issuer));
        extract_cert_field(ci->certinfo[0], "Start date:", start_dt, sizeof(start_dt));
        extract_cert_field(ci->certinfo[0], "Expire date:", expire_dt, sizeof(expire_dt));
        extract_cert_field(ci->certinfo[0], "Signature Algorithm:", sig_alg, sizeof(sig_alg));
    }

    long verify_res = -1;
    (void)curl_easy_getinfo(curl, CURLINFO_SSL_VERIFYRESULT, &verify_res);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK && chain_len == 0) {
        char esc_err[256];
        char esc_h[192];
        tul_json_escape(curl_easy_strerror(res), esc_err, sizeof(esc_err));
        tul_json_escape(host, esc_h, sizeof(esc_h));
        snprintf(out, out_cap,
                 "{\"error\":\"TLS handshake failed: %s\",\"code\":\"TLS_HANDSHAKE_FAILED\","
                 "\"host\":\"%s\",\"port\":%d,\"curl_code\":%d}",
                 esc_err, esc_h, port, (int)res);
        return -1;
    }

    char e_host[300], e_sub[512], e_iss[512], e_st[128], e_ex[128], e_alg[128];
    tul_json_escape(host, e_host, sizeof(e_host));
    tul_json_escape(subject, e_sub, sizeof(e_sub));
    tul_json_escape(issuer, e_iss, sizeof(e_iss));
    tul_json_escape(start_dt, e_st, sizeof(e_st));
    tul_json_escape(expire_dt, e_ex, sizeof(e_ex));
    tul_json_escape(sig_alg, e_alg, sizeof(e_alg));

    char raw[768];
    snprintf(raw, sizeof(raw), "%s:%d|%s|%s|%s|%s", host, port, subject, issuer, start_dt, expire_dt);
    char sha[65];
    tul_sha256_hex((const uint8_t *)raw, strlen(raw), sha);

    snprintf(out, out_cap,
             "{\"host\":\"%s\",\"port\":%d,\"chain_len\":%d,\"tls_verified\":%s,"
             "\"subject\":\"%s\",\"issuer\":\"%s\",\"not_before\":\"%s\","
             "\"not_after\":\"%s\",\"sig_alg\":\"%s\",\"sha256\":\"%s\"}",
             e_host, port, chain_len,
             (res == CURLE_OK && verify_peer && verify_res == 0L) ? "true" : "false",
             e_sub, e_iss, e_st, e_ex, e_alg, sha);
    return 0;
}

int tul_run_target_audit(const char *target, const char *ports_spec, int timeout_ms,
                         char *out, size_t out_cap, int as_json)
{
    if (!out || out_cap < 512U) {
        return -1;
    }
    if (!is_valid_tls_host(target) || tul_has_shell_metachar(target)) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"invalid target\"}" : "Invalid target");
        return -1;
    }
    if (timeout_ms <= 0 || timeout_ms > 5000) {
        timeout_ms = 350;
    }

    char resolved_ip[64] = "";
    double dns_rtt = 0.0;
    uint32_t tmp_ip = 0;
    if (tul_parse_ipv4(target, &tmp_ip) == 0) {
        tul_format_ipv4(tmp_ip, resolved_ip, sizeof(resolved_ip));
    } else if (tul_probe_dns(target, resolved_ip, sizeof(resolved_ip), &dns_rtt) != 0) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"DNS resolution failed\"}" : "Audit failed: DNS resolution failed");
        return -1;
    }

    tul_route_hop_t hop;
    memset(&hop, 0, sizeof(hop));
    int hop_ok = (tul_route_lookup_v4(resolved_ip, &hop) == 0);

    const char *pspec = (ports_spec && ports_spec[0] != '\0') ? ports_spec : "22,53,80,443,8080,8443";
    uint16_t ports[TUL_MAX_SCAN_PORTS];
    int pcount = 0;
    if (tul_parse_port_list(pspec, ports, TUL_MAX_SCAN_PORTS, &pcount) != 0) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"invalid port list\"}" : "Invalid port list");
        return -1;
    }

    tul_scan_report_t scan;
    if (tul_tcp_scan(resolved_ip, ports, pcount, timeout_ms, 16, &scan) != 0) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"port scan failed\"}" : "Port scan failed");
        return -1;
    }

    int https_port = 0;
    for (int i = 0; i < scan.port_count; ++i) {
        if (scan.results[i].state == TUL_PORT_OPEN &&
            (scan.results[i].port == 443U || scan.results[i].port == 8443U)) {
            https_port = (int)scan.results[i].port;
            break;
        }
    }

    char tls_json[2048] = "null";
    int tls_checked = 0;
    if (https_port > 0) {
        if (tul_probe_tls_cert(target, https_port, 1, tls_json, sizeof(tls_json)) == 0) {
            tls_checked = 1;
        } else {
            snprintf(tls_json, sizeof(tls_json), "null");
        }
    }

    char scan_json[4096];
    scan_json[0] = '\0';
    (void)tul_format_scan_report(&scan, scan_json, sizeof(scan_json), 1);

    char digest_in[1024];
    snprintf(digest_in, sizeof(digest_in), "%s|%s|%s|%s|%d|%s|%d",
             target, resolved_ip,
             hop_ok ? hop.oif_name : "none",
             hop_ok ? hop.gateway : "none",
             hop_ok ? hop.rpf_ok : 0,
             scan.sha256, tls_checked);
    char sha[65];
    tul_sha256_hex((const uint8_t *)digest_in, strlen(digest_in), sha);

    if (as_json) {
        char e_target[300];
        tul_json_escape(target, e_target, sizeof(e_target));
        snprintf(out, out_cap,
                 "{\"target\":\"%s\",\"ipv4\":\"%s\",\"dns_rtt_ms\":%.2f,"
                 "\"path\":{\"ok\":%s,\"source\":\"%s\",\"oif\":\"%s\","
                 "\"gateway\":\"%s\",\"table\":%u,\"rpf_ok\":%s},"
                 "\"scan\":%s,\"tls\":%s,\"audit_sha256\":\"%s\"}",
                 e_target, resolved_ip, dns_rtt,
                 hop_ok ? "true" : "false",
                 hop_ok ? hop.source : "none",
                 hop_ok ? hop.oif_name : "none",
                 hop_ok ? hop.gateway : "none",
                 hop_ok ? (unsigned)hop.table_id : 0U,
                 (hop_ok && hop.rpf_ok) ? "true" : "false",
                 scan_json[0] ? scan_json : "null",
                 tls_json, sha);
        return 0;
    }

    size_t pos = 0U;
    (void)tul_append_fmt(out, out_cap, &pos,
                         "=== TUL AUDIT: %s (%s) ===\n"
                         "[DNS]   %s -> %s (%.2f ms)\n"
                         "[PATH]  source=%s oif=%s gw=%s table=%u rpf=%s\n"
                         "[PORTS] open=%d closed=%d filtered=%d\n",
                         target, resolved_ip, target, resolved_ip, dns_rtt,
                         hop_ok ? hop.source : "none",
                         hop_ok ? hop.oif_name : "none",
                         hop_ok ? hop.gateway : "none",
                         hop_ok ? (unsigned)hop.table_id : 0U,
                         (hop_ok && hop.rpf_ok) ? "PASS" : "WARN",
                         scan.open_count, scan.closed_count, scan.filtered_count);
    for (int i = 0; i < scan.port_count; ++i) {
        const char *st = (scan.results[i].state == TUL_PORT_OPEN) ? "open" :
                         (scan.results[i].state == TUL_PORT_CLOSED) ? "closed" : "filtered";
        if (tul_append_fmt(out, out_cap, &pos,
                           "        %5u/tcp  %-8s  %6.2f ms  %s\n",
                           (unsigned)scan.results[i].port, st,
                           scan.results[i].rtt_ms,
                           scan.results[i].banner[0] ? scan.results[i].banner : "-") != 0) {
            break;
        }
    }
    (void)tul_append_fmt(out, out_cap, &pos,
                         "[TLS]   %s\n[SHA256] %s",
                         tls_checked ? tls_json : "skipped (no open 443/8443)",
                         sha);
    return 0;
}

static int is_local_private_ipv4(uint32_t ip)
{
    uint8_t o1 = (uint8_t)((ip >> 24) & 0xFFU);
    uint8_t o2 = (uint8_t)((ip >> 16) & 0xFFU);
    if (o1 == 10U || o1 == 127U) return 1;
    if (o1 == 172U && o2 >= 16U && o2 <= 31U) return 1;
    if (o1 == 192U && o2 == 168U) return 1;
    if (o1 == 169U && o2 == 254U) return 1;
    return 0;
}

static int is_rfc1918_ipv4(uint32_t ip)
{
    uint8_t o1 = (uint8_t)((ip >> 24) & 0xFFU);
    uint8_t o2 = (uint8_t)((ip >> 16) & 0xFFU);
    if (o1 == 10U) return 1;
    if (o1 == 172U && o2 >= 16U && o2 <= 31U) return 1;
    if (o1 == 192U && o2 == 168U) return 1;
    return 0;
}

static int is_cgnat_ipv4(uint32_t ip)
{
    uint8_t o1 = (uint8_t)((ip >> 24) & 0xFFU);
    uint8_t o2 = (uint8_t)((ip >> 16) & 0xFFU);
    return (o1 == 100U && o2 >= 64U && o2 <= 127U) ? 1 : 0;
}

static int extract_xml_tag(const char *xml, const char *tag, char *dst, size_t cap)
{
    if (!xml || !tag || !dst || cap == 0) {
        return -1;
    }
    dst[0] = '\0';
    char open_t[96], close_t[96];
    snprintf(open_t, sizeof(open_t), "<%s>", tag);
    snprintf(close_t, sizeof(close_t), "</%s>", tag);
    const char *a = strstr(xml, open_t);
    if (!a) {
        return -1;
    }
    a += strlen(open_t);
    const char *b = strstr(a, close_t);
    if (!b || b < a) {
        return -1;
    }
    size_t len = (size_t)(b - a);
    if (len >= cap) {
        len = cap - 1U;
    }
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1U < cap; ++i) {
        unsigned char c = (unsigned char)a[i];
        if (c >= 0x20U && c < 0x7FU) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return 0;
}

static int extract_service_ctrl_url(const char *xml, const char *svc_needle,
                                    char *ctrl_out, size_t cap)
{
    if (!xml || !svc_needle || !ctrl_out || cap == 0) {
        return -1;
    }
    ctrl_out[0] = '\0';
    const char *s = strstr(xml, svc_needle);
    if (!s) {
        return -1;
    }
    const char *end = strstr(s, "</service>");
    const char *c1 = strstr(s, "<controlURL>");
    if (!c1 || (end && c1 > end)) {
        return -1;
    }
    c1 += 12;
    const char *c2 = strstr(c1, "</controlURL>");
    if (!c2 || (end && c2 > end) || c2 <= c1) {
        return -1;
    }
    size_t len = (size_t)(c2 - c1);
    if (len >= cap) {
        len = cap - 1U;
    }
    memcpy(ctrl_out, c1, len);
    ctrl_out[len] = '\0';
    return 0;
}

static int is_readonly_upnp_action(const char *action)
{
    if (!action) {
        return 0;
    }
    return strcmp(action, "GetExternalIPAddress") == 0 ||
           strcmp(action, "GetStatusInfo") == 0 ||
           strcmp(action, "GetNATRSIPStatus") == 0 ||
           strcmp(action, "GetCommonLinkProperties") == 0 ||
           strcmp(action, "GetTotalBytesReceived") == 0 ||
           strcmp(action, "GetTotalBytesSent") == 0;
}

static int upnp_soap_readonly(const char *base_origin, const char *ctrl_path,
                              const char *service_type, const char *action,
                              char *resp_out, size_t resp_cap)
{
    if (!base_origin || !ctrl_path || !ctrl_path[0] || !service_type || !action || !resp_out || resp_cap == 0U) {
        return -1;
    }
    if (!is_readonly_upnp_action(action) || tul_has_shell_metachar(ctrl_path)) {
        return -1;
    }
    for (const char *p = ctrl_path; *p != '\0'; ++p) {
        if ((unsigned char)*p <= 0x20U || (unsigned char)*p >= 0x7FU) {
            return -1;
        }
    }

    char url[512];
    int un = -1;
    if (strncmp(ctrl_path, "http://", 7U) == 0 || strncmp(ctrl_path, "https://", 8U) == 0) {
        /* Same-origin SSRF guard: absolute controlURL must stay on validated local base_origin */
        size_t blen = strlen(base_origin);
        if (strncmp(ctrl_path, base_origin, blen) != 0 ||
            (ctrl_path[blen] != '/' && ctrl_path[blen] != '\0')) {
            return -1;
        }
        un = snprintf(url, sizeof(url), "%s", ctrl_path);
    } else if (ctrl_path[0] == '/') {
        un = snprintf(url, sizeof(url), "%s%s", base_origin, ctrl_path);
    } else {
        un = snprintf(url, sizeof(url), "%s/%s", base_origin, ctrl_path);
    }
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        return -1;
    }

    char soap_body[512];
    snprintf(soap_body, sizeof(soap_body),
             "<?xml version=\"1.0\"?>"
             "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
             "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
             "<s:Body><u:%s xmlns:u=\"%s\"/></s:Body></s:Envelope>",
             action, service_type);

    char soap_hdr[256];
    snprintf(soap_hdr, sizeof(soap_hdr), "SOAPACTION: \"%s#%s\"", service_type, action);

    CURL *curl = curl_easy_init();
    if (!curl) {
        return -1;
    }
    resp_out[0] = '\0';
    curl_mem_t mem = { resp_out, 0, resp_cap };
    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: text/xml; charset=\"utf-8\"");
    hdrs = curl_slist_append(hdrs, soap_hdr);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, soap_body);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 2000L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http");
#endif
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return (res == CURLE_OK && code >= 200 && code < 300) ? 0 : -1;
}

int tul_probe_upnp_igd(const char *custom_host, int check_ext, char *out, size_t out_cap, int as_json)
{
    if (!out || out_cap < 512U) {
        return -1;
    }
    char gw[64] = "none";
    if (custom_host && custom_host[0] != '\0') {
        if (tul_has_shell_metachar(custom_host)) {
            snprintf(out, out_cap, as_json ? "{\"error\":\"invalid gateway host\"}" : "Invalid gateway host");
            return -1;
        }
        snprintf(gw, sizeof(gw), "%s", custom_host);
    } else {
        tul_route_t routes[TUL_MAX_ROUTES];
        int rcount = 0;
        if (tul_get_routes(routes, TUL_MAX_ROUTES, &rcount) == 0) {
            for (int i = 0; i < rcount; ++i) {
                if (routes[i].is_default) {
                    snprintf(gw, sizeof(gw), "%s", routes[i].gateway);
                    break;
                }
            }
        }
    }

    char ssdp_server[128] = "";
    char ssdp_location[256] = "";
    int sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd >= 0) {
        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 100000;
        setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        const char *msg =
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        int sent = 0;
        struct sockaddr_in mcast;
        memset(&mcast, 0, sizeof(mcast));
        mcast.sin_family = AF_INET;
        mcast.sin_port = htons(1900);
        inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);
        if (sendto(sfd, msg, strlen(msg), 0, (struct sockaddr *)&mcast, sizeof(mcast)) > 0) {
            sent = 1;
        }
        uint32_t gw_ip = 0;
        if (tul_parse_ipv4(gw, &gw_ip) == 0) {
            struct sockaddr_in ucast;
            memset(&ucast, 0, sizeof(ucast));
            ucast.sin_family = AF_INET;
            ucast.sin_port = htons(1900);
            ucast.sin_addr.s_addr = htonl(gw_ip);
            if (sendto(sfd, msg, strlen(msg), 0, (struct sockaddr *)&ucast, sizeof(ucast)) > 0) {
                sent = 1;
            }
        }
        if (sent) {
            char rbuf[1024];
            ssize_t rn = recvfrom(sfd, rbuf, sizeof(rbuf) - 1U, 0, NULL, NULL);
            if (rn > 0) {
                rbuf[rn] = '\0';
                char *line = rbuf;
                while (line && *line) {
                    char *eol = strstr(line, "\r\n");
                    if (!eol) eol = strchr(line, '\n');
                    if (eol) *eol = '\0';
                    if (strncasecmp(line, "SERVER:", 7) == 0 && ssdp_server[0] == '\0') {
                        const char *v = line + 7;
                        while (*v == ' ' || *v == '\t') v++;
                        snprintf(ssdp_server, sizeof(ssdp_server), "%.127s", v);
                    } else if (strncasecmp(line, "LOCATION:", 9) == 0 && ssdp_location[0] == '\0') {
                        const char *v = line + 9;
                        while (*v == ' ' || *v == '\t') v++;
                        snprintf(ssdp_location, sizeof(ssdp_location), "%.255s", v);
                    }
                    if (!eol) break;
                    line = (eol[1] == '\n') ? (eol + 2) : (eol + 1);
                }
            }
        }
        close(sfd);
    }

    if (ssdp_location[0] == '\0') {
        snprintf(out, out_cap,
                 as_json ? "{\"gateway\":\"%s\",\"upnp_discovered\":false,\"error\":\"no UPnP IGD SSDP response\"}"
                         : "Gateway: %s\nUPnP IGD: not discovered (no SSDP response on port 1900)",
                 gw);
        return -1;
    }

    /* SSRF guard: LOCATION must be http://<local-private-ipv4>[:port]/... */
    if (strncmp(ssdp_location, "http://", 7) != 0) {
        snprintf(out, out_cap,
                 as_json ? "{\"error\":\"rejected non-HTTP UPnP location\"}"
                         : "[BLOCKED] rejected non-HTTP UPnP LOCATION");
        return -1;
    }
    const char *hp = ssdp_location + 7;
    const char *slash = strchr(hp, '/');
    char hostport[128] = "";
    size_t hplen = slash ? (size_t)(slash - hp) : strlen(hp);
    if (hplen == 0 || hplen >= sizeof(hostport)) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"invalid UPnP LOCATION\"}" : "Invalid UPnP LOCATION");
        return -1;
    }
    memcpy(hostport, hp, hplen);
    hostport[hplen] = '\0';

    char loc_host[64] = "";
    const char *colon = strchr(hostport, ':');
    size_t hlen = colon ? (size_t)(colon - hostport) : strlen(hostport);
    if (hlen == 0 || hlen >= sizeof(loc_host)) {
        snprintf(out, out_cap, as_json ? "{\"error\":\"invalid UPnP host\"}" : "Invalid UPnP host");
        return -1;
    }
    memcpy(loc_host, hostport, hlen);
    loc_host[hlen] = '\0';

    uint32_t loc_ip = 0;
    if (tul_parse_ipv4(loc_host, &loc_ip) != 0 || !is_local_private_ipv4(loc_ip)) {
        snprintf(out, out_cap,
                 as_json ? "{\"error\":\"SSRF guard: UPnP LOCATION must be a local private IPv4\"}"
                         : "[BLOCKED] SSRF guard: UPnP LOCATION host is not local RFC1918/link-local");
        return -1;
    }

    char base_origin[160];
    snprintf(base_origin, sizeof(base_origin), "http://%s", hostport);

    char *desc_xml = (char *)malloc(16384U);
    if (!desc_xml) {
        return -1;
    }
    desc_xml[0] = '\0';
    CURL *curl = curl_easy_init();
    if (curl) {
        curl_mem_t mem = { desc_xml, 0, 16384U };
        curl_easy_setopt(curl, CURLOPT_URL, ssdp_location);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 2000L);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
        (void)curl_easy_perform(curl);
        curl_easy_cleanup(curl);
    }

    char friendly[128] = "-", manuf[128] = "-", model[128] = "-";
    (void)extract_xml_tag(desc_xml, "friendlyName", friendly, sizeof(friendly));
    (void)extract_xml_tag(desc_xml, "manufacturer", manuf, sizeof(manuf));
    (void)extract_xml_tag(desc_xml, "modelName", model, sizeof(model));

    char cmn_ctrl[192] = "", ipc_ctrl[192] = "";
    (void)extract_service_ctrl_url(desc_xml, "WANCommonInterfaceConfig:1", cmn_ctrl, sizeof(cmn_ctrl));
    (void)extract_service_ctrl_url(desc_xml, "WANIPConnection:1", ipc_ctrl, sizeof(ipc_ctrl));
    free(desc_xml);

    char soap_buf[2048];
    char wan_ip[64] = "unknown";
    char conn_status[64] = "unknown";
    char uptime_s[32] = "0";
    char access_type[64] = "unknown";
    char down_bps[32] = "0", up_bps[32] = "0";
    char rx_bytes[32] = "0", tx_bytes[32] = "0";
    char nat_en[16] = "unknown";

    const char *svc_cmn = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";
    const char *svc_ipc = "urn:schemas-upnp-org:service:WANIPConnection:1";

    if (ipc_ctrl[0]) {
        if (upnp_soap_readonly(base_origin, ipc_ctrl, svc_ipc, "GetExternalIPAddress", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewExternalIPAddress", wan_ip, sizeof(wan_ip));
        }
        if (upnp_soap_readonly(base_origin, ipc_ctrl, svc_ipc, "GetStatusInfo", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewConnectionStatus", conn_status, sizeof(conn_status));
            (void)extract_xml_tag(soap_buf, "NewUptime", uptime_s, sizeof(uptime_s));
        }
        if (upnp_soap_readonly(base_origin, ipc_ctrl, svc_ipc, "GetNATRSIPStatus", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewNATEnabled", nat_en, sizeof(nat_en));
        }
    }
    if (cmn_ctrl[0]) {
        if (upnp_soap_readonly(base_origin, cmn_ctrl, svc_cmn, "GetCommonLinkProperties", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewWANAccessType", access_type, sizeof(access_type));
            (void)extract_xml_tag(soap_buf, "NewLayer1DownstreamMaxBitRate", down_bps, sizeof(down_bps));
            (void)extract_xml_tag(soap_buf, "NewLayer1UpstreamMaxBitRate", up_bps, sizeof(up_bps));
        }
        if (upnp_soap_readonly(base_origin, cmn_ctrl, svc_cmn, "GetTotalBytesReceived", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewTotalBytesReceived", rx_bytes, sizeof(rx_bytes));
        }
        if (upnp_soap_readonly(base_origin, cmn_ctrl, svc_cmn, "GetTotalBytesSent", soap_buf, sizeof(soap_buf)) == 0) {
            (void)extract_xml_tag(soap_buf, "NewTotalBytesSent", tx_bytes, sizeof(tx_bytes));
        }
    }

    int double_nat = 0;
    int cgnat = 0;
    int wan_suppressed = 0;
    uint32_t wan_ip_u = 0;
    if (wan_ip[0] == '\0' || strcmp(wan_ip, "0.0.0.0") == 0) {
        if (strcmp(conn_status, "Connected") == 0) {
            wan_suppressed = 1;
            double_nat = 1;
            snprintf(wan_ip, sizeof(wan_ip), "suppressed");
        } else {
            snprintf(wan_ip, sizeof(wan_ip), "none");
        }
    } else if (tul_parse_ipv4(wan_ip, &wan_ip_u) == 0) {
        if (is_rfc1918_ipv4(wan_ip_u)) {
            double_nat = 1;
        }
        if (is_cgnat_ipv4(wan_ip_u)) {
            cgnat = 1;
            double_nat = 1;
        }
    }

    char pub_ip[64] = "skipped";
    if (check_ext) {
        CURL *ec = curl_easy_init();
        if (ec) {
            char ebuf[128] = {0};
            curl_mem_t mem = { ebuf, 0, sizeof(ebuf) };
            curl_easy_setopt(ec, CURLOPT_URL, "https://api.ipify.org");
            curl_easy_setopt(ec, CURLOPT_HTTPGET, 1L);
            curl_easy_setopt(ec, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
            curl_easy_setopt(ec, CURLOPT_PROTOCOLS_STR, "https");
            curl_easy_setopt(ec, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
            curl_easy_setopt(ec, CURLOPT_TIMEOUT_MS, 2500L);
            curl_easy_setopt(ec, CURLOPT_WRITEFUNCTION, curl_write_cb);
            curl_easy_setopt(ec, CURLOPT_WRITEDATA, &mem);
            if (curl_easy_perform(ec) == CURLE_OK && ebuf[0] != '\0') {
                snprintf(pub_ip, sizeof(pub_ip), "%.63s", ebuf);
                if (wan_ip_u != 0 && strcmp(pub_ip, wan_ip) != 0) {
                    double_nat = 1;
                }
            } else {
                snprintf(pub_ip, sizeof(pub_ip), "unreachable");
            }
            curl_easy_cleanup(ec);
        }
    }

    unsigned long long up_sec = strtoull(uptime_s, NULL, 10);
    unsigned long long down_mbps = strtoull(down_bps, NULL, 10) / 1000000ULL;
    unsigned long long up_mbps = strtoull(up_bps, NULL, 10) / 1000000ULL;
    unsigned long long rx_b = strtoull(rx_bytes, NULL, 10);
    unsigned long long tx_b = strtoull(tx_bytes, NULL, 10);

    char raw_sig[512];
    snprintf(raw_sig, sizeof(raw_sig), "%s|%s|%s|%s|%d|%d",
             gw, model, wan_ip, conn_status, double_nat, cgnat);
    char sha[65];
    tul_sha256_hex((const uint8_t *)raw_sig, strlen(raw_sig), sha);

    if (as_json) {
        char e_gw[128], e_wan[128], e_pub[128], e_st[128], e_nat[32], e_acc[128];
        char e_srv[256], e_loc[384], e_fr[256], e_mf[256], e_md[256];
        tul_json_escape(gw, e_gw, sizeof(e_gw));
        tul_json_escape(wan_ip, e_wan, sizeof(e_wan));
        tul_json_escape(pub_ip, e_pub, sizeof(e_pub));
        tul_json_escape(conn_status, e_st, sizeof(e_st));
        tul_json_escape(nat_en, e_nat, sizeof(e_nat));
        tul_json_escape(access_type, e_acc, sizeof(e_acc));
        tul_json_escape(ssdp_server, e_srv, sizeof(e_srv));
        tul_json_escape(ssdp_location, e_loc, sizeof(e_loc));
        tul_json_escape(friendly, e_fr, sizeof(e_fr));
        tul_json_escape(manuf, e_mf, sizeof(e_mf));
        tul_json_escape(model, e_md, sizeof(e_md));
        snprintf(out, out_cap,
                 "{\"gateway\":\"%s\",\"upnp_discovered\":true,\"server\":\"%s\","
                 "\"location\":\"%s\",\"friendly_name\":\"%s\",\"manufacturer\":\"%s\","
                 "\"model\":\"%s\",\"wan_ip\":\"%s\",\"public_ip\":\"%s\","
                 "\"connection_status\":\"%s\",\"uptime_sec\":%llu,\"nat_enabled\":\"%s\","
                 "\"wan_access\":\"%s\",\"downstream_mbps\":%llu,\"upstream_mbps\":%llu,"
                 "\"wan_rx_bytes\":%llu,\"wan_tx_bytes\":%llu,"
                 "\"double_nat\":%s,\"cgnat\":%s,\"sha256\":\"%s\"}",
                 e_gw, e_srv, e_loc, e_fr, e_mf, e_md, e_wan, e_pub,
                 e_st, up_sec, e_nat, e_acc, down_mbps, up_mbps,
                 rx_b, tx_b, double_nat ? "true" : "false",
                 cgnat ? "true" : "false", sha);
    } else {
        unsigned long long hrs = up_sec / 3600ULL;
        unsigned long long mins = (up_sec % 3600ULL) / 60ULL;
        unsigned long long secs = up_sec % 60ULL;
        const char *verdict = "PASS: Single NAT";
        if (wan_suppressed) {
            verdict = "WARN: DOUBLE-NAT (UPnP suppressed private/CGNAT WAN IP)";
        } else if (double_nat) {
            verdict = "WARN: DOUBLE-NAT DETECTED (RFC1918/Upstream NAT)";
        }
        snprintf(out, out_cap,
                 "=== UPnP IGD LIVE ROUTER TELEMETRY (%s) ===\n"
                 "Device:        %s (%s / %s)\n"
                 "UPnP Server:   %s\n"
                 "Location:      %s\n"
                 "WAN Status:    %s | Access: %s | NAT: %s | Uptime: %lluh %llum %llus\n"
                 "WAN IP:        %s | Public IP: %s\n"
                 "NAT Verdict:   %s%s\n"
                 "Link Capacity: Down %llu Mbps / Up %llu Mbps\n"
                 "WAN Traffic:   RX %.2f MB (%llu B) | TX %.2f MB (%llu B)\n"
                 "SHA-256:       %s",
                 gw, friendly, manuf, model, ssdp_server, ssdp_location,
                 conn_status, access_type, nat_en, hrs, mins, secs,
                 wan_ip, pub_ip, verdict,
                 cgnat ? " [CGNAT 100.64.0.0/10]" : "",
                 down_mbps, up_mbps,
                 (double)rx_b / (1024.0 * 1024.0), rx_b,
                 (double)tx_b / (1024.0 * 1024.0), tx_b, sha);
    }
    return 0;
}

int tul_probe_latency(const char *host, uint16_t port, int count, int timeout_ms,
                      char *out, size_t out_cap, int as_json)
{
    if (!host || host[0] == '\0' || !out || out_cap < 256U || tul_has_shell_metachar(host)) {
        return -1;
    }
    if (port == 0) port = 443;
    if (count < 1) count = 5;
    if (count > 20) count = 20;
    if (timeout_ms < 100) timeout_ms = 100;
    if (timeout_ms > 5000) timeout_ms = 5000;

    char ip[64] = "";
    uint32_t tmp_ip = 0;
    double dns_ms = 0.0;
    if (tul_parse_ipv4(host, &tmp_ip) == 0) {
        tul_format_ipv4(tmp_ip, ip, sizeof(ip));
    } else if (tul_probe_dns(host, ip, sizeof(ip), &dns_ms) != 0) {
        snprintf(out, out_cap,
                 as_json ? "{\"error\":\"DNS resolution failed\"}" : "Latency failed: DNS resolution failed");
        return -1;
    }

    double samples[20];
    int ok_cnt = 0;
    double min_ms = 1e9, max_ms = 0.0, sum_ms = 0.0, jitter_sum = 0.0;
    int jitter_n = 0;
    double prev_ok = 0.0;
    int have_prev = 0;

    for (int i = 0; i < count; ++i) {
        double rtt = 0.0;
        int ok = (tul_probe_port(ip, port, timeout_ms, &rtt) == 0);
        if (ok) {
            samples[ok_cnt++] = rtt;
            if (rtt < min_ms) min_ms = rtt;
            if (rtt > max_ms) max_ms = rtt;
            sum_ms += rtt;
            if (have_prev) {
                double diff = rtt - prev_ok;
                if (diff < 0.0) diff = -diff;
                jitter_sum += diff;
                jitter_n++;
            }
            prev_ok = rtt;
            have_prev = 1;
        }
        if (i + 1 < count) {
            struct timespec ts = { 0, 60000000L };
            nanosleep(&ts, NULL);
        }
    }

    double avg_ms = (ok_cnt > 0) ? (sum_ms / (double)ok_cnt) : 0.0;
    double jitter_ms = (jitter_n > 0) ? (jitter_sum / (double)jitter_n) : 0.0;
    if (ok_cnt == 0) {
        min_ms = 0.0;
    }
    double loss_pct = 100.0 * (double)(count - ok_cnt) / (double)count;

    char sig_in[256];
    snprintf(sig_in, sizeof(sig_in), "%s:%u|%d/%d|%.2f", ip, (unsigned)port, ok_cnt, count, avg_ms);
    char sha[65];
    tul_sha256_hex((const uint8_t *)sig_in, strlen(sig_in), sha);

    if (as_json) {
        char e_host[256];
        tul_json_escape(host, e_host, sizeof(e_host));
        snprintf(out, out_cap,
                 "{\"host\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"sent\":%d,\"received\":%d,"
                 "\"loss_pct\":%.1f,\"min_ms\":%.2f,\"avg_ms\":%.2f,\"max_ms\":%.2f,"
                 "\"jitter_ms\":%.2f,\"sha256\":\"%s\"}",
                 e_host, ip, (unsigned)port, count, ok_cnt, loss_pct,
                 min_ms, avg_ms, max_ms, jitter_ms, sha);
    } else {
        size_t pos = 0U;
        (void)tul_append_fmt(out, out_cap, &pos,
                             "TCP Latency %s (%s:%u) | %d/%d ok (%.1f%% loss)\n"
                             "RTT: min=%.2f ms | avg=%.2f ms | max=%.2f ms | jitter=%.2f ms\n",
                             host, ip, (unsigned)port, ok_cnt, count, loss_pct,
                             min_ms, avg_ms, max_ms, jitter_ms);
        if (ok_cnt > 0) {
            if (tul_append_fmt(out, out_cap, &pos, "Samples: ") == 0) {
                for (int i = 0; i < ok_cnt; ++i) {
                    if (tul_append_fmt(out, out_cap, &pos, "%s%.2fms", i ? " " : "", samples[i]) != 0) {
                        break;
                    }
                }
                (void)tul_append_fmt(out, out_cap, &pos, "\n");
            }
        }
        (void)tul_append_fmt(out, out_cap, &pos, "SHA-256: %s", sha);
    }
    return (ok_cnt > 0) ? 0 : -1;
}


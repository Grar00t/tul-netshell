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
    if (!spec || !ports || max_ports <= 0 || !out_count) {
        return -1;
    }
    *out_count = 0;
    char buf[512];
    if (strlen(spec) >= sizeof(buf)) {
        return -1;
    }
    snprintf(buf, sizeof(buf), "%s", spec);

    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        if (*out_count >= max_ports) {
            return -1;
        }
        for (size_t i = 0; tok[i] != '\0'; ++i) {
            if (!isdigit((unsigned char)tok[i])) {
                return -1;
            }
        }
        long p = strtol(tok, NULL, 10);
        if (p < 1 || p > 65535) {
            return -1;
        }
        ports[(*out_count)++] = (uint16_t)p;
    }
    return (*out_count > 0) ? 0 : -1;
}

static void peek_banner(int fd, char *banner, size_t cap)
{
    banner[0] = '\0';
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 150) <= 0 || !(pfd.revents & POLLIN)) {
        return;
    }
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
                peek_banner(fd, report->results[base + i].banner,
                            sizeof(report->results[base + i].banner));
                close(fd);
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
            if (pr <= 0) {
                break;
            }
            for (int i = 0; i < batch; ++i) {
                if (done[i] || pfds[i].revents == 0) {
                    continue;
                }
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    report->results[base + i].state = TUL_PORT_OPEN;
                    report->results[base + i].rtt_ms = monotonic_ms() - start_t[i];
                    peek_banner(fds[i], report->results[base + i].banner,
                                sizeof(report->results[base + i].banner));
                } else {
                    report->results[base + i].state = TUL_PORT_CLOSED;
                    report->results[base + i].rtt_ms = monotonic_ms() - start_t[i];
                }
                close(fds[i]);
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
    int pos = snprintf(body, sizeof(body), "%s|%d|%d|%d",
                       report->target, report->open_count,
                       report->closed_count, report->filtered_count);
    for (int i = 0; i < report->port_count && pos > 0 && (size_t)pos < sizeof(body) - 64U; ++i) {
        pos += snprintf(body + pos, sizeof(body) - (size_t)pos, "|%u:%d",
                        (unsigned)report->results[i].port, (int)report->results[i].state);
    }
    tul_sha256_hex((const uint8_t *)body, strlen(body), report->sha256);
    return 0;
}

int tul_format_scan_report(const tul_scan_report_t *report, char *out, size_t out_cap, int as_json)
{
    if (!report || !out || out_cap == 0) {
        return -1;
    }
    size_t pos = 0;
    if (as_json) {
        pos += (size_t)snprintf(out + pos, out_cap - pos,
                                "{\"target\":\"%s\",\"open\":%d,\"closed\":%d,"
                                "\"filtered\":%d,\"ports\":[",
                                report->target, report->open_count,
                                report->closed_count, report->filtered_count);
        for (int i = 0; i < report->port_count && pos + 128U < out_cap; ++i) {
            const char *st = (report->results[i].state == TUL_PORT_OPEN) ? "open" :
                             (report->results[i].state == TUL_PORT_CLOSED) ? "closed" : "filtered";
            char esc[256];
            tul_json_escape(report->results[i].banner, esc, sizeof(esc));
            pos += (size_t)snprintf(out + pos, out_cap - pos,
                                    "%s{\"port\":%u,\"state\":\"%s\",\"rtt_ms\":%.2f,\"banner\":\"%s\"}",
                                    (i > 0) ? "," : "",
                                    (unsigned)report->results[i].port,
                                    st, report->results[i].rtt_ms, esc);
        }
        snprintf(out + pos, out_cap - pos, "],\"sha256\":\"%s\"}", report->sha256);
    } else {
        pos += (size_t)snprintf(out + pos, out_cap - pos,
                                "Scan Target: %s (open=%d closed=%d filtered=%d)\n",
                                report->target, report->open_count,
                                report->closed_count, report->filtered_count);
        for (int i = 0; i < report->port_count && pos + 96U < out_cap; ++i) {
            const char *st = (report->results[i].state == TUL_PORT_OPEN) ? "open" :
                             (report->results[i].state == TUL_PORT_CLOSED) ? "closed" : "filtered";
            pos += (size_t)snprintf(out + pos, out_cap - pos,
                                    "  %5u/tcp  %-8s  %6.2f ms  %s\n",
                                    (unsigned)report->results[i].port, st,
                                    report->results[i].rtt_ms,
                                    report->results[i].banner[0] ? report->results[i].banner : "-");
        }
        snprintf(out + pos, out_cap - pos, "SHA-256 Receipt: %s", report->sha256);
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
    size_t bytes = size * nmemb;
    if (m->len + bytes >= m->cap) {
        bytes = (m->cap > m->len + 1U) ? (m->cap - m->len - 1U) : 0U;
    }
    if (bytes > 0U) {
        memcpy(m->buf + m->len, ptr, bytes);
        m->len += bytes;
        m->buf[m->len] = '\0';
    }
    return size * nmemb;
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
    int sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd >= 0) {
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 300000;
        setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in mcast;
        memset(&mcast, 0, sizeof(mcast));
        mcast.sin_family = AF_INET;
        mcast.sin_port = htons(1900);
        inet_pton(AF_INET, "239.255.255.250", &mcast.sin_addr);
        const char *msg =
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        if (sendto(sfd, msg, strlen(msg), 0, (struct sockaddr *)&mcast, sizeof(mcast)) > 0) {
            char rbuf[512];
            if (recvfrom(sfd, rbuf, sizeof(rbuf) - 1U, 0, NULL, NULL) > 0) {
                ssdp_hit = 1;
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
        snprintf(out, out_cap,
                 "{\"gateway\":\"%s\",\"upnp_ssdp\":%s,\"external_ip\":\"%s\","
                 "\"cgnat_detected\":%s,\"sha256\":\"%s\"}",
                 gw, ssdp_hit ? "true" : "false", ext_ip,
                 cgnat ? "true" : "false", sha);
    } else {
        snprintf(out, out_cap,
                 "Gateway:     %s\nUPnP SSDP:   %s\nExternal IP: %s\n"
                 "CGNAT:       %s\nSHA-256:     %s",
                 gw, ssdp_hit ? "discovered" : "none", ext_ip,
                 cgnat ? "YES (100.64.0.0/10)" : "no", sha);
    }
    return 0;
}


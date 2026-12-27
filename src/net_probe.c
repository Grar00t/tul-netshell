#include "net_probe.h"
#include "os_bridge.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    size_t limit;
} curl_buf_t;

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0U) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    curl_buf_t *b = (curl_buf_t *)userdata;
    size_t chunk = size * nmemb;
    if (b->len + chunk >= b->limit) {
        if (b->len >= b->limit - 1U) return 0U;
        chunk = b->limit - 1U - b->len;
    }
    if (b->len + chunk + 1U > b->cap) {
        size_t ncap = b->cap ? b->cap * 2U : 4096U;
        while (ncap < b->len + chunk + 1U) ncap *= 2U;
        if (ncap > b->limit) ncap = b->limit;
        char *nb = (char *)realloc(b->data, ncap);
        if (!nb) return 0U;
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, ptr, chunk);
    b->len += chunk;
    b->data[b->len] = '\0';
    return chunk;
}

static int parse_http_url(const char *url, char *host_out, size_t host_cap, int *port_out, char *path_out, size_t path_cap)
{
    if (!url || strncmp(url, "http://", 7U) != 0) return 0;
    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    const char *colon = strchr(p, ':');
    const char *host_end = slash ? slash : p + strlen(p);
    int port = 80;
    if (colon && colon < host_end) {
        host_end = colon;
        port = atoi(colon + 1);
        if (port <= 0 || port > 65535) return 0;
    }
    size_t hlen = (size_t)(host_end - p);
    if (hlen == 0U || hlen >= host_cap) return 0;
    memcpy(host_out, p, hlen);
    host_out[hlen] = '\0';
    if (port_out) *port_out = port;
    if (path_out && path_cap > 0U) {
        copy_str(path_out, path_cap, slash ? slash : "/");
    }
    return 1;
}

static int extract_xml_tag(const char *block, size_t block_len, const char *tag, char *out, size_t out_cap)
{
    char open_t[64], close_t[64];
    snprintf(open_t, sizeof(open_t), "<%s>", tag);
    snprintf(close_t, sizeof(close_t), "</%s>", tag);
    const char *a = strstr(block, open_t);
    if (!a || (size_t)(a - block) >= block_len) return 0;
    a += strlen(open_t);
    const char *b = strstr(a, close_t);
    if (!b || (size_t)(b - block) > block_len) return 0;
    while (a < b && isspace((unsigned char)*a)) ++a;
    while (b > a && isspace((unsigned char)b[-1])) --b;
    size_t n = (size_t)(b - a);
    if (n >= out_cap) n = out_cap - 1U;
    memcpy(out, a, n);
    out[n] = '\0';
    return 1;
}

static int is_wan_urn(const char *urn)
{
    return strcmp(urn, "urn:schemas-upnp-org:service:WANIPConnection:1") == 0 ||
           strcmp(urn, "urn:schemas-upnp-org:service:WANIPConnection:2") == 0 ||
           strcmp(urn, "urn:schemas-upnp-org:service:WANPPPConnection:1") == 0 ||
           strcmp(urn, "urn:dslforum-org:service:WANIPConnection:1") == 0 ||
           strcmp(urn, "urn:dslforum-org:service:WANPPPConnection:1") == 0;
}

size_t tul_parse_upnp_xml(const char *xml, const char *location_url,
                          tul_upnp_service_t *out, size_t max_count)
{
    if (!xml || !location_url || !out || max_count == 0U) return 0U;
    char host[64], base_path[256];
    int port = 80;
    if (!parse_http_url(location_url, host, sizeof(host), &port, base_path, sizeof(base_path))) {
        return 0U;
    }

    size_t count = 0U;
    const char *p = xml;
    while (count < max_count) {
        const char *s = strstr(p, "<service>");
        if (!s) break;
        const char *e = strstr(s, "</service>");
        if (!e) break;
        size_t blen = (size_t)(e - s) + 10U;
        char urn[128], ctrl[256];
        if (extract_xml_tag(s, blen, "serviceType", urn, sizeof(urn)) &&
            extract_xml_tag(s, blen, "controlURL", ctrl, sizeof(ctrl)) &&
            is_wan_urn(urn) && ctrl[0] != '\0') {
            tul_upnp_service_t *sv = &out[count++];
            memset(sv, 0, sizeof(*sv));
            copy_str(sv->host, sizeof(sv->host), host);
            sv->port = port;
            copy_str(sv->location, sizeof(sv->location), location_url);
            copy_str(sv->service_urn, sizeof(sv->service_urn), urn);
            if (strncmp(ctrl, "http://", 7U) == 0) {
                copy_str(sv->control_url, sizeof(sv->control_url), ctrl);
            } else if (ctrl[0] == '/') {
                snprintf(sv->control_url, sizeof(sv->control_url), "http://%.63s:%d%.160s", host, port, ctrl);
            } else {
                snprintf(sv->control_url, sizeof(sv->control_url), "http://%.63s:%d/%.160s", host, port, ctrl);
            }
        }
        p = e + 10;
    }
    return count;
}

static int ssdp_discover_host(const char *target_host, char *loc_out, size_t loc_cap)
{
    if (!target_host || !*target_host || !loc_out || loc_cap == 0U) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;

    struct timeval tv;
    tv.tv_sec = 1;
    tv.tv_usec = 200000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    const char *targets[2] = { target_host, "239.255.255.250" };
    for (int t = 0; t < 2; ++t) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(1900);
        if (inet_pton(AF_INET, targets[t], &dst.sin_addr) != 1) continue;
        char req[320];
        int rlen = snprintf(req, sizeof(req),
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: %s:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            targets[t]);
        if (rlen > 0) {
            (void)sendto(fd, req, (size_t)rlen, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
    }

    int found = 0;
    char buf[4096];
    for (int tries = 0; tries < 8 && !found; ++tries) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1U, 0, NULL, NULL);
        if (n <= 0) break;
        buf[n] = '\0';
        const char *p = buf;
        while (*p) {
            const char *eol = strstr(p, "\r\n");
            size_t llen = eol ? (size_t)(eol - p) : strlen(p);
            if (llen > 9U &&
                tolower((unsigned char)p[0]) == 'l' &&
                tolower((unsigned char)p[1]) == 'o' &&
                tolower((unsigned char)p[2]) == 'c' &&
                tolower((unsigned char)p[3]) == 'a' &&
                tolower((unsigned char)p[4]) == 't' &&
                tolower((unsigned char)p[5]) == 'i' &&
                tolower((unsigned char)p[6]) == 'o' &&
                tolower((unsigned char)p[7]) == 'n' &&
                p[8] == ':') {
                const char *v = p + 9;
                const char *ve = p + llen;
                while (v < ve && isspace((unsigned char)*v)) ++v;
                size_t vlen = (size_t)(ve - v);
                if (vlen > 0U && vlen < loc_cap) {
                    char cand[256];
                    if (vlen >= sizeof(cand)) vlen = sizeof(cand) - 1U;
                    memcpy(cand, v, vlen);
                    cand[vlen] = '\0';
                    char h[64];
                    int port = 0;
                    if (parse_http_url(cand, h, sizeof(h), &port, NULL, 0U) &&
                        strcmp(h, target_host) == 0) {
                        copy_str(loc_out, loc_cap, cand);
                        found = 1;
                        break;
                    }
                }
            }
            if (!eol) break;
            p = eol + 2;
        }
    }
    close(fd);
    return found;
}

static int http_get_simple(const char *url, int https_only, char **out_body, long *out_code)
{
    CURL *c = curl_easy_init();
    if (!c) return -1;
    curl_buf_t buf = { NULL, 0U, 0U, 65536U };
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 4L);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, https_only ? "https" : "http,https");
#endif
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);
    CURLcode rc = curl_easy_perform(c);
    long code = 0L;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_cleanup(c);
    if (out_code) *out_code = code;
    if (rc != CURLE_OK || !buf.data) {
        free(buf.data);
        return -1;
    }
    *out_body = buf.data;
    return 0;
}

static int upnp_soap_post(const char *control_url, const char *urn, const char *action, char **out_body)
{
    CURL *c = curl_easy_init();
    if (!c) return -1;
    char body[512];
    snprintf(body, sizeof(body),
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:%s xmlns:u=\"%s\"/></s:Body></s:Envelope>",
        action, urn);

    char hdr_action[256];
    snprintf(hdr_action, sizeof(hdr_action), "SOAPAction: \"%s#%s\"", urn, action);

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, hdr_action);
    hdrs = curl_slist_append(hdrs, "Content-Type: text/xml; charset=\"utf-8\"");

    curl_buf_t buf = { NULL, 0U, 0U, 16384U };
    curl_easy_setopt(c, CURLOPT_URL, control_url);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 4L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http");
#endif
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);

    CURLcode rc = curl_easy_perform(c);
    long code = 0L;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
    if (rc != CURLE_OK || code != 200L || !buf.data) {
        free(buf.data);
        return -1;
    }
    *out_body = buf.data;
    return 0;
}

int tul_net_probe_nat(const char *target_host, int include_external, tul_nat_report_t *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));

    if (target_host && target_host[0]) {
        copy_str(out->gateway, sizeof(out->gateway), target_host);
    } else {
        tul_telemetry_t t;
        tul_os_get_telemetry(&t);
        copy_str(out->gateway, sizeof(out->gateway),
                 (strcmp(t.default_gw, "-") != 0) ? t.default_gw : "192.168.0.1");
    }

    char loc[256];
    if (ssdp_discover_host(out->gateway, loc, sizeof(loc))) {
        copy_str(out->upnp_location, sizeof(out->upnp_location), loc);
        char *xml = NULL;
        long code = 0L;
        if (http_get_simple(loc, 0, &xml, &code) == 0 && code == 200L) {
            tul_upnp_service_t svcs[TUL_MAX_UPNP_SERVICES];
            size_t ns = tul_parse_upnp_xml(xml, loc, svcs, TUL_MAX_UPNP_SERVICES);
            if (ns > 0U) {
                out->upnp_found = 1;
                char h[64], cpath[128];
                int port = 80;
                parse_http_url(svcs[0].control_url, h, sizeof(h), &port, cpath, sizeof(cpath));
                copy_str(out->upnp_control, sizeof(out->upnp_control), cpath);
                copy_str(out->upnp_urn, sizeof(out->upnp_urn), svcs[0].service_urn);

                char *resp = NULL;
                if (upnp_soap_post(svcs[0].control_url, svcs[0].service_urn, "GetExternalIPAddress", &resp) == 0) {
                    char ip[64] = "";
                    if (extract_xml_tag(resp, strlen(resp), "NewExternalIPAddress", ip, sizeof(ip))) {
                        copy_str(out->upnp_wan_ip, sizeof(out->upnp_wan_ip), ip);
                    }
                    free(resp);
                }
                if (upnp_soap_post(svcs[0].control_url, svcs[0].service_urn, "GetStatusInfo", &resp) == 0) {
                    char st[64] = "", up[32] = "";
                    if (extract_xml_tag(resp, strlen(resp), "NewConnectionStatus", st, sizeof(st))) {
                        copy_str(out->upnp_conn_status, sizeof(out->upnp_conn_status), st);
                    }
                    if (extract_xml_tag(resp, strlen(resp), "NewUptime", up, sizeof(up))) {
                        out->upnp_uptime = strtoul(up, NULL, 10);
                    }
                    free(resp);
                }
            }
            free(xml);
        }
    }

    if (include_external) {
        char *body = NULL;
        long code = 0L;
        if (http_get_simple("https://api.ipify.org", 1, &body, &code) == 0 && code == 200L) {
            char *nl = strpbrk(body, "\r\n ");
            if (nl) *nl = '\0';
            if (tul_validate_ipv4(body)) {
                copy_str(out->egress_ip, sizeof(out->egress_ip), body);
                out->egress_found = 1;
            }
            free(body);
        }
    }

    /* Classify NAT state honestly */
    if (!out->upnp_found) {
        copy_str(out->nat_verdict, sizeof(out->nat_verdict),
                 out->egress_found ? "NO_UPNP_EGRESS_ONLY" : "NO_UPNP");
    } else if (out->upnp_wan_ip[0] == '\0' || strcmp(out->upnp_wan_ip, "0.0.0.0") == 0) {
        copy_str(out->nat_verdict, sizeof(out->nat_verdict), "DOUBLE_NAT_OR_EMPTY_WAN");
    } else {
        uint32_t wip = 0U;
        if (tul_parse_ipv4(out->upnp_wan_ip, &wip)) {
            if (tul_ipv4_is_private(wip)) {
                copy_str(out->nat_verdict, sizeof(out->nat_verdict), "DOUBLE_NAT_RFC1918");
            } else if (tul_ipv4_is_cgnat(wip)) {
                copy_str(out->nat_verdict, sizeof(out->nat_verdict), "CGNAT_RFC6598");
            } else if (out->egress_found && strcmp(out->upnp_wan_ip, out->egress_ip) != 0) {
                copy_str(out->nat_verdict, sizeof(out->nat_verdict), "NAT_MISMATCH");
            } else {
                copy_str(out->nat_verdict, sizeof(out->nat_verdict), "PUBLIC_DIRECT");
            }
        } else {
            copy_str(out->nat_verdict, sizeof(out->nat_verdict), "INVALID_WAN_IP");
        }
    }
    return 0;
}

int tul_net_probe_wan_opts(const char *target_host, int include_external, char *json_out, size_t out_cap)
{
    if (!json_out || out_cap < 128U) return -1;
    tul_nat_report_t r;
    if (tul_net_probe_nat(target_host, include_external, &r) != 0) return -1;

    char core[1024];
    int n = snprintf(core, sizeof(core),
        "{\"gateway\":\"%s\",\"upnp_found\":%s,\"upnp_location\":\"%s\","
        "\"upnp_control\":\"%s\",\"upnp_urn\":\"%s\",\"upnp_wan_ip\":\"%s\","
        "\"upnp_status\":\"%s\",\"upnp_uptime\":%lu,\"egress_ip\":\"%s\","
        "\"nat_verdict\":\"%s\"}",
        r.gateway, r.upnp_found ? "true" : "false", r.upnp_location,
        r.upnp_control, r.upnp_urn, r.upnp_wan_ip,
        r.upnp_conn_status, r.upnp_uptime, r.egress_ip, r.nat_verdict);
    if (n <= 0 || (size_t)n >= sizeof(core)) return -1;

    tul_sha256_hex((const uint8_t *)core, (size_t)n, r.sha256);
    int m = snprintf(json_out, out_cap, "{\"probe\":%s,\"sha256\":\"%s\"}", core, r.sha256);
    return (m > 0 && (size_t)m < out_cap) ? 0 : -1;
}

int tul_net_probe_wan(char *json_out, size_t out_cap)
{
    return tul_net_probe_wan_opts(NULL, 0, json_out, out_cap);
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int tul_net_probe_dns(const char *hostname, tul_dns_result_t *out)
{
    if (!hostname || !*hostname || !out) return -1;
    memset(out, 0, sizeof(*out));
    copy_str(out->host, sizeof(out->host), hostname);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    double t0 = now_ms();
    int rc = getaddrinfo(hostname, NULL, &hints, &res);
    out->latency_ms = now_ms() - t0;
    if (rc != 0 || !res) {
        copy_str(out->resolved_ip, sizeof(out->resolved_ip), "NXDOMAIN/ERR");
        out->ok = 0;
        return -1;
    }
    const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)res->ai_addr;
    inet_ntop(AF_INET, &sin->sin_addr, out->resolved_ip, sizeof(out->resolved_ip));
    freeaddrinfo(res);
    out->ok = 1;
    return 0;
}

int tul_net_probe_tcp_port(const char *host, int port, int timeout_ms, tul_port_result_t *out)
{
    if (!host || !*host || port <= 0 || port > 65535 || !out) return -1;
    memset(out, 0, sizeof(*out));
    copy_str(out->host, sizeof(out->host), host);
    out->port = port;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    double t0 = now_ms();
    int cr = connect(fd, res->ai_addr, res->ai_addrlen);
    int is_open = 0;
    if (cr == 0) {
        is_open = 1;
    } else if (errno == EINPROGRESS) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 1500) > 0) {
            int err = 0;
            socklen_t elen = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                is_open = 1;
            }
        }
    }
    out->latency_ms = now_ms() - t0;
    out->open = is_open;
    close(fd);
    freeaddrinfo(res);
    return 0;
}

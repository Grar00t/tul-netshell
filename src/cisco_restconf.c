#include "cisco_restconf.h"
#include "tul_util.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} rc_buf_t;

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0U) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static size_t rc_write_cb(void *ptr, size_t size, size_t nmemb, void *ud)
{
    rc_buf_t *b = (rc_buf_t *)ud;
    size_t chunk = size * nmemb;
    if (!b->buf || b->cap == 0U) return 0U;
    if (b->len + chunk >= b->cap) {
        chunk = (b->cap - 1U > b->len) ? (b->cap - 1U - b->len) : 0U;
    }
    if (chunk > 0U) {
        memcpy(b->buf + b->len, ptr, chunk);
        b->len += chunk;
        b->buf[b->len] = '\0';
    }
    return size * nmemb;
}

int tul_cisco_cfg_from_env(tul_cisco_cfg_t *out)
{
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    const char *h = getenv("TUL_CISCO_HOST");
    const char *p = getenv("TUL_CISCO_PORT");
    const char *u = getenv("TUL_CISCO_USER");
    const char *pw = getenv("TUL_CISCO_PASS");
    const char *insec = getenv("TUL_CISCO_INSECURE");

    copy_str(out->host, sizeof(out->host), h ? h : "");
    out->port = (p && p[0]) ? atoi(p) : 443;
    if (out->port <= 0 || out->port > 65535) out->port = 443;
    copy_str(out->user, sizeof(out->user), u ? u : "");
    copy_str(out->pass, sizeof(out->pass), pw ? pw : "");
    out->verify_tls = (insec && strcmp(insec, "1") == 0) ? 0 : 1;
    return out->host[0] != '\0';
}

const char *tul_cisco_resource_path(const char *resource)
{
    if (!resource) return NULL;
    if (strcmp(resource, "interfaces") == 0)
        return "/restconf/data/ietf-interfaces:interfaces";
    if (strcmp(resource, "interfaces-oper") == 0)
        return "/restconf/data/Cisco-IOS-XE-interfaces-oper:interfaces";
    if (strcmp(resource, "routes") == 0)
        return "/restconf/data/ietf-routing:routing-state";
    if (strcmp(resource, "static-routes") == 0)
        return "/restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list";
    if (strcmp(resource, "hostname") == 0)
        return "/restconf/data/Cisco-IOS-XE-native:native/hostname";
    return NULL;
}

int tul_cisco_static_route_path(const char *prefix_or_cidr, const char *mask_opt,
                                char *path_out, size_t path_cap)
{
    if (!prefix_or_cidr || !path_out || path_cap < 128U) return -1;
    char pfx_s[16], mask_s[16];

    if (strchr(prefix_or_cidr, '/') != NULL) {
        tul_cidr_info_t c;
        if (!tul_parse_cidr(prefix_or_cidr, &c)) return -1;
        tul_format_ipv4(c.network, pfx_s);
        tul_format_ipv4(c.mask, mask_s);
    } else {
        if (!mask_opt || !tul_validate_ipv4(prefix_or_cidr) || !tul_validate_ipv4(mask_opt)) {
            return -1;
        }
        copy_str(pfx_s, sizeof(pfx_s), prefix_or_cidr);
        copy_str(mask_s, sizeof(mask_s), mask_opt);
    }

    int n = snprintf(path_out, path_cap,
        "/restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list=%s,%s",
        pfx_s, mask_s);
    return (n > 0 && (size_t)n < path_cap) ? 0 : -1;
}

static int safe_host(const char *h)
{
    if (!h || !h[0]) return 0;
    for (const char *p = h; *p; ++p) {
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '-') return 0;
    }
    return 1;
}

static int perform_restconf_get(const char *url, const char *user, const char *pass,
                                int verify_tls, char *out, size_t out_cap, long *http_status_out)
{
    if (!url || !out || out_cap < 16U) return -1;
    out[0] = '\0';
    if (http_status_out) *http_status_out = 0L;

    if (strncmp(url, "https://", 8U) != 0) return -1;
    if (!strstr(url, "/restconf/data/")) return -1;
    if (strstr(url, "..") != NULL) return -1;

    CURL *c = curl_easy_init();
    if (!c) return -1;

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/yang-data+json");

    rc_buf_t b = { out, 0U, out_cap };
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 4L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 6L);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, verify_tls ? 1L : 0L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, verify_tls ? 2L : 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
#endif
    if (user && user[0]) {
        curl_easy_setopt(c, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
        curl_easy_setopt(c, CURLOPT_USERNAME, user);
        curl_easy_setopt(c, CURLOPT_PASSWORD, pass ? pass : "");
    }
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, rc_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);

    CURLcode rc = curl_easy_perform(c);
    long code = 0L;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    if (http_status_out) *http_status_out = code;
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);

    if (rc != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"curl_failed\",\"detail\":\"%s\"}", curl_easy_strerror(rc));
        return -1;
    }
    return (code >= 200L && code < 300L) ? 0 : -1;
}

int tul_cisco_query(const tul_cisco_cfg_t *cfg, const char *resource,
                    char *out, size_t out_cap, long *http_status_out)
{
    if (!cfg || !safe_host(cfg->host)) {
        if (out && out_cap > 0U) {
            snprintf(out, out_cap,
                     "{\"error\":\"not_configured\",\"hint\":\"set TUL_CISCO_HOST, TUL_CISCO_USER, TUL_CISCO_PASS\"}");
        }
        return -1;
    }
    const char *path = tul_cisco_resource_path(resource);
    if (!path) {
        if (out && out_cap > 0U) {
            snprintf(out, out_cap,
                     "{\"error\":\"rejected_resource\",\"allowed\":[\"interfaces\",\"interfaces-oper\",\"routes\",\"static-routes\",\"hostname\"]}");
        }
        return -1;
    }
    char url[384];
    snprintf(url, sizeof(url), "https://%s:%d%s", cfg->host, cfg->port, path);
    return perform_restconf_get(url, cfg->user, cfg->pass, cfg->verify_tls, out, out_cap, http_status_out);
}

int tul_cisco_query_static_route(const tul_cisco_cfg_t *cfg,
                                 const char *prefix_or_cidr, const char *mask_opt,
                                 char *out, size_t out_cap, long *http_status_out)
{
    if (!cfg || !safe_host(cfg->host)) {
        if (out && out_cap > 0U) {
            snprintf(out, out_cap,
                     "{\"error\":\"not_configured\",\"hint\":\"set TUL_CISCO_HOST, TUL_CISCO_USER, TUL_CISCO_PASS\"}");
        }
        return -1;
    }
    char path[256];
    if (tul_cisco_static_route_path(prefix_or_cidr, mask_opt, path, sizeof(path)) != 0) {
        if (out && out_cap > 0U) {
            snprintf(out, out_cap, "{\"error\":\"invalid_static_route_key\"}");
        }
        return -1;
    }
    char url[512];
    snprintf(url, sizeof(url), "https://%s:%d%s", cfg->host, cfg->port, path);
    return perform_restconf_get(url, cfg->user, cfg->pass, cfg->verify_tls, out, out_cap, http_status_out);
}

int tul_cisco_restconf_get(const char *url, char *out, size_t out_cap)
{
    tul_cisco_cfg_t cfg;
    (void)tul_cisco_cfg_from_env(&cfg);
    return perform_restconf_get(url, cfg.user, cfg.pass, cfg.verify_tls, out, out_cap, NULL);
}

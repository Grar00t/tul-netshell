#include "cisco_restconf.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} rc_buf_t;

static size_t rc_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    rc_buf_t *m = (rc_buf_t *)userdata;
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

static int valid_restconf_host(const char *host)
{
    if (!host || host[0] == '\0' || strlen(host) > 128U) {
        return 0;
    }
    if (tul_has_shell_metachar(host) || strstr(host, "://") != NULL ||
        strchr(host, '/') != NULL || strchr(host, '@') != NULL ||
        strchr(host, '?') != NULL || strchr(host, '#') != NULL ||
        strchr(host, ' ') != NULL || strchr(host, '\t') != NULL) {
        return 0;
    }
    return 1;
}

int tul_cisco_query(const char *resource, const char *arg,
                    char *out, size_t out_cap, long *http_code)
{
    if (!resource || !out || out_cap == 0) {
        return -1;
    }
    if (tul_has_shell_metachar(resource) || (arg && tul_has_shell_metachar(arg))) {
        snprintf(out, out_cap, "Blocked: invalid characters in RESTCONF resource");
        return -1;
    }

    const char *host = getenv("TUL_CISCO_HOST");
    const char *user = getenv("TUL_CISCO_USER");
    const char *pass = getenv("TUL_CISCO_PASS");
    const char *port = getenv("TUL_CISCO_PORT");
    const char *insecure = getenv("TUL_CISCO_INSECURE");

    if (!host || !user || !pass || host[0] == '\0') {
        snprintf(out, out_cap,
                 "{\"error\":\"TUL_CISCO_HOST, TUL_CISCO_USER, and TUL_CISCO_PASS must be set\"}");
        return -1;
    }
    if (!valid_restconf_host(host)) {
        snprintf(out, out_cap, "{\"error\":\"invalid TUL_CISCO_HOST (plain host/IP only; HTTPS enforced)\"}");
        return -1;
    }
    const char *pstr = (port && port[0] != '\0') ? port : "443";
    long port_val = 0L;
    if (tul_parse_int_strict(pstr, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid TUL_CISCO_PORT\"}");
        return -1;
    }

    char path[256];
    if (strcmp(resource, "interfaces") == 0) {
        snprintf(path, sizeof(path), "/restconf/data/ietf-interfaces:interfaces");
    } else if (strcmp(resource, "interfaces-oper") == 0) {
        snprintf(path, sizeof(path), "/restconf/data/Cisco-IOS-XE-interfaces-oper:interfaces");
    } else if (strcmp(resource, "routes") == 0) {
        snprintf(path, sizeof(path), "/restconf/data/ietf-routing:routing-state");
    } else if (strcmp(resource, "static-routes") == 0) {
        snprintf(path, sizeof(path), "/restconf/data/Cisco-IOS-XE-native:native/ip/route");
    } else if (strcmp(resource, "static-route") == 0 && arg && arg[0] != '\0') {
        uint32_t net = 0, mask = 0;
        int pfx = 0;
        if (tul_parse_cidr(arg, &net, &mask, &pfx) != 0) {
            snprintf(out, out_cap, "{\"error\":\"invalid CIDR argument for static-route\"}");
            return -1;
        }
        char nbuf[32], mbuf[32];
        tul_format_ipv4(net, nbuf, sizeof(nbuf));
        tul_format_ipv4(mask, mbuf, sizeof(mbuf));
        snprintf(path, sizeof(path),
                 "/restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list=%s,%s",
                 nbuf, mbuf);
    } else if (strcmp(resource, "hostname") == 0) {
        snprintf(path, sizeof(path), "/restconf/data/Cisco-IOS-XE-native:native/hostname");
    } else {
        snprintf(out, out_cap, "{\"error\":\"unsupported RESTCONF resource\"}");
        return -1;
    }

    char url[512];
    int un = snprintf(url, sizeof(url), "https://%s:%ld%s", host, port_val, path);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        snprintf(out, out_cap, "{\"error\":\"RESTCONF URL exceeds buffer\"}");
        return -1;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }
    rc_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/yang-data+json");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_USERNAME, user);
    curl_easy_setopt(curl, CURLOPT_PASSWORD, pass);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, rc_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);

    if (insecure && strcmp(insecure, "1") == 0) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) {
        *http_code = code;
    }

    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"RESTCONF request failed: %s\"}",
                 curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    return (code >= 200 && code < 300) ? 0 : -1;
}


#include "cisco_ise.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} ise_buf_t;

static size_t ise_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    ise_buf_t *m = (ise_buf_t *)userdata;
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

static void ise_wipe_slist(struct curl_slist *list)
{
    for (struct curl_slist *it = list; it != NULL; it = it->next) {
        if (it->data) {
            tul_secure_wipe(it->data, strlen(it->data));
        }
    }
}

static int valid_ise_username(const char *s)
{
    if (!s || s[0] == '\0' || strlen(s) > 96U) {
        return 0;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == '@')) {
            return 0;
        }
    }
    return 1;
}

int tul_ise_build_endpoint(const char *op, const char *arg, tul_ise_endpoint_t *out)
{
    if (!op || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (tul_has_shell_metachar(op) || (arg && tul_has_shell_metachar(arg))) {
        return -1;
    }

    if (strcmp(op, "deployment-nodes") == 0) {
        out->is_mnt = 0;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/api/v1/deployment/node");
        snprintf(out->accept, sizeof(out->accept), "application/json");
        return 0;
    }
    if (strcmp(op, "certificates") == 0) {
        out->is_mnt = 0;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/api/v1/certs/system-certificate");
        snprintf(out->accept, sizeof(out->accept), "application/json");
        return 0;
    }
    if (strcmp(op, "policy-sets") == 0) {
        out->is_mnt = 0;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/api/v1/policy/network-access/policy-set");
        snprintf(out->accept, sizeof(out->accept), "application/json");
        return 0;
    }
    if (strcmp(op, "trusted-certs") == 0) {
        out->is_mnt = 0;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/api/v1/certs/trusted-certificate");
        snprintf(out->accept, sizeof(out->accept), "application/json");
        return 0;
    }
    if (strcmp(op, "authz-profiles") == 0) {
        out->is_mnt = 0;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/ers/config/authorizationprofile");
        snprintf(out->accept, sizeof(out->accept), "application/json");
        return 0;
    }
    if (strcmp(op, "mnt-version") == 0) {
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Version");
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "auth-failures") == 0) {
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/FailureReasons");
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "auth-list") == 0 && arg && arg[0] != '\0') {
        char norm[32];
        if (tul_validate_mac(arg, norm, sizeof(norm)) != 0) {
            return -1;
        }
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/AuthStatus/MACAddress/%s/0/10/All", norm);
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "active-count") == 0) {
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Session/ActiveCount");
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "active-list") == 0) {
        out->is_mnt = 1;
        out->is_heavy = 1; /* Heavy MnT read: gated by rate limiter + circuit breaker */
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Session/ActiveList");
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "session-by-mac") == 0 && arg && arg[0] != '\0') {
        char norm[32];
        if (tul_validate_mac(arg, norm, sizeof(norm)) != 0) {
            return -1;
        }
        out->is_mnt = 1;
        out->is_heavy = 0; /* Per-identifier MnT lookup (low cost) */
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Session/MACAddress/%s", norm);
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "session-by-ip") == 0 && arg && arg[0] != '\0') {
        uint32_t ip = 0;
        if (tul_parse_ipv4(arg, &ip) != 0) {
            return -1;
        }
        char ipbuf[32];
        tul_format_ipv4(ip, ipbuf, sizeof(ipbuf));
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Session/EndPointIPAddress/%s", ipbuf);
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    if (strcmp(op, "session-by-user") == 0 && arg && arg[0] != '\0') {
        if (!valid_ise_username(arg)) {
            return -1;
        }
        out->is_mnt = 1;
        out->is_heavy = 0;
        snprintf(out->path, sizeof(out->path), "/admin/API/mnt/Session/UserName/%s", arg);
        snprintf(out->accept, sizeof(out->accept), "application/xml");
        return 0;
    }
    return -1;
}

/* ---- MnT rate-gate and exponential backoff circuit breaker ---- */

static double g_last_heavy_s = -1.0;
static double g_backoff_until_s = -1.0;
static int g_consec_failures = 0;

static double env_double(const char *name, double def_val, double min_val, double max_val)
{
    const char *v = getenv(name);
    if (!v || v[0] == '\0') {
        return def_val;
    }
    char *end = NULL;
    double d = strtod(v, &end);
    if (end == v || d < min_val || d > max_val) {
        return def_val;
    }
    return d;
}

static double monotonic_now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

void tul_ise_gate_reset(void)
{
    g_last_heavy_s = -1.0;
    g_backoff_until_s = -1.0;
    g_consec_failures = 0;
}

int tul_ise_gate_check(int is_heavy, double now_s, double *retry_after_s)
{
    if (retry_after_s) {
        *retry_after_s = 0.0;
    }
    if (!is_heavy) {
        return 0;
    }
    if (g_backoff_until_s > 0.0 && now_s < g_backoff_until_s) {
        if (retry_after_s) {
            *retry_after_s = g_backoff_until_s - now_s;
        }
        return -1;
    }
    double min_iv = env_double("ISE_MNT_GATE_MIN_INTERVAL_S", 5.0, 0.0, 3600.0);
    if (min_iv > 0.0 && g_last_heavy_s >= 0.0 && (now_s - g_last_heavy_s) < min_iv) {
        if (retry_after_s) {
            *retry_after_s = min_iv - (now_s - g_last_heavy_s);
        }
        return -1;
    }
    return 0;
}

void tul_ise_gate_record(int is_heavy, double now_s, long http_code, int transport_err)
{
    if (!is_heavy) {
        return;
    }
    g_last_heavy_s = now_s;
    int distressed = transport_err || http_code == 502L || http_code == 503L || http_code == 504L;
    if (distressed) {
        g_consec_failures++;
        double base = env_double("ISE_MNT_GATE_BACKOFF_BASE_S", 5.0, 1.0, 600.0);
        double max_b = env_double("ISE_MNT_GATE_BACKOFF_MAX_S", 300.0, base, 3600.0);
        double mult = 1.0;
        for (int i = 1; i < g_consec_failures && i < 12; ++i) {
            mult *= 2.0;
        }
        double wait_s = base * mult;
        if (wait_s > max_b) {
            wait_s = max_b;
        }
        g_backoff_until_s = now_s + wait_s;
    } else {
        g_consec_failures = 0;
        g_backoff_until_s = -1.0;
    }
}

static int env_truthy(const char *name, int def_val)
{
    const char *v = getenv(name);
    if (!v || v[0] == '\0') {
        return def_val;
    }
    if (strcasecmp(v, "1") == 0 || strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0) {
        return 1;
    }
    if (strcasecmp(v, "0") == 0 || strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0) {
        return 0;
    }
    return def_val;
}

int tul_ise_query(const char *op, const char *arg, const char *per_user_auth,
                  char *out, size_t out_cap, long *http_code)
{
    if (!op || !out || out_cap < 128U) {
        return -1;
    }
    if (http_code) {
        *http_code = 0;
    }

    tul_ise_endpoint_t ep;
    if (tul_ise_build_endpoint(op, arg, &ep) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid ISE op or argument (allowed: deployment-nodes, certificates, policy-sets, active-count, active-list, session-by-mac, session-by-ip, session-by-user)\"}");
        return -1;
    }

    const char *ise_ip = getenv("ISE_IP");
    if (!ise_ip || ise_ip[0] == '\0' || strlen(ise_ip) > 128U ||
        tul_has_shell_metachar(ise_ip) ||
        strstr(ise_ip, "://") != NULL || strchr(ise_ip, '/') != NULL ||
        strchr(ise_ip, '@') != NULL || strchr(ise_ip, '?') != NULL ||
        strchr(ise_ip, '#') != NULL || strchr(ise_ip, ' ') != NULL) {
        snprintf(out, out_cap, "{\"error\":\"ISE_IP is not configured or invalid (plain host/IP only; HTTPS enforced)\"}");
        return -1;
    }

    const char *api_port = getenv("API_PORT");
    const char *port_str = (api_port && api_port[0] != '\0') ? api_port : "443";
    long port_val = 0L;
    if (tul_parse_int_strict(port_str, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid API_PORT\"}");
        return -1;
    }

    const char *cert = getenv("ISE_CLIENT_CERT");
    const char *key = getenv("ISE_CLIENT_KEY");
    const char *key_pass = getenv("ISE_CLIENT_KEY_PASSWORD");
    const char *svc_user = getenv("API_USERNAME");
    const char *svc_pass = getenv("API_PWD");
    const char *ca_bundle = getenv("ISE_CA_BUNDLE");
    int req_per_user = env_truthy("ISE_REQUIRE_PER_USER_CREDENTIAL", 0);
    int verify_cert = env_truthy("ISE_VERIFY_SERVER_CERT", 1);
    int verify_host = env_truthy("ISE_VERIFY_HOSTNAME", 1);

    int has_per_user = (per_user_auth && per_user_auth[0] != '\0' &&
                        !tul_has_shell_metachar(per_user_auth));
    int has_mtls = (cert && cert[0] != '\0' && key && key[0] != '\0');
    int has_svc = (svc_user && svc_user[0] != '\0' && svc_pass && svc_pass[0] != '\0');

    /* Auth precedence matches Cisco ISE official MCP:
     * 1. Per-user X-ISE-Authorization header
     * 2. mTLS client cert (Open APIs only; ISE MnT APIs do not support client-cert auth)
     * 3. Service account API_USERNAME / API_PWD (blocked when ISE_REQUIRE_PER_USER_CREDENTIAL=true) */
    int use_per_user = 0;
    int use_mtls = 0;
    int use_svc = 0;
    if (has_per_user) {
        use_per_user = 1;
    } else if (!ep.is_mnt && has_mtls) {
        use_mtls = 1;
    } else if (!req_per_user && has_svc) {
        use_svc = 1;
    } else {
        snprintf(out, out_cap,
                 "{\"error\":\"ISE credentials required (%s)\"}",
                 req_per_user ? "X-ISE-Authorization header enforced" :
                 ep.is_mnt ? "MnT requires X-ISE-Authorization or API_USERNAME/API_PWD" :
                             "set X-ISE-Authorization, ISE_CLIENT_CERT+ISE_CLIENT_KEY, or API_USERNAME+API_PWD");
        return -1;
    }

    double now_s = monotonic_now_s();
    double retry_s = 0.0;
    if (tul_ise_gate_check(ep.is_heavy, now_s, &retry_s) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"ISE_BUSY\",\"retry_after_s\":%.1f,\"note\":\"MnT rate-gate/circuit-breaker active\"}",
                 retry_s);
        return -1;
    }

    char url[512];
    int un = snprintf(url, sizeof(url), "https://%s:%ld%s", ise_ip, port_val, ep.path);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        snprintf(out, out_cap, "{\"error\":\"ISE URL exceeds buffer\"}");
        return -1;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }

    ise_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    char acc_hdr[96];
    snprintf(acc_hdr, sizeof(acc_hdr), "Accept: %s", ep.accept);
    hdrs = curl_slist_append(hdrs, acc_hdr);

    if (use_per_user) {
        char auth_hdr[384];
        int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: %s", per_user_auth);
        if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
            tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
            curl_slist_free_all(hdrs);
            curl_easy_cleanup(curl);
            snprintf(out, out_cap, "{\"error\":\"ISE Authorization header too large\"}");
            return -1;
        }
        hdrs = curl_slist_append(hdrs, auth_hdr);
        tul_secure_wipe(auth_hdr, sizeof(auth_hdr));
    } else if (use_mtls) {
        curl_easy_setopt(curl, CURLOPT_SSLCERT, cert);
        curl_easy_setopt(curl, CURLOPT_SSLKEY, key);
        if (key_pass && key_pass[0] != '\0') {
            curl_easy_setopt(curl, CURLOPT_KEYPASSWD, key_pass);
        }
    } else if (use_svc) {
        curl_easy_setopt(curl, CURLOPT_USERNAME, svc_user);
        curl_easy_setopt(curl, CURLOPT_PASSWORD, svc_pass);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L); /* strictly read-only GET */
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 8000L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ise_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);

    if (ca_bundle && ca_bundle[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_bundle);
    }
    if (!verify_cert) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, verify_host ? 2L : 0L);
    }

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) {
        *http_code = code;
    }

    ise_wipe_slist(hdrs);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    tul_ise_gate_record(ep.is_heavy, monotonic_now_s(), code, res != CURLE_OK);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"ISE request failed: %s\"}",
                 curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    if (code < 200L || code >= 300L) {
        char body_snip[256];
        snprintf(body_snip, sizeof(body_snip), "%s", out);
        char esc[512];
        tul_json_escape(body_snip, esc, sizeof(esc));
        snprintf(out, out_cap, "{\"error\":\"ISE HTTP %ld\",\"detail\":\"%s\"}", code, esc);
        return -1;
    }
    return 0;
}

#include "cisco_cloud.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void cloud_wipe_slist(struct curl_slist *list)
{
    for (struct curl_slist *it = list; it != NULL; it = it->next) {
        if (it->data) {
            tul_secure_wipe(it->data, strlen(it->data));
        }
    }
}

int tul_cloud_validate_host(const char *host)
{
    if (!host || host[0] == '\0' || strlen(host) > 128U) {
        return -1;
    }
    if (tul_has_shell_metachar(host)) {
        return -1;
    }
    if (strstr(host, "://") != NULL || strchr(host, '/') != NULL ||
        strchr(host, '@') != NULL || strchr(host, '?') != NULL ||
        strchr(host, '#') != NULL || strchr(host, ' ') != NULL) {
        return -1;
    }
    return 0;
}

int tul_cloud_valid_https_url(const char *url)
{
    if (!url || strncmp(url, "https://", 8U) != 0 || url[8] == '\0') {
        return 0;
    }
    if (tul_has_shell_metachar(url)) {
        return 0;
    }
    for (const char *p = url; *p != '\0'; ++p) {
        if ((unsigned char)*p <= 0x20U || (unsigned char)*p >= 0x7FU) {
            return 0;
        }
    }
    return 1;
}

int tul_cloud_valid_id(const char *id)
{
    if (!id || id[0] == '\0' || strlen(id) > 64U) {
        return 0;
    }
    if (strstr(id, "..") != NULL) {
        return 0;
    }
    for (const char *p = id; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

int tul_dnac_extract_token(const char *json, char *tok_out, size_t tok_cap)
{
    if (!json || !tok_out || tok_cap < 16U) {
        return -1;
    }
    const char *p = strstr(json, "\"Token\"");
    if (!p) {
        return -1;
    }
    p += 7;
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') {
        return -1;
    }
    p++;
    size_t pos = 0U;
    while (*p != '\0' && *p != '"' && pos + 1U < tok_cap) {
        if (*p == '\\' && p[1] != '\0') p++;
        tok_out[pos++] = *p++;
    }
    tok_out[pos] = '\0';
    if (*p != '"' || pos == 0U) {
        tul_secure_wipe(tok_out, tok_cap);
        return -1;
    }
    return 0;
}

int tul_dnac_build_endpoint(const char *op, char *path_out, size_t path_cap)
{
    if (!op || !path_out || path_cap < 64U || tul_has_shell_metachar(op)) {
        return -1;
    }
    if (strcmp(op, "dnac-devices") == 0) {
        snprintf(path_out, path_cap, "/dna/intent/api/v1/network-device");
        return 0;
    }
    if (strcmp(op, "dnac-health") == 0) {
        snprintf(path_out, path_cap, "/dna/intent/api/v1/network-health");
        return 0;
    }
    if (strcmp(op, "dnac-site-health") == 0) {
        snprintf(path_out, path_cap, "/dna/intent/api/v1/site-health");
        return 0;
    }
    if (strcmp(op, "dnac-client-health") == 0) {
        snprintf(path_out, path_cap, "/dna/intent/api/v1/client-health");
        return 0;
    }
    if (strcmp(op, "dnac-issues") == 0) {
        snprintf(path_out, path_cap, "/dna/intent/api/v1/issues");
        return 0;
    }
    return -1;
}

int tul_meraki_build_url(const char *op, const char *id_arg, char *url_out, size_t url_cap)
{
    if (!op || !url_out || url_cap < 160U || tul_has_shell_metachar(op)) {
        return -1;
    }
    const char *base = getenv("MERAKI_BASE_URL");
    if (!base || base[0] == '\0') {
        base = "https://api.meraki.com";
    }
    if (!tul_cloud_valid_https_url(base)) {
        return -1;
    }
    size_t blen = strlen(base);
    while (blen > 8U && base[blen - 1U] == '/') {
        blen--;
    }

    int n = -1;
    if (strcmp(op, "meraki-orgs") == 0) {
        n = snprintf(url_out, url_cap, "%.*s/api/v1/organizations", (int)blen, base);
    } else if (strcmp(op, "meraki-networks") == 0) {
        if (!tul_cloud_valid_id(id_arg)) return -1;
        n = snprintf(url_out, url_cap, "%.*s/api/v1/organizations/%s/networks",
                     (int)blen, base, id_arg);
    } else if (strcmp(op, "meraki-org-devices") == 0) {
        if (!tul_cloud_valid_id(id_arg)) return -1;
        n = snprintf(url_out, url_cap, "%.*s/api/v1/organizations/%s/devices",
                     (int)blen, base, id_arg);
    } else if (strcmp(op, "meraki-org-statuses") == 0) {
        if (!tul_cloud_valid_id(id_arg)) return -1;
        n = snprintf(url_out, url_cap, "%.*s/api/v1/organizations/%s/devices/statuses",
                     (int)blen, base, id_arg);
    } else if (strcmp(op, "meraki-net-devices") == 0) {
        if (!tul_cloud_valid_id(id_arg)) return -1;
        n = snprintf(url_out, url_cap, "%.*s/api/v1/networks/%s/devices",
                     (int)blen, base, id_arg);
    } else if (strcmp(op, "meraki-net-clients") == 0) {
        if (!tul_cloud_valid_id(id_arg)) return -1;
        n = snprintf(url_out, url_cap, "%.*s/api/v1/networks/%s/clients?timespan=3600",
                     (int)blen, base, id_arg);
    } else {
        return -1;
    }
    return (n > 0 && (size_t)n < url_cap && tul_cloud_valid_https_url(url_out)) ? 0 : -1;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} cloud_buf_t;

static size_t cloud_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    cloud_buf_t *m = (cloud_buf_t *)userdata;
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

static int env_truthy(const char *name, int def_val)
{
    const char *v = getenv(name);
    if (!v || v[0] == '\0') return def_val;
    if (strcasecmp(v, "1") == 0 || strcasecmp(v, "true") == 0) return 1;
    if (strcasecmp(v, "0") == 0 || strcasecmp(v, "false") == 0) return 0;
    return def_val;
}

static void apply_cloud_tls(CURL *curl, int verify_cert, const char *ca_bundle)
{
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    if (ca_bundle && ca_bundle[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_bundle);
    }
    if (!verify_cert) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }
}

static int run_dnac_query(const char *op, const char *per_user_auth,
                          char *out, size_t out_cap, long *http_code)
{
    char path[128];
    if (tul_dnac_build_endpoint(op, path, sizeof(path)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid DNAC op (allowed: dnac-devices, dnac-health, dnac-site-health, dnac-client-health, dnac-issues)\"}");
        return -1;
    }

    const char *host = getenv("DNAC_HOST");
    if (!host || host[0] == '\0') {
        snprintf(out, out_cap, "{\"error\":\"DNAC_HOST is not configured\"}");
        return -1;
    }
    if (tul_cloud_validate_host(host) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid DNAC_HOST (plain hostname/IP only; HTTPS enforced)\"}");
        return -1;
    }
    const char *port_s = getenv("DNAC_PORT");
    const char *pstr = (port_s && port_s[0] != '\0') ? port_s : "443";
    long port_val = 0L;
    if (tul_parse_int_strict(pstr, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid DNAC_PORT\"}");
        return -1;
    }

    const char *env_tok = getenv("DNAC_TOKEN");
    const char *user = getenv("DNAC_USER");
    const char *pass = getenv("DNAC_PASS");
    const char *ca_bundle = getenv("DNAC_CA_BUNDLE");
    int verify_cert = env_truthy("DNAC_VERIFY_CERT", 1);

    char token[2048];
    memset(token, 0, sizeof(token));

    if (env_tok && env_tok[0] != '\0') {
        if (strlen(env_tok) >= sizeof(token)) {
            snprintf(out, out_cap, "{\"error\":\"DNAC_TOKEN exceeds maximum length\"}");
            return -1;
        }
        snprintf(token, sizeof(token), "%s", env_tok);
    } else {
        int has_per_user = (per_user_auth && per_user_auth[0] != '\0' && !tul_has_shell_metachar(per_user_auth));
        int has_up = (user && user[0] != '\0' && pass && pass[0] != '\0');
        if (!has_per_user && !has_up) {
            snprintf(out, out_cap,
                     "{\"error\":\"DNAC credentials required (set DNAC_TOKEN, DNAC_USER+DNAC_PASS, or X-DNAC-Authorization)\"}");
            return -1;
        }
        CURL *tc = curl_easy_init();
        if (!tc) {
            snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
            return -1;
        }
        char *tresp = (char *)malloc(4096U);
        if (!tresp) {
            curl_easy_cleanup(tc);
            return -1;
        }
        tresp[0] = '\0';
        cloud_buf_t tmem = { tresp, 0, 4096U };
        char turl[384];
        snprintf(turl, sizeof(turl), "https://%s:%ld/dna/system/api/v1/auth/token", host, port_val);

        struct curl_slist *thdrs = NULL;
        thdrs = curl_slist_append(thdrs, "Content-Type: application/json");
        thdrs = curl_slist_append(thdrs, "Accept: application/json");
        if (has_per_user) {
            char ahdr[384];
            int an = snprintf(ahdr, sizeof(ahdr), "Authorization: %s", per_user_auth);
            if (an <= 0 || (size_t)an >= sizeof(ahdr)) {
                tul_secure_wipe(ahdr, sizeof(ahdr));
                free(tresp);
                curl_slist_free_all(thdrs);
                curl_easy_cleanup(tc);
                snprintf(out, out_cap, "{\"error\":\"DNAC Authorization header too large\"}");
                return -1;
            }
            thdrs = curl_slist_append(thdrs, ahdr);
            tul_secure_wipe(ahdr, sizeof(ahdr));
        } else {
            curl_easy_setopt(tc, CURLOPT_USERNAME, user);
            curl_easy_setopt(tc, CURLOPT_PASSWORD, pass);
        }

        curl_easy_setopt(tc, CURLOPT_URL, turl);
        curl_easy_setopt(tc, CURLOPT_POST, 1L);
        curl_easy_setopt(tc, CURLOPT_POSTFIELDSIZE, 0L);
        curl_easy_setopt(tc, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(tc, CURLOPT_HTTPHEADER, thdrs);
        curl_easy_setopt(tc, CURLOPT_WRITEFUNCTION, cloud_write_cb);
        curl_easy_setopt(tc, CURLOPT_WRITEDATA, &tmem);
        curl_easy_setopt(tc, CURLOPT_TIMEOUT_MS, 8000L);
        apply_cloud_tls(tc, verify_cert, ca_bundle);

        CURLcode tres = curl_easy_perform(tc);
        long tcode = 0;
        curl_easy_getinfo(tc, CURLINFO_RESPONSE_CODE, &tcode);
        cloud_wipe_slist(thdrs);
        curl_slist_free_all(thdrs);
        curl_easy_cleanup(tc);

        int tok_ok = (tres == CURLE_OK && tcode >= 200L && tcode < 300L &&
                      tul_dnac_extract_token(tresp, token, sizeof(token)) == 0);
        tul_secure_wipe(tresp, 4096U);
        free(tresp);
        if (!tok_ok) {
            tul_secure_wipe(token, sizeof(token));
            if (tres != CURLE_OK) {
                snprintf(out, out_cap, "{\"error\":\"DNAC token auth failed: %s\"}",
                         curl_easy_strerror(tres));
            } else {
                snprintf(out, out_cap, "{\"error\":\"DNAC token auth failed (http=%ld)\"}", tcode);
            }
            return -1;
        }
    }

    char url[512];
    int un = snprintf(url, sizeof(url), "https://%s:%ld%s", host, port_val, path);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        tul_secure_wipe(token, sizeof(token));
        snprintf(out, out_cap, "{\"error\":\"DNAC URL exceeds buffer\"}");
        return -1;
    }
    CURL *curl = curl_easy_init();
    if (!curl) {
        tul_secure_wipe(token, sizeof(token));
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }

    cloud_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    char tok_hdr[2200];
    snprintf(tok_hdr, sizeof(tok_hdr), "X-Auth-Token: %s", token);
    hdrs = curl_slist_append(hdrs, tok_hdr);
    tul_secure_wipe(tok_hdr, sizeof(tok_hdr));
    tul_secure_wipe(token, sizeof(token));

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cloud_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 10000L);
    apply_cloud_tls(curl, verify_cert, ca_bundle);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) *http_code = code;
    cloud_wipe_slist(hdrs);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"DNAC request failed: %s\"}", curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    if (code < 200L || code >= 300L) {
        snprintf(out, out_cap, "{\"error\":\"DNAC HTTP %ld\"}", code);
        return -1;
    }
    return 0;
}

static int run_meraki_query(const char *op, const char *arg, const char *per_user_key,
                            char *out, size_t out_cap, long *http_code)
{
    char url[512];
    if (tul_meraki_build_url(op, arg, url, sizeof(url)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid Meraki op/id or non-HTTPS MERAKI_BASE_URL (allowed: meraki-orgs, meraki-networks <org_id>, meraki-org-devices <org_id>, meraki-org-statuses <org_id>, meraki-net-devices <net_id>, meraki-net-clients <net_id>)\"}");
        return -1;
    }

    const char *env_key = getenv("MERAKI_API_KEY");
    const char *api_key = (per_user_key && per_user_key[0] != '\0') ? per_user_key : env_key;
    if (!api_key || api_key[0] == '\0' || tul_has_shell_metachar(api_key)) {
        snprintf(out, out_cap,
                 "{\"error\":\"MERAKI_API_KEY (or X-Meraki-API-Key header) must be set\"}");
        return -1;
    }
    const char *ca_bundle = getenv("MERAKI_CA_BUNDLE");

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }

    cloud_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    char key_hdr[320];
    int kn = snprintf(key_hdr, sizeof(key_hdr), "X-Cisco-Meraki-API-Key: %s", api_key);
    if (kn <= 0 || (size_t)kn >= sizeof(key_hdr)) {
        tul_secure_wipe(key_hdr, sizeof(key_hdr));
        curl_slist_free_all(hdrs);
        curl_easy_cleanup(curl);
        snprintf(out, out_cap, "{\"error\":\"MERAKI_API_KEY exceeds maximum length\"}");
        return -1;
    }
    hdrs = curl_slist_append(hdrs, key_hdr);
    tul_secure_wipe(key_hdr, sizeof(key_hdr));

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cloud_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 10000L);
    apply_cloud_tls(curl, 1, ca_bundle);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) *http_code = code;
    cloud_wipe_slist(hdrs);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"Meraki request failed: %s\"}", curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    if (code < 200L || code >= 300L) {
        snprintf(out, out_cap, "{\"error\":\"Meraki HTTP %ld\"}", code);
        return -1;
    }
    return 0;
}

int tul_cloud_query(const char *op, const char *arg,
                    const char *per_user_dnac_auth, const char *per_user_meraki_key,
                    char *out, size_t out_cap, long *http_code)
{
    if (!op || !out || out_cap < 256U) {
        return -1;
    }
    if (http_code) *http_code = 0;
    if (strncmp(op, "dnac-", 5U) == 0) {
        return run_dnac_query(op, per_user_dnac_auth, out, out_cap, http_code);
    }
    if (strncmp(op, "meraki-", 7U) == 0) {
        return run_meraki_query(op, arg, per_user_meraki_key, out, out_cap, http_code);
    }
    snprintf(out, out_cap,
             "{\"error\":\"unsupported cloud op (use dnac-* or meraki-*)\"}");
    return -1;
}

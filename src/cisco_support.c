#include "cisco_support.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void sup_wipe_slist(struct curl_slist *list)
{
    for (struct curl_slist *it = list; it != NULL; it = it->next) {
        if (it->data) {
            tul_secure_wipe(it->data, strlen(it->data));
        }
    }
}

int tul_support_valid_https_url(const char *url)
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

static int valid_safe_token(const char *s, size_t max_len)
{
    if (!s || s[0] == '\0' || strlen(s) > max_len) {
        return 0;
    }
    if (strstr(s, "..") != NULL) {
        return 0;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static int valid_cve_id(const char *s)
{
    if (!s || strncasecmp(s, "CVE-", 4U) != 0) {
        return 0;
    }
    const char *p = s + 4;
    for (int i = 0; i < 4; ++i) {
        if (!isdigit((unsigned char)p[i])) return 0;
    }
    if (p[4] != '-') return 0;
    p += 5;
    size_t d = 0U;
    while (isdigit((unsigned char)p[d])) d++;
    return (d >= 4U && d <= 7U && p[d] == '\0');
}

static int valid_cisco_bug_id(const char *s)
{
    if (!s || strlen(s) != 10U || strncmp(s, "CSC", 3U) != 0) {
        return 0;
    }
    if (!isalpha((unsigned char)s[3]) || !isalpha((unsigned char)s[4])) {
        return 0;
    }
    for (int i = 5; i < 10; ++i) {
        if (!isdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

int tul_support_build_url(const char *op, const char *arg, char *url_out, size_t url_cap)
{
    if (!op || !arg || !url_out || url_cap < 160U) {
        return -1;
    }
    if (tul_has_shell_metachar(op) || tul_has_shell_metachar(arg)) {
        return -1;
    }

    const char *base = getenv("CISCO_API_BASE_URL");
    if (!base || base[0] == '\0') {
        base = "https://apix.cisco.com";
    }
    if (!tul_support_valid_https_url(base)) {
        return -1;
    }

    int n = -1;
    if (strcmp(op, "psirt-iosxe") == 0) {
        if (!valid_safe_token(arg, 32U)) return -1;
        n = snprintf(url_out, url_cap, "%s/security/advisories/v2/OSType/iosxe?version=%s", base, arg);
    } else if (strcmp(op, "psirt-nxos") == 0) {
        if (!valid_safe_token(arg, 32U)) return -1;
        n = snprintf(url_out, url_cap, "%s/security/advisories/v2/OSType/nxos?version=%s", base, arg);
    } else if (strcmp(op, "psirt-cve") == 0) {
        if (!valid_cve_id(arg)) return -1;
        n = snprintf(url_out, url_cap, "%s/security/advisories/v2/cve/%s", base, arg);
    } else if (strcmp(op, "eox-pid") == 0) {
        if (!valid_safe_token(arg, 48U)) return -1;
        n = snprintf(url_out, url_cap, "%s/supporttools/eox/rest/5/EOXByProductID/1/%s", base, arg);
    } else if (strcmp(op, "eox-sn") == 0) {
        if (!valid_safe_token(arg, 32U)) return -1;
        n = snprintf(url_out, url_cap, "%s/supporttools/eox/rest/5/EOXBySerialNumber/1/%s", base, arg);
    } else if (strcmp(op, "bug-id") == 0) {
        if (!valid_cisco_bug_id(arg)) return -1;
        n = snprintf(url_out, url_cap, "%s/bug/v2.0/bugs/bug_ids/%s", base, arg);
    } else if (strcmp(op, "bug-iosxe") == 0) {
        if (!valid_safe_token(arg, 32U)) return -1;
        n = snprintf(url_out, url_cap,
                     "%s/bug/v2.0/bugs/product_name/Cisco%%20IOS%%20XE%%20Software/affected_releases/%s",
                     base, arg);
    } else {
        return -1;
    }
    return (n > 0 && (size_t)n < url_cap && tul_support_valid_https_url(url_out)) ? 0 : -1;
}

int tul_support_extract_token(const char *json, char *tok_out, size_t tok_cap)
{
    if (!json || !tok_out || tok_cap < 16U) {
        return -1;
    }
    const char *p = strstr(json, "\"access_token\"");
    if (!p) {
        return -1;
    }
    p += 14;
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

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} sup_buf_t;

static size_t sup_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    sup_buf_t *m = (sup_buf_t *)userdata;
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

static void apply_strict_https(CURL *curl, const char *ca_bundle)
{
#ifdef CURLOPT_PROTOCOLS_STR
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#endif
    if (ca_bundle && ca_bundle[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_bundle);
    }
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
}

int tul_support_query(const char *op, const char *arg, char *out, size_t out_cap, long *http_code)
{
    if (!op || !arg || !out || out_cap < 256U) {
        return -1;
    }
    if (http_code) {
        *http_code = 0;
    }

    char url[512];
    if (tul_support_build_url(op, arg, url, sizeof(url)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid Support API op/arg or non-HTTPS base URL (ops: psirt-iosxe, psirt-nxos, psirt-cve, eox-pid, eox-sn, bug-id, bug-iosxe)\"}");
        return -1;
    }

    const char *cid = getenv("CISCO_API_CLIENT_ID");
    const char *csec = getenv("CISCO_API_CLIENT_SECRET");
    const char *ca_bundle = getenv("CISCO_API_CA_BUNDLE");
    const char *tok_url = getenv("CISCO_API_TOKEN_URL");
    if (!tok_url || tok_url[0] == '\0') {
        tok_url = "https://id.cisco.com/oauth2/default/v1/token";
    }
    if (!tul_support_valid_https_url(tok_url)) {
        snprintf(out, out_cap, "{\"error\":\"CISCO_API_TOKEN_URL must use https://\"}");
        return -1;
    }
    if (!cid || cid[0] == '\0' || !csec || csec[0] == '\0') {
        snprintf(out, out_cap,
                 "{\"error\":\"CISCO_API_CLIENT_ID and CISCO_API_CLIENT_SECRET must be set\"}");
        return -1;
    }

    /* Step 1: OAuth2 client_credentials token exchange over strict HTTPS */
    CURL *tc = curl_easy_init();
    if (!tc) {
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }
    char *tresp = (char *)malloc(8192U);
    if (!tresp) {
        curl_easy_cleanup(tc);
        return -1;
    }
    tresp[0] = '\0';
    sup_buf_t tmem = { tresp, 0, 8192U };
    struct curl_slist *thdrs = NULL;
    thdrs = curl_slist_append(thdrs, "Content-Type: application/x-www-form-urlencoded");
    thdrs = curl_slist_append(thdrs, "Accept: application/json");

    curl_easy_setopt(tc, CURLOPT_URL, tok_url);
    curl_easy_setopt(tc, CURLOPT_POST, 1L);
    curl_easy_setopt(tc, CURLOPT_POSTFIELDS, "grant_type=client_credentials");
    curl_easy_setopt(tc, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(tc, CURLOPT_USERNAME, cid);
    curl_easy_setopt(tc, CURLOPT_PASSWORD, csec);
    curl_easy_setopt(tc, CURLOPT_HTTPHEADER, thdrs);
    curl_easy_setopt(tc, CURLOPT_WRITEFUNCTION, sup_write_cb);
    curl_easy_setopt(tc, CURLOPT_WRITEDATA, &tmem);
    curl_easy_setopt(tc, CURLOPT_TIMEOUT_MS, 8000L);
    apply_strict_https(tc, ca_bundle);

    CURLcode tres = curl_easy_perform(tc);
    long tcode = 0;
    curl_easy_getinfo(tc, CURLINFO_RESPONSE_CODE, &tcode);
    curl_slist_free_all(thdrs);
    curl_easy_cleanup(tc);

    char access_tok[4096];
    memset(access_tok, 0, sizeof(access_tok));
    int tok_ok = (tres == CURLE_OK && tcode >= 200L && tcode < 300L &&
                  tul_support_extract_token(tresp, access_tok, sizeof(access_tok)) == 0);
    tul_secure_wipe(tresp, 8192U);
    free(tresp);

    if (!tok_ok) {
        tul_secure_wipe(access_tok, sizeof(access_tok));
        snprintf(out, out_cap, "{\"error\":\"Cisco OAuth2 token exchange failed (http=%ld)\"}", tcode);
        return -1;
    }

    /* Step 2: Strictly read-only HTTPS GET with Bearer token */
    CURL *curl = curl_easy_init();
    if (!curl) {
        tul_secure_wipe(access_tok, sizeof(access_tok));
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }

    sup_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    char *auth_hdr = (char *)malloc(4200U);
    if (!auth_hdr) {
        tul_secure_wipe(access_tok, sizeof(access_tok));
        curl_slist_free_all(hdrs);
        curl_easy_cleanup(curl);
        return -1;
    }
    snprintf(auth_hdr, 4200U, "Authorization: Bearer %s", access_tok);
    hdrs = curl_slist_append(hdrs, auth_hdr);
    tul_secure_wipe(auth_hdr, 4200U);
    free(auth_hdr);
    tul_secure_wipe(access_tok, sizeof(access_tok));

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sup_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 10000L);
    apply_strict_https(curl, ca_bundle);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) {
        *http_code = code;
    }
    sup_wipe_slist(hdrs);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"Cisco Support API request failed: %s\"}",
                 curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    if (code < 200L || code >= 300L) {
        snprintf(out, out_cap, "{\"error\":\"Cisco Support API HTTP %ld\"}", code);
        return -1;
    }
    return 0;
}

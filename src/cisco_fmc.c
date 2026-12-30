#include "cisco_fmc.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void fmc_wipe_slist(struct curl_slist *list)
{
    for (struct curl_slist *it = list; it != NULL; it = it->next) {
        if (it->data) {
            tul_secure_wipe(it->data, strlen(it->data));
        }
    }
}

int tul_fmc_valid_uuid(const char *uuid)
{
    if (!uuid || strlen(uuid) != 36U) {
        return 0;
    }
    for (size_t i = 0U; i < 36U; ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (uuid[i] != '-') {
                return 0;
            }
        } else if (!isxdigit((unsigned char)uuid[i])) {
            return 0;
        }
    }
    return 1;
}

int tul_fmc_validate_host(const char *host)
{
    if (!host || host[0] == '\0' || strlen(host) > 128U) {
        return -1;
    }
    if (tul_has_shell_metachar(host)) {
        return -1;
    }
    /* Reject explicit non-HTTPS schemes or any URI scheme/path/userinfo */
    if (strstr(host, "://") != NULL || strchr(host, '/') != NULL ||
        strchr(host, '@') != NULL || strchr(host, '?') != NULL ||
        strchr(host, '#') != NULL || strchr(host, ' ') != NULL) {
        return -1;
    }
    return 0;
}

int tul_fmc_build_endpoint(const char *op, const char *domain_uuid, const char *policy_uuid,
                           int *needs_domain, char *path_out, size_t path_cap)
{
    if (!op || !path_out || path_cap < 160U) {
        return -1;
    }
    if (needs_domain) {
        *needs_domain = 0;
    }
    if (tul_has_shell_metachar(op)) {
        return -1;
    }

    if (strcmp(op, "server-version") == 0) {
        snprintf(path_out, path_cap, "/api/fmc_platform/v1/info/serverversion");
        return 0;
    }
    if (strcmp(op, "domains") == 0) {
        snprintf(path_out, path_cap, "/api/fmc_platform/v1/info/domain");
        return 0;
    }

    char suffix[160];
    if (strcmp(op, "devices") == 0) {
        snprintf(suffix, sizeof(suffix), "devices/devicerecords?expanded=true&limit=50");
    } else if (strcmp(op, "access-policies") == 0) {
        snprintf(suffix, sizeof(suffix), "policy/accesspolicies?expanded=true&limit=50");
    } else if (strcmp(op, "access-rules") == 0) {
        if (!tul_fmc_valid_uuid(policy_uuid)) {
            return -1;
        }
        snprintf(suffix, sizeof(suffix), "policy/accesspolicies/%s/accessrules?expanded=true&limit=50",
                 policy_uuid);
    } else if (strcmp(op, "network-objects") == 0) {
        snprintf(suffix, sizeof(suffix), "object/networks?limit=50");
    } else if (strcmp(op, "intrusion-policies") == 0) {
        snprintf(suffix, sizeof(suffix), "policy/intrusionpolicies?limit=50");
    } else if (strcmp(op, "health-alerts") == 0) {
        snprintf(suffix, sizeof(suffix), "health/alerts?limit=50");
    } else {
        return -1;
    }

    if (needs_domain) {
        *needs_domain = 1;
    }
    if (domain_uuid && domain_uuid[0] != '\0') {
        if (!tul_fmc_valid_uuid(domain_uuid)) {
            return -1;
        }
        snprintf(path_out, path_cap, "/api/fmc_config/v1/domain/%s/%s", domain_uuid, suffix);
    } else {
        snprintf(path_out, path_cap, "/api/fmc_config/v1/domain/{domain}/%s", suffix);
    }
    return 0;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} fmc_buf_t;

typedef struct {
    char token[256];
    char domain_uuid[64];
} fmc_auth_hdrs_t;

static size_t fmc_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    fmc_buf_t *m = (fmc_buf_t *)userdata;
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

static size_t fmc_hdr_cb(char *buffer, size_t size, size_t nitems, void *userdata)
{
    size_t total = size * nitems;
    fmc_auth_hdrs_t *ah = (fmc_auth_hdrs_t *)userdata;
    const char *tok_k = "X-auth-access-token:";
    const char *dom_k = "DOMAIN_UUID:";
    size_t tklen = strlen(tok_k);
    size_t dklen = strlen(dom_k);

    if (total > tklen && strncasecmp(buffer, tok_k, tklen) == 0) {
        const char *v = buffer + tklen;
        size_t rem = total - tklen;
        while (rem > 0U && (*v == ' ' || *v == '\t')) { v++; rem--; }
        while (rem > 0U && (v[rem - 1U] == '\r' || v[rem - 1U] == '\n' || v[rem - 1U] == ' ')) rem--;
        if (rem > 0U && rem < sizeof(ah->token)) {
            memcpy(ah->token, v, rem);
            ah->token[rem] = '\0';
        }
    } else if (total > dklen && strncasecmp(buffer, dom_k, dklen) == 0) {
        const char *v = buffer + dklen;
        size_t rem = total - dklen;
        while (rem > 0U && (*v == ' ' || *v == '\t')) { v++; rem--; }
        while (rem > 0U && (v[rem - 1U] == '\r' || v[rem - 1U] == '\n' || v[rem - 1U] == ' ')) rem--;
        if (rem > 0U && rem < sizeof(ah->domain_uuid)) {
            memcpy(ah->domain_uuid, v, rem);
            ah->domain_uuid[rem] = '\0';
        }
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

static void apply_fmc_tls(CURL *curl, int verify_cert, const char *ca_bundle)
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

int tul_fmc_query(const char *op, const char *arg, const char *per_user_auth,
                  char *out, size_t out_cap, long *http_code)
{
    if (!op || !out || out_cap < 256U) {
        return -1;
    }
    if (http_code) {
        *http_code = 0;
    }

    int needs_domain = 0;
    char probe_path[320];
    if (tul_fmc_build_endpoint(op, NULL, arg, &needs_domain, probe_path, sizeof(probe_path)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid FMC op or policy UUID (allowed: server-version, domains, devices, access-policies, access-rules <policy_uuid>, network-objects, intrusion-policies, health-alerts)\"}");
        return -1;
    }

    const char *host = getenv("FMC_HOST");
    if (!host || host[0] == '\0') {
        snprintf(out, out_cap, "{\"error\":\"FMC_HOST is not configured\"}");
        return -1;
    }
    if (tul_fmc_validate_host(host) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid FMC_HOST (plain hostname/IP only; non-HTTPS schemes rejected)\"}");
        return -1;
    }
    const char *port_s = getenv("FMC_PORT");
    const char *pstr = (port_s && port_s[0] != '\0') ? port_s : "443";
    long port_val = 0L;
    if (tul_parse_int_strict(pstr, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid FMC_PORT\"}");
        return -1;
    }

    const char *env_tok = getenv("FMC_ACCESS_TOKEN");
    const char *env_dom = getenv("FMC_DOMAIN_UUID");
    const char *user = getenv("FMC_USER");
    const char *pass = getenv("FMC_PASS");
    const char *ca_bundle = getenv("FMC_CA_BUNDLE");
    int verify_cert = env_truthy("FMC_VERIFY_CERT", 1);

    fmc_auth_hdrs_t ah;
    memset(&ah, 0, sizeof(ah));

    if (env_tok && env_tok[0] != '\0') {
        if (strlen(env_tok) >= sizeof(ah.token)) {
            snprintf(out, out_cap, "{\"error\":\"FMC_ACCESS_TOKEN exceeds maximum length\"}");
            return -1;
        }
        snprintf(ah.token, sizeof(ah.token), "%s", env_tok);
        if (env_dom && env_dom[0] != '\0') {
            snprintf(ah.domain_uuid, sizeof(ah.domain_uuid), "%s", env_dom);
        }
    } else {
        int has_per_user = (per_user_auth && per_user_auth[0] != '\0' && !tul_has_shell_metachar(per_user_auth));
        int has_user_pass = (user && user[0] != '\0' && pass && pass[0] != '\0');
        if (!has_per_user && !has_user_pass) {
            snprintf(out, out_cap,
                     "{\"error\":\"FMC credentials required (set FMC_ACCESS_TOKEN or FMC_USER+FMC_PASS or X-FMC-Authorization)\"}");
            return -1;
        }

        CURL *tc = curl_easy_init();
        if (!tc) {
            snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
            return -1;
        }
        char turl[512];
        snprintf(turl, sizeof(turl), "https://%s:%ld/api/fmc_platform/v1/auth/generatetoken", host, port_val);
        char discard[64] = {0};
        fmc_buf_t dm = { discard, 0, sizeof(discard) };
        struct curl_slist *thdrs = NULL;
        if (has_per_user) {
            char ahdr[384];
            int an = snprintf(ahdr, sizeof(ahdr), "Authorization: %s", per_user_auth);
            if (an <= 0 || (size_t)an >= sizeof(ahdr)) {
                tul_secure_wipe(ahdr, sizeof(ahdr));
                curl_easy_cleanup(tc);
                snprintf(out, out_cap, "{\"error\":\"FMC Authorization header too large\"}");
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
        curl_easy_setopt(tc, CURLOPT_HEADERFUNCTION, fmc_hdr_cb);
        curl_easy_setopt(tc, CURLOPT_HEADERDATA, &ah);
        curl_easy_setopt(tc, CURLOPT_WRITEFUNCTION, fmc_write_cb);
        curl_easy_setopt(tc, CURLOPT_WRITEDATA, &dm);
        curl_easy_setopt(tc, CURLOPT_TIMEOUT_MS, 6000L);
        apply_fmc_tls(tc, verify_cert, ca_bundle);

        CURLcode tres = curl_easy_perform(tc);
        long tcode = 0;
        curl_easy_getinfo(tc, CURLINFO_RESPONSE_CODE, &tcode);
        fmc_wipe_slist(thdrs);
        curl_slist_free_all(thdrs);
        curl_easy_cleanup(tc);

        if (tres != CURLE_OK || tcode < 200L || tcode >= 300L || ah.token[0] == '\0') {
            tul_secure_wipe(&ah, sizeof(ah));
            snprintf(out, out_cap, "{\"error\":\"FMC token auth failed (http=%ld)\"}", tcode);
            return -1;
        }
    }

    const char *dom = (env_dom && env_dom[0] != '\0') ? env_dom : ah.domain_uuid;
    if (needs_domain && !tul_fmc_valid_uuid(dom)) {
        tul_secure_wipe(&ah, sizeof(ah));
        snprintf(out, out_cap, "{\"error\":\"valid FMC DOMAIN_UUID required for this endpoint\"}");
        return -1;
    }

    char path[320];
    if (tul_fmc_build_endpoint(op, needs_domain ? dom : NULL, arg, NULL, path, sizeof(path)) != 0) {
        tul_secure_wipe(&ah, sizeof(ah));
        snprintf(out, out_cap, "{\"error\":\"failed to build FMC endpoint\"}");
        return -1;
    }

    char url[640];
    int un = snprintf(url, sizeof(url), "https://%s:%ld%s", host, port_val, path);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        tul_secure_wipe(&ah, sizeof(ah));
        snprintf(out, out_cap, "{\"error\":\"FMC URL exceeds buffer\"}");
        return -1;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        tul_secure_wipe(&ah, sizeof(ah));
        snprintf(out, out_cap, "{\"error\":\"libcurl init failed\"}");
        return -1;
    }

    fmc_buf_t mem = { out, 0, out_cap };
    out[0] = '\0';

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    char tok_hdr[320];
    snprintf(tok_hdr, sizeof(tok_hdr), "X-auth-access-token: %s", ah.token);
    hdrs = curl_slist_append(hdrs, tok_hdr);
    tul_secure_wipe(tok_hdr, sizeof(tok_hdr));
    tul_secure_wipe(&ah, sizeof(ah));

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 8000L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, fmc_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &mem);
    apply_fmc_tls(curl, verify_cert, ca_bundle);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    if (http_code) {
        *http_code = code;
    }

    fmc_wipe_slist(hdrs);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(out, out_cap, "{\"error\":\"FMC request failed: %s\"}", curl_easy_strerror(res));
        return -1;
    }
    tul_redact_secrets(out);
    if (code < 200L || code >= 300L) {
        snprintf(out, out_cap, "{\"error\":\"FMC HTTP %ld\"}", code);
        return -1;
    }
    return 0;
}

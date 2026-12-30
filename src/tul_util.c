#include "tul_util.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int tul_has_shell_metachar(const char *s)
{
    if (!s) {
        return 1;
    }
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == ';' || c == '|' || c == '&' || c == '$' || c == '`' ||
            c == '<' || c == '>' || c == '\n' || c == '\r' || c == '\\') {
            return 1;
        }
    }
    return 0;
}

int tul_parse_ipv4(const char *s, uint32_t *out_host_order)
{
    if (!s || !out_host_order) {
        return -1;
    }
    unsigned int octets[4];
    int count = 0;
    const char *p = s;

    while (*p != '\0') {
        if (count >= 4 || !isdigit((unsigned char)*p)) {
            return -1;
        }
        unsigned int val = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10U + (unsigned int)(*p - '0');
            if (val > 255U || ++digits > 3) {
                return -1;
            }
            p++;
        }
        octets[count++] = val;
        if (*p == '.') {
            p++;
            if (*p == '\0') {
                return -1;
            }
        } else if (*p != '\0') {
            return -1;
        }
    }

    if (count != 4) {
        return -1;
    }
    *out_host_order = (octets[0] << 24) | (octets[1] << 16) |
                      (octets[2] << 8) | octets[3];
    return 0;
}

void tul_format_ipv4(uint32_t host_order, char *buf, size_t cap)
{
    if (!buf || cap == 0) {
        return;
    }
    snprintf(buf, cap, "%u.%u.%u.%u",
             (unsigned)((host_order >> 24) & 0xFFU),
             (unsigned)((host_order >> 16) & 0xFFU),
             (unsigned)((host_order >> 8) & 0xFFU),
             (unsigned)(host_order & 0xFFU));
}

int tul_parse_cidr(const char *s, uint32_t *out_net, uint32_t *out_mask, int *out_prefix)
{
    if (!s || !out_net || !out_mask || !out_prefix) {
        return -1;
    }
    const char *slash = strchr(s, '/');
    char ip_buf[32];
    int prefix = 32;

    if (slash) {
        size_t ip_len = (size_t)(slash - s);
        if (ip_len == 0 || ip_len >= sizeof(ip_buf)) {
            return -1;
        }
        memcpy(ip_buf, s, ip_len);
        ip_buf[ip_len] = '\0';

        const char *p = slash + 1;
        long pval = 0;
        if (tul_parse_int_strict(p, 0L, 32L, &pval) != 0) {
            return -1;
        }
        prefix = (int)pval;
    } else {
        if (strlen(s) >= sizeof(ip_buf)) {
            return -1;
        }
        snprintf(ip_buf, sizeof(ip_buf), "%s", s);
    }

    uint32_t ip = 0;
    if (tul_parse_ipv4(ip_buf, &ip) != 0) {
        return -1;
    }
    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    *out_net = ip & mask;
    *out_mask = mask;
    *out_prefix = prefix;
    return 0;
}

int tul_calc_cidr(const char *cidr_str, tul_cidr_info_t *out)
{
    if (!cidr_str || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    uint32_t net = 0, mask = 0;
    int prefix = 0;
    if (tul_parse_cidr(cidr_str, &net, &mask, &prefix) != 0) {
        return -1;
    }
    uint32_t bcast = net | (~mask);
    uint32_t first = (prefix >= 31) ? net : (net + 1U);
    uint32_t last = (prefix >= 31) ? bcast : (bcast - 1U);
    uint64_t hosts = 0;
    if (prefix == 32) {
        hosts = 1;
    } else if (prefix == 31) {
        hosts = 2;
    } else {
        hosts = (1ULL << (32 - prefix)) - 2ULL;
    }

    out->valid = 1;
    out->prefix = prefix;
    out->usable_hosts = hosts;
    snprintf(out->input, sizeof(out->input), "%s", cidr_str);
    tul_format_ipv4(net, out->network, sizeof(out->network));
    tul_format_ipv4(mask, out->netmask, sizeof(out->netmask));
    tul_format_ipv4(~mask, out->wildcard, sizeof(out->wildcard));
    tul_format_ipv4(bcast, out->broadcast, sizeof(out->broadcast));
    tul_format_ipv4(first, out->first_host, sizeof(out->first_host));
    tul_format_ipv4(last, out->last_host, sizeof(out->last_host));

    uint8_t o1 = (uint8_t)((net >> 24) & 0xFFU);
    uint8_t o2 = (uint8_t)((net >> 16) & 0xFFU);
    if (o1 == 10U || (o1 == 172U && o2 >= 16U && o2 <= 31U) || (o1 == 192U && o2 == 168U)) {
        snprintf(out->scope, sizeof(out->scope), "RFC1918_PRIVATE");
    } else if (o1 == 100U && o2 >= 64U && o2 <= 127U) {
        snprintf(out->scope, sizeof(out->scope), "RFC6598_CGNAT");
    } else if (o1 == 127U) {
        snprintf(out->scope, sizeof(out->scope), "LOOPBACK");
    } else if (o1 == 169U && o2 == 254U) {
        snprintf(out->scope, sizeof(out->scope), "LINK_LOCAL");
    } else {
        snprintf(out->scope, sizeof(out->scope), "PUBLIC_OR_RESERVED");
    }
    return 0;
}

int tul_validate_mac(const char *mac, char *norm_out, size_t norm_cap)
{
    if (!mac || !norm_out || norm_cap < 18) {
        return -1;
    }
    uint8_t bytes[6];
    int b = 0;
    char hex_buf[13];
    int h = 0;

    for (size_t i = 0; mac[i] != '\0'; ++i) {
        char c = mac[i];
        if (c == ':' || c == '-' || c == '.') {
            continue;
        }
        if (!isxdigit((unsigned char)c) || h >= 12) {
            return -1;
        }
        hex_buf[h++] = (char)tolower((unsigned char)c);
    }
    if (h != 12) {
        return -1;
    }
    hex_buf[12] = '\0';
    for (b = 0; b < 6; ++b) {
        unsigned int v = 0;
        if (sscanf(&hex_buf[b * 2], "%2x", &v) != 1) {
            return -1;
        }
        bytes[b] = (uint8_t)v;
    }
    snprintf(norm_out, norm_cap, "%02x:%02x:%02x:%02x:%02x:%02x",
             bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    return 0;
}

int tul_decode_ja4(const char *ja4, tul_ja4_info_t *out)
{
    if (!ja4 || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (strlen(ja4) < 36) {
        return -1;
    }
    const char *u1 = strchr(ja4, '_');
    if (!u1 || (size_t)(u1 - ja4) != 10U) {
        return -1;
    }
    const char *u2 = strchr(u1 + 1, '_');
    if (!u2 || (size_t)(u2 - (u1 + 1)) != 12U || strlen(u2 + 1) != 12U) {
        return -1;
    }

    if (ja4[0] != 't' && ja4[0] != 'q' && ja4[0] != 'd') {
        return -1;
    }
    if (ja4[3] != 'd' && ja4[3] != 'i') {
        return -1;
    }
    if (!isalnum((unsigned char)ja4[8]) || !isalnum((unsigned char)ja4[9])) {
        return -1;
    }
    for (int i = 0; i < 12; ++i) {
        if (!isxdigit((unsigned char)u1[1 + i]) || !isxdigit((unsigned char)u2[1 + i])) {
            return -1;
        }
    }

    out->transport = ja4[0];
    if (ja4[1] == '1' && ja4[2] == '3') {
        snprintf(out->version, sizeof(out->version), "TLS 1.3");
    } else if (ja4[1] == '1' && ja4[2] == '2') {
        snprintf(out->version, sizeof(out->version), "TLS 1.2");
    } else if (ja4[1] == '1' && ja4[2] == '1') {
        snprintf(out->version, sizeof(out->version), "TLS 1.1");
    } else if (ja4[1] == '1' && ja4[2] == '0') {
        snprintf(out->version, sizeof(out->version), "TLS 1.0");
    } else {
        snprintf(out->version, sizeof(out->version), "UNKNOWN");
    }

    snprintf(out->sni_mode, sizeof(out->sni_mode), "%s", (ja4[3] == 'd') ? "Domain (d)" : "IP (i)");
    if (!isdigit((unsigned char)ja4[4]) || !isdigit((unsigned char)ja4[5]) ||
        !isdigit((unsigned char)ja4[6]) || !isdigit((unsigned char)ja4[7])) {
        return -1;
    }
    out->cipher_count = (ja4[4] - '0') * 10 + (ja4[5] - '0');
    out->ext_count = (ja4[6] - '0') * 10 + (ja4[7] - '0');
    out->alpn[0] = ja4[8];
    out->alpn[1] = ja4[9];
    out->alpn[2] = '\0';

    memcpy(out->hash_b, u1 + 1, 12);
    out->hash_b[12] = '\0';
    memcpy(out->hash_c, u2 + 1, 12);
    out->hash_c[12] = '\0';
    out->valid = 1;
    return 0;
}

int tul_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || out_cap == 0) {
        return -1;
    }
    if (!in && len > 0) {
        return -1;
    }
    if (len > ((SIZE_MAX - 1U) / 4U) * 3U) {
        return -1;
    }
    size_t needed = ((len + 2U) / 3U) * 4U + 1U;
    if (out_cap < needed) {
        return -1;
    }
    size_t j = 0;
    for (size_t i = 0; i < len; i += 3U) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1U < len) {
            v |= ((uint32_t)in[i + 1U]) << 8;
        }
        if (i + 2U < len) {
            v |= (uint32_t)in[i + 2U];
        }
        out[j++] = tbl[(v >> 18) & 0x3FU];
        out[j++] = tbl[(v >> 12) & 0x3FU];
        out[j++] = (i + 1U < len) ? tbl[(v >> 6) & 0x3FU] : '=';
        out[j++] = (i + 2U < len) ? tbl[v & 0x3FU] : '=';
    }
    out[j] = '\0';
    return 0;
}

static uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void tul_sha256_hex(const uint8_t *data, size_t len, char out_hex[65])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    uint8_t buf[64];
    size_t idx = 0;
    uint64_t bitlen = (uint64_t)len * 8ULL;

    for (size_t i = 0; i < len; ++i) {
        buf[idx++] = data[i];
        if (idx == 64U) {
            sha256_transform(state, buf);
            idx = 0;
        }
    }
    buf[idx++] = 0x80U;
    if (idx > 56U) {
        while (idx < 64U) {
            buf[idx++] = 0x00U;
        }
        sha256_transform(state, buf);
        idx = 0;
    }
    while (idx < 56U) {
        buf[idx++] = 0x00U;
    }
    for (int i = 0; i < 8; ++i) {
        buf[56 + i] = (uint8_t)((bitlen >> ((7 - i) * 8)) & 0xFFU);
    }
    sha256_transform(state, buf);

    for (int i = 0; i < 8; ++i) {
        snprintf(&out_hex[i * 8], 9, "%08x", (unsigned)state[i]);
    }
    out_hex[64] = '\0';
}

int tul_ct_streq(const char *a, const char *b)
{
    if (!a || !b) {
        return 0;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t maxl = (la > lb) ? la : lb;
    volatile unsigned char diff = (unsigned char)(la != lb);
    for (size_t i = 0; i < maxl; ++i) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0U;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0U;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0U;
}

void tul_secure_wipe(void *ptr, size_t len)
{
    if (!ptr || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

int tul_parse_int_strict(const char *s, long min_val, long max_val, long *out_val)
{
    if (!s || s[0] == '\0' || !out_val) {
        return -1;
    }
    const char *p = s;
    if (*p == '-') {
        if (min_val >= 0L) {
            return -1;
        }
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return -1;
    }
    while (*p != '\0') {
        if (!isdigit((unsigned char)*p)) {
            return -1;
        }
        p++;
    }
    errno = 0;
    char *endp = NULL;
    long v = strtol(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0' || v < min_val || v > max_val) {
        return -1;
    }
    *out_val = v;
    return 0;
}

int tul_append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    if (!buf || cap == 0U || !pos || !fmt) {
        return -1;
    }
    if (*pos >= cap) {
        buf[cap - 1U] = '\0';
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0) {
        buf[*pos] = '\0';
        return -1;
    }
    if ((size_t)n >= cap - *pos) {
        *pos = cap - 1U;
        buf[*pos] = '\0';
        return -1;
    }
    *pos += (size_t)n;
    return 0;
}

void tul_json_escape(const char *src, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1U < dst_cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2U >= dst_cap) {
                break;
            }
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2U >= dst_cap) {
                break;
            }
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2U >= dst_cap) {
                break;
            }
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2U >= dst_cap) {
                break;
            }
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c >= 0x20U && c < 0x7FU) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

int tul_preview_rtbh(const char *cidr, const char *community, char *out, size_t out_cap)
{
    tul_cidr_info_t info;
    if (tul_calc_cidr(cidr, &info) != 0 || !out || out_cap == 0) {
        return -1;
    }
    const char *comm = (community && community[0] != '\0') ? community : "no-export";
    if (tul_has_shell_metachar(comm)) {
        return -1;
    }
    snprintf(out, out_cap,
             "! Preview only (RFC 5635 S-RTBH - not pushed to device)\n"
             "ip route %s %s Null0 tag 666\n"
             "route-map TUL-RTBH-OUT permit 10\n"
             " match tag 666\n"
             " set community %s\n"
             "! Note: Enforce strict/loose uRPF & egress export filter",
             info.network, info.netmask, comm);
    return 0;
}

int tul_preview_flowspec(const char *cidr, const char *proto, int port, char *out, size_t out_cap)
{
    tul_cidr_info_t info;
    if (tul_calc_cidr(cidr, &info) != 0 || !out || out_cap == 0) {
        return -1;
    }
    const char *pr = (proto && proto[0] != '\0') ? proto : "tcp";
    if (strcmp(pr, "tcp") != 0 && strcmp(pr, "udp") != 0 && strcmp(pr, "icmp") != 0) {
        return -1;
    }
    if (port < 0 || port > 65535) {
        return -1;
    }
    snprintf(out, out_cap,
             "! Preview only (RFC 8955 BGP FlowSpec AFI=1 SAFI=133 - not pushed)\n"
             "flowspec\n"
             " address-family ipv4\n"
             "  class-map type traffic match-all TUL-FS-MATCH\n"
             "   match destination-address ipv4 %s %s\n"
             "   match protocol %s\n"
             "   match destination-port %d\n"
             "  policy-map type pbr TUL-FS-POLICY\n"
             "   class type traffic TUL-FS-MATCH\n"
             "    drop",
             info.network, info.netmask, pr, port);
    return 0;
}

static int parse_port_range(const char *s, uint16_t *pmin, uint16_t *pmax)
{
    if (!s || s[0] == '\0' || !pmin || !pmax) {
        return -1;
    }
    if (strcmp(s, "any") == 0 || strcmp(s, "*") == 0) {
        *pmin = 0;
        *pmax = 65535;
        return 0;
    }
    const char *dash = strchr(s, '-');
    if (dash) {
        if (dash == s || dash[1] == '\0' || strchr(dash + 1, '-') != NULL) {
            return -1;
        }
        size_t llen = (size_t)(dash - s);
        if (llen >= 16U) {
            return -1;
        }
        char left[16];
        memcpy(left, s, llen);
        left[llen] = '\0';
        long a = 0, b = 0;
        if (tul_parse_int_strict(left, 0L, 65535L, &a) != 0 ||
            tul_parse_int_strict(dash + 1, 0L, 65535L, &b) != 0 ||
            a > b) {
            return -1;
        }
        *pmin = (uint16_t)a;
        *pmax = (uint16_t)b;
        return 0;
    }
    long v = 0;
    if (tul_parse_int_strict(s, 0L, 65535L, &v) != 0) {
        return -1;
    }
    *pmin = (uint16_t)v;
    *pmax = (uint16_t)v;
    return 0;
}

static void acl_set_err(char *err_json, size_t err_cap, const char *code,
                        int rule_index, const char *detail)
{
    if (!err_json || err_cap == 0U) {
        return;
    }
    char esc_d[256];
    tul_json_escape(detail ? detail : "malformed ACL input", esc_d, sizeof(esc_d));
    if (rule_index >= 0) {
        snprintf(err_json, err_cap,
                 "{\"error\":\"acl_validation_failed\",\"code\":\"%s\",\"rule_index\":%d,\"detail\":\"%s\"}",
                 code, rule_index, esc_d);
    } else {
        snprintf(err_json, err_cap,
                 "{\"error\":\"acl_validation_failed\",\"code\":\"%s\",\"detail\":\"%s\"}",
                 code, esc_d);
    }
}

static int valid_acl_proto(const char *proto)
{
    return proto &&
           (strcmp(proto, "tcp") == 0 || strcmp(proto, "udp") == 0 ||
            strcmp(proto, "icmp") == 0 || strcmp(proto, "any") == 0);
}

int tul_parse_acl_rules_ex(const char *spec, tul_acl_rule_t *rules, int max_rules,
                           int *out_count, char *err_json, size_t err_cap)
{
    if (err_json && err_cap > 0U) {
        err_json[0] = '\0';
    }
    if (!spec || !rules || max_rules <= 0 || !out_count) {
        acl_set_err(err_json, err_cap, "invalid_arguments", -1, "NULL or invalid ACL parser arguments");
        return -1;
    }
    *out_count = 0;
    size_t slen = strlen(spec);
    if (slen == 0U) {
        acl_set_err(err_json, err_cap, "empty_ruleset", -1, "ACL rules specification is empty");
        return -1;
    }
    char buf[4096];
    if (slen >= sizeof(buf)) {
        acl_set_err(err_json, err_cap, "spec_too_large", -1,
                    "ACL rules specification exceeds maximum length of 4095 bytes");
        return -1;
    }
    memcpy(buf, spec, slen + 1U);

    char *cursor = buf;
    while (cursor != NULL) {
        char *semi = strchr(cursor, ';');
        if (semi) {
            *semi = '\0';
        }
        char *tok = cursor;
        cursor = semi ? (semi + 1) : NULL;

        while (*tok == ' ' || *tok == '\t') {
            tok++;
        }
        size_t tlen = strlen(tok);
        while (tlen > 0U && (tok[tlen - 1U] == ' ' || tok[tlen - 1U] == '\t')) {
            tok[--tlen] = '\0';
        }
        if (tlen == 0U) {
            continue;
        }
        int ridx = *out_count;
        if (ridx >= max_rules) {
            acl_set_err(err_json, err_cap, "too_many_rules", ridx,
                        "ACL rule count exceeds maximum limit");
            *out_count = 0;
            return -1;
        }

        /* Split strictly on ':' without collapsing empty fields or dropping extra fields */
        char *parts[6];
        int p = 0;
        char *fcur = tok;
        while (fcur != NULL) {
            char *colon = strchr(fcur, ':');
            if (colon) {
                *colon = '\0';
            }
            if (p < 6) {
                parts[p] = fcur;
            }
            p++;
            fcur = colon ? (colon + 1) : NULL;
        }
        if (p != 5) {
            char msg[128];
            snprintf(msg, sizeof(msg),
                     "expected 5 colon-separated fields (action:proto:src_cidr:dst_cidr:port), got %d", p);
            acl_set_err(err_json, err_cap, "bad_field_count", ridx, msg);
            *out_count = 0;
            return -1;
        }

        tul_acl_rule_t r;
        memset(&r, 0, sizeof(r));
        if (strcmp(parts[0], "permit") == 0 || strcmp(parts[0], "allow") == 0) {
            r.permit = 1;
        } else if (strcmp(parts[0], "deny") == 0 || strcmp(parts[0], "drop") == 0) {
            r.permit = 0;
        } else {
            acl_set_err(err_json, err_cap, "invalid_action", ridx,
                        "action must be permit, allow, deny, or drop");
            *out_count = 0;
            return -1;
        }
        if (!valid_acl_proto(parts[1])) {
            acl_set_err(err_json, err_cap, "invalid_protocol", ridx,
                        "protocol must be tcp, udp, icmp, or any");
            *out_count = 0;
            return -1;
        }
        snprintf(r.proto, sizeof(r.proto), "%s", parts[1]);
        if (tul_parse_cidr(parts[2], &r.src_net, &r.src_mask, &r.src_prefix) != 0) {
            acl_set_err(err_json, err_cap, "invalid_src_cidr", ridx,
                        "invalid source IPv4/CIDR field");
            *out_count = 0;
            return -1;
        }
        if (tul_parse_cidr(parts[3], &r.dst_net, &r.dst_mask, &r.dst_prefix) != 0) {
            acl_set_err(err_json, err_cap, "invalid_dst_cidr", ridx,
                        "invalid destination IPv4/CIDR field");
            *out_count = 0;
            return -1;
        }
        if (parse_port_range(parts[4], &r.port_min, &r.port_max) != 0) {
            acl_set_err(err_json, err_cap, "invalid_port_range", ridx,
                        "port must be any, *, 0-65535, or min-max with min <= max");
            *out_count = 0;
            return -1;
        }
        rules[(*out_count)++] = r;
    }
    if (*out_count == 0) {
        acl_set_err(err_json, err_cap, "empty_ruleset", -1, "ACL rules specification contains no rules");
        return -1;
    }
    return 0;
}

int tul_parse_acl_rules(const char *spec, tul_acl_rule_t *rules, int max_rules, int *out_count)
{
    return tul_parse_acl_rules_ex(spec, rules, max_rules, out_count, NULL, 0U);
}

static int cidr_contains(uint32_t sup_net, uint32_t sup_mask, int sup_pfx,
                         uint32_t sub_net, int sub_pfx)
{
    if (sup_pfx > sub_pfx) {
        return 0;
    }
    return (sub_net & sup_mask) == sup_net;
}

static int rule_shadows(const tul_acl_rule_t *earlier, const tul_acl_rule_t *later)
{
    int proto_match = (strcmp(earlier->proto, "any") == 0) ||
                      (strcmp(earlier->proto, later->proto) == 0);
    if (!proto_match) {
        return 0;
    }
    if (!cidr_contains(earlier->src_net, earlier->src_mask, earlier->src_prefix,
                       later->src_net, later->src_prefix)) {
        return 0;
    }
    if (!cidr_contains(earlier->dst_net, earlier->dst_mask, earlier->dst_prefix,
                       later->dst_net, later->dst_prefix)) {
        return 0;
    }
    return (earlier->port_min <= later->port_min) && (earlier->port_max >= later->port_max);
}

int tul_acl_audit_and_simulate_ex(const tul_acl_rule_t *rules, int rule_count,
                                  const char *src_ip, const char *dst_ip,
                                  const char *proto, int dst_port,
                                  tul_acl_audit_t *out, char *err_json, size_t err_cap)
{
    if (err_json && err_cap > 0U) {
        err_json[0] = '\0';
    }
    if (!rules || rule_count <= 0 || rule_count > TUL_MAX_ACL_RULES || !out) {
        acl_set_err(err_json, err_cap, "invalid_rule_count", -1,
                    "rule_count must be between 1 and 64");
        return -1;
    }
    if (!valid_acl_proto(proto)) {
        acl_set_err(err_json, err_cap, "invalid_protocol", -1,
                    "5-tuple protocol must be tcp, udp, icmp, or any");
        return -1;
    }
    if (dst_port < 0 || dst_port > 65535) {
        acl_set_err(err_json, err_cap, "invalid_dst_port", -1,
                    "5-tuple dst_port must be in range 0..65535");
        return -1;
    }
    uint32_t sip = 0, dip = 0;
    if (!src_ip || tul_parse_ipv4(src_ip, &sip) != 0) {
        acl_set_err(err_json, err_cap, "invalid_src_ip", -1,
                    "5-tuple src_ip must be a valid IPv4 address");
        return -1;
    }
    if (!dst_ip || tul_parse_ipv4(dst_ip, &dip) != 0) {
        acl_set_err(err_json, err_cap, "invalid_dst_ip", -1,
                    "5-tuple dst_ip must be a valid IPv4 address");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->rule_count = rule_count;
    out->matched_index = -1;
    out->verdict_permit = 0;
    snprintf(out->verdict_reason, sizeof(out->verdict_reason), "implicit_deny");

    for (int i = 0; i < rule_count; ++i) {
        const tul_acl_rule_t *r = &rules[i];
        if (r->permit && (r->src_prefix == 0 || r->dst_prefix == 0)) {
            out->broad_indices[out->broad_permit_count++] = i;
        }
        for (int j = 0; j < i; ++j) {
            if (rule_shadows(&rules[j], r)) {
                out->shadowed_indices[out->shadowed_count] = i;
                out->shadowed_by[out->shadowed_count] = j;
                out->shadowed_count++;
                break;
            }
        }
        if (out->matched_index == -1) {
            int p_ok = (strcmp(r->proto, "any") == 0) || (strcmp(r->proto, proto) == 0);
            int s_ok = ((sip & r->src_mask) == r->src_net);
            int d_ok = ((dip & r->dst_mask) == r->dst_net);
            int pt_ok = (dst_port >= r->port_min && dst_port <= r->port_max);
            if (p_ok && s_ok && d_ok && pt_ok) {
                out->matched_index = i;
                out->verdict_permit = r->permit;
                snprintf(out->verdict_reason, sizeof(out->verdict_reason),
                         "matched_rule_%d_%s", i, r->permit ? "permit" : "deny");
            }
        }
    }
    return 0;
}

int tul_acl_audit_and_simulate(const tul_acl_rule_t *rules, int rule_count,
                               const char *src_ip, const char *dst_ip,
                               const char *proto, int dst_port,
                               tul_acl_audit_t *out)
{
    return tul_acl_audit_and_simulate_ex(rules, rule_count, src_ip, dst_ip,
                                         proto, dst_port, out, NULL, 0U);
}


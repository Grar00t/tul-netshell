#include "tul_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int tul_parse_ipv4(const char *s, uint32_t *out_host_order)
{
    if (!s || !*s) return 0;
    uint32_t octets[4];
    const char *p = s;
    for (int i = 0; i < 4; ++i) {
        if (!isdigit((unsigned char)*p)) return 0;
        if (*p == '0' && isdigit((unsigned char)p[1])) return 0; /* no leading zeros */
        unsigned val = 0U;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10U + (unsigned)(*p - '0');
            if (val > 255U) return 0;
            ++p;
            ++digits;
        }
        if (digits == 0) return 0;
        octets[i] = val;
        if (i < 3) {
            if (*p != '.') return 0;
            ++p;
        }
    }
    if (*p != '\0') return 0;
    if (out_host_order) {
        *out_host_order = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    }
    return 1;
}

void tul_format_ipv4(uint32_t ip, char out[16])
{
    snprintf(out, 16U, "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFFU),
             (unsigned)((ip >> 16) & 0xFFU),
             (unsigned)((ip >> 8) & 0xFFU),
             (unsigned)(ip & 0xFFU));
}

int tul_validate_ipv4(const char *s)
{
    return tul_parse_ipv4(s, NULL);
}

int tul_ipv4_is_private(uint32_t ip)
{
    const uint32_t a = (ip >> 24) & 0xFFU;
    const uint32_t b = (ip >> 16) & 0xFFU;
    if (a == 10U) return 1;
    if (a == 172U && b >= 16U && b <= 31U) return 1;
    if (a == 192U && b == 168U) return 1;
    return 0;
}

int tul_ipv4_is_cgnat(uint32_t ip)
{
    return (ip & 0xFFC00000U) == 0x64400000U; /* 100.64.0.0/10 */
}

int tul_ipv4_is_known_dns(uint32_t ip)
{
    static const uint32_t k_dns[] = {
        0x01010101U, /* 1.1.1.1 */
        0x01000001U, /* 1.0.0.1 */
        0x08080808U, /* 8.8.8.8 */
        0x08080404U, /* 8.8.4.4 */
        0x09090909U, /* 9.9.9.9 */
        0x95707070U, /* 149.112.112.112 */
        0xD043DEDEU, /* 208.67.222.222 */
        0xD043DCDCU  /* 208.67.220.220 */
    };
    for (size_t i = 0U; i < sizeof(k_dns) / sizeof(k_dns[0]); ++i) {
        if (ip == k_dns[i]) return 1;
    }
    return 0;
}

int tul_ipv4_is_public_wan_candidate(uint32_t ip)
{
    const uint32_t a = (ip >> 24) & 0xFFU;
    const uint32_t b = (ip >> 16) & 0xFFU;
    if (ip == 0U || ip == 0xFFFFFFFFU) return 0;
    if (a == 0U || a == 127U) return 0;                  /* unspecified / loopback */
    if (a == 169U && b == 254U) return 0;                /* link-local */
    if (a >= 224U) return 0;                             /* multicast / reserved */
    if (tul_ipv4_is_private(ip) || tul_ipv4_is_cgnat(ip)) return 0;
    if (tul_ipv4_is_known_dns(ip)) return 0;
    return 1;
}

const char *tul_ipv4_scope(uint32_t ip)
{
    const uint32_t a = (ip >> 24) & 0xFFU;
    const uint32_t b = (ip >> 16) & 0xFFU;
    if (ip == 0U) return "UNSPECIFIED";
    if (a == 127U) return "LOOPBACK";
    if (a == 169U && b == 254U) return "LINK_LOCAL";
    if (tul_ipv4_is_private(ip)) return "RFC1918_PRIVATE";
    if (tul_ipv4_is_cgnat(ip)) return "RFC6598_CGNAT";
    if (a >= 224U && a <= 239U) return "MULTICAST";
    if (a >= 240U) return "RESERVED";
    if (tul_ipv4_is_known_dns(ip)) return "PUBLIC_DNS";
    return "PUBLIC_ROUTABLE";
}

int tul_parse_cidr(const char *s, tul_cidr_info_t *out)
{
    if (!s || !out) return 0;
    const char *slash = strchr(s, '/');
    if (!slash || slash == s) return 0;
    size_t ip_len = (size_t)(slash - s);
    if (ip_len >= 16U) return 0;
    char ip_buf[16];
    memcpy(ip_buf, s, ip_len);
    ip_buf[ip_len] = '\0';

    uint32_t ip = 0U;
    if (!tul_parse_ipv4(ip_buf, &ip)) return 0;

    const char *p = slash + 1;
    if (!isdigit((unsigned char)*p)) return 0;
    int prefix = 0;
    while (isdigit((unsigned char)*p)) {
        prefix = prefix * 10 + (*p - '0');
        if (prefix > 32) return 0;
        ++p;
    }
    if (*p != '\0') return 0;

    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    uint32_t net = ip & mask;
    uint32_t bcast = net | (~mask);

    out->ip = ip;
    out->mask = mask;
    out->network = net;
    out->broadcast = bcast;
    out->wildcard = ~mask;
    out->prefix = prefix;
    if (prefix == 32) {
        out->first_host = net;
        out->last_host = net;
        out->usable_hosts = 1ULL;
    } else if (prefix == 31) {
        out->first_host = net;
        out->last_host = bcast;
        out->usable_hosts = 2ULL;
    } else {
        out->first_host = net + 1U;
        out->last_host = bcast - 1U;
        out->usable_hosts = (1ULL << (32 - prefix)) - 2ULL;
    }
    return 1;
}

int tul_validate_mac(const char *s)
{
    if (!s) return 0;
    size_t len = strlen(s);
    if (len == 17U) {
        char sep = s[2];
        if (sep != ':' && sep != '-') return 0;
        for (size_t i = 0U; i < 17U; ++i) {
            if (i % 3U == 2U) {
                if (s[i] != sep) return 0;
            } else if (!isxdigit((unsigned char)s[i])) {
                return 0;
            }
        }
        return 1;
    }
    if (len == 14U && s[4] == '.' && s[9] == '.') {
        /* Cisco dot notation: aabb.ccdd.eeff */
        for (size_t i = 0U; i < 14U; ++i) {
            if (i == 4U || i == 9U) continue;
            if (!isxdigit((unsigned char)s[i])) return 0;
        }
        return 1;
    }
    return 0;
}

static int is_lower_hex_n(const char *s, size_t n)
{
    for (size_t i = 0U; i < n; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

int tul_parse_ja4(const char *s, tul_ja4_info_t *out)
{
    /* Format: <10-char JA4_a>_<12-hex JA4_b>_<12-hex JA4_c> (total 36 chars). */
    if (!s || strlen(s) != 36U) return 0;
    if (s[10] != '_' || s[23] != '_') return 0;
    if (s[0] != 't' && s[0] != 'q' && s[0] != 'd') return 0;
    if (!isalnum((unsigned char)s[1]) || !isalnum((unsigned char)s[2])) return 0;
    if (s[3] != 'd' && s[3] != 'i') return 0;
    if (!isdigit((unsigned char)s[4]) || !isdigit((unsigned char)s[5])) return 0;
    if (!isdigit((unsigned char)s[6]) || !isdigit((unsigned char)s[7])) return 0;
    if (!isalnum((unsigned char)s[8]) || !isalnum((unsigned char)s[9])) return 0;
    if (!is_lower_hex_n(s + 11, 12U) || !is_lower_hex_n(s + 24, 12U)) return 0;

    if (out) {
        memset(out, 0, sizeof(*out));
        out->proto = s[0];
        if (s[1] == '1' && s[2] == '3') strcpy(out->tls_ver, "TLS 1.3");
        else if (s[1] == '1' && s[2] == '2') strcpy(out->tls_ver, "TLS 1.2");
        else if (s[1] == '1' && s[2] == '1') strcpy(out->tls_ver, "TLS 1.1");
        else if (s[1] == '1' && s[2] == '0') strcpy(out->tls_ver, "TLS 1.0");
        else if (s[1] == 's' && s[2] == '3') strcpy(out->tls_ver, "SSL 3.0");
        else snprintf(out->tls_ver, sizeof(out->tls_ver), "%c%c", s[1], s[2]);
        out->sni_mode = s[3];
        out->cipher_count = (s[4] - '0') * 10 + (s[5] - '0');
        out->ext_count = (s[6] - '0') * 10 + (s[7] - '0');
        out->alpn[0] = s[8];
        out->alpn[1] = s[9];
        out->alpn[2] = '\0';
        memcpy(out->hash_b, s + 11, 12U);
        out->hash_b[12] = '\0';
        memcpy(out->hash_c, s + 24, 12U);
        out->hash_c[12] = '\0';
    }
    return 1;
}

size_t tul_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || out_cap == 0U) return 0U;
    size_t pos = 0U;
    for (size_t i = 0U; i < in_len && pos + 4U < out_cap; i += 3U) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1U < in_len) v |= ((uint32_t)in[i + 1U]) << 8;
        if (i + 2U < in_len) v |= (uint32_t)in[i + 2U];
        out[pos++] = tbl[(v >> 18) & 0x3FU];
        out[pos++] = tbl[(v >> 12) & 0x3FU];
        out[pos++] = (i + 1U < in_len) ? tbl[(v >> 6) & 0x3FU] : '=';
        out[pos++] = (i + 2U < in_len) ? tbl[v & 0x3FU] : '=';
    }
    out[pos] = '\0';
    return pos;
}

size_t tul_json_escape(const char *in, char *out, size_t out_cap)
{
    if (!out || out_cap == 0U) return 0U;
    if (!in) {
        out[0] = '\0';
        return 0U;
    }
    size_t pos = 0U;
    for (const unsigned char *p = (const unsigned char *)in; *p && pos + 1U < out_cap; ++p) {
        if (*p == '"' || *p == '\\') {
            if (pos + 2U >= out_cap) break;
            out[pos++] = '\\';
            out[pos++] = (char)*p;
        } else if (*p == '\n') {
            if (pos + 2U >= out_cap) break;
            out[pos++] = '\\';
            out[pos++] = 'n';
        } else if (*p == '\r') {
            if (pos + 2U >= out_cap) break;
            out[pos++] = '\\';
            out[pos++] = 'r';
        } else if (*p == '\t') {
            if (pos + 2U >= out_cap) break;
            out[pos++] = '\\';
            out[pos++] = 't';
        } else if (*p < 0x20U) {
            if (pos + 6U >= out_cap) break;
            pos += (size_t)snprintf(out + pos, out_cap - pos, "\\u%04x", (unsigned)*p);
        } else {
            out[pos++] = (char)*p;
        }
    }
    out[pos] = '\0';
    return pos;
}

/* ---- Pure C99 SHA-256 (FIPS 180-4) ---- */
static uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t st[8], const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void tul_sha256_hex(const uint8_t *data, size_t len, char out_hex[65])
{
    uint32_t st[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t off = 0U;
    while (len - off >= 64U) {
        sha256_transform(st, data + off);
        off += 64U;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0U && data) memcpy(tail, data + off, rem);
    tail[rem] = 0x80U;
    size_t total_blocks = (rem + 9U <= 64U) ? 1U : 2U;
    uint64_t bits = (uint64_t)len * 8ULL;
    size_t len_off = total_blocks * 64U - 8U;
    for (int i = 0; i < 8; ++i) {
        tail[len_off + (size_t)i] = (uint8_t)(bits >> (56 - i * 8));
    }
    sha256_transform(st, tail);
    if (total_blocks == 2U) sha256_transform(st, tail + 64);

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        for (int b = 0; b < 4; ++b) {
            uint8_t v = (uint8_t)(st[i] >> (24 - b * 8));
            out_hex[i * 8 + b * 2] = hex[v >> 4];
            out_hex[i * 8 + b * 2 + 1] = hex[v & 0x0FU];
        }
    }
    out_hex[64] = '\0';
}

/* ---- Read-only Cisco RFC 5635 S-RTBH & RFC 8955 BGP FlowSpec generators ---- */
int tul_gen_rtbh_ios(const char *cidr, const char *community, char *out, size_t out_cap)
{
    tul_cidr_info_t c;
    if (!out || out_cap == 0U || !tul_parse_cidr(cidr, &c)) return -1;
    const char *comm = (community && community[0]) ? community : "65535:666";
    for (const char *p = comm; *p; ++p) {
        if (!isdigit((unsigned char)*p) && *p != ':') return -1;
    }
    char net_s[16], mask_s[16];
    tul_format_ipv4(c.network, net_s);
    tul_format_ipv4(c.mask, mask_s);
    int n = snprintf(out, out_cap,
        "! Cisco IOS-XE S-RTBH Preview (RFC 5635, READ-ONLY TEMPLATE)\n"
        "ip route 192.0.2.1 255.255.255.255 Null0\n"
        "interface Null0\n"
        " no ip unreachables\n"
        "!\n"
        "ip route %s %s Null0 tag 666\n"
        "route-map TUL-RTBH-TRIGGER permit 10\n"
        " match tag 666\n"
        " set local-preference 200\n"
        " set origin igp\n"
        " set ip next-hop 192.0.2.1\n"
        " set community %s no-export\n",
        net_s, mask_s, comm);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

int tul_gen_flowspec_ios(const char *cidr, const char *proto, int dst_port, char *out, size_t out_cap)
{
    tul_cidr_info_t c;
    if (!out || out_cap == 0U || !tul_parse_cidr(cidr, &c)) return -1;
    if (dst_port < 0 || dst_port > 65535) return -1;
    const char *pr = (proto && proto[0]) ? proto : "udp";
    if (strcmp(pr, "udp") != 0 && strcmp(pr, "tcp") != 0 && strcmp(pr, "any") != 0) return -1;

    char net_s[16];
    tul_format_ipv4(c.network, net_s);

    char port_line[64] = "";
    if (dst_port > 0) {
        snprintf(port_line, sizeof(port_line), " match destination-port %d\n", dst_port);
    }
    char proto_line[64] = "";
    if (strcmp(pr, "any") != 0) {
        snprintf(proto_line, sizeof(proto_line), " match protocol %s\n", pr);
    }

    int n = snprintf(out, out_cap,
        "! Cisco IOS-XE BGP FlowSpec Preview (RFC 8955 AFI/SAFI 1/133, READ-ONLY)\n"
        "class-map type traffic match-all TUL-FS-CLASS\n"
        " match destination-address ipv4 %s/%d\n"
        "%s%s"
        "!\n"
        "policy-map type pbr TUL-FS-POLICY\n"
        " class type traffic TUL-FS-CLASS\n"
        "  drop\n"
        "!\n"
        "flowspec\n"
        " address-family ipv4\n"
        "  service-policy type pbr TUL-FS-POLICY\n",
        net_s, c.prefix, proto_line, port_line);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

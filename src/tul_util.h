#ifndef TUL_UTIL_H
#define TUL_UTIL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t ip;
    uint32_t mask;
    uint32_t network;
    uint32_t broadcast;
    uint32_t wildcard;
    uint32_t first_host;
    uint32_t last_host;
    uint64_t usable_hosts;
    int      prefix;
} tul_cidr_info_t;

typedef struct {
    char     proto;         /* 't' (TCP) or 'q' (QUIC) or 'd' (DTLS) */
    char     tls_ver[8];    /* e.g. "1.3", "1.2", "0.0" */
    char     sni_mode;      /* 'd' (domain) or 'i' (IP) */
    int      cipher_count;
    int      ext_count;
    char     alpn[3];       /* e.g. "h2", "h1", "00" */
    char     hash_b[13];    /* 12 hex chars */
    char     hash_c[13];    /* 12 hex chars */
} tul_ja4_info_t;

/* IPv4 parsing, formatting, classification, and CIDR calculations. */
int tul_parse_ipv4(const char *s, uint32_t *out_host_order);
void tul_format_ipv4(uint32_t host_order_ip, char out[16]);
int tul_validate_ipv4(const char *s);
int tul_ipv4_is_private(uint32_t ip);
int tul_ipv4_is_cgnat(uint32_t ip);
int tul_ipv4_is_known_dns(uint32_t ip);
int tul_ipv4_is_public_wan_candidate(uint32_t ip);
const char *tul_ipv4_scope(uint32_t ip);

int tul_parse_cidr(const char *s, tul_cidr_info_t *out);
int tul_validate_mac(const char *s);

/* JA4 TLS fingerprint validation & parsing (e.g. t13d1516h2_8daaf6152771_e5627efa2ab1). */
int tul_parse_ja4(const char *s, tul_ja4_info_t *out);

/* Base64 & hex encoding, JSON escaping, SHA-256 hex digest. */
size_t tul_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
size_t tul_json_escape(const char *in, char *out, size_t out_cap);
void tul_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* Read-only Cisco RFC 5635 S-RTBH and RFC 8955 BGP FlowSpec template generators. */
int tul_gen_rtbh_ios(const char *cidr, const char *community, char *out, size_t out_cap);
int tul_gen_flowspec_ios(const char *cidr, const char *proto, int dst_port, char *out, size_t out_cap);

#endif /* TUL_UTIL_H */

#ifndef TUL_UTIL_H
#define TUL_UTIL_H

#include <stddef.h>
#include <stdint.h>

#define TUL_MAX_ACL_RULES 64

typedef struct {
    int valid;
    char input[64];
    char network[32];
    char netmask[32];
    char wildcard[32];
    char broadcast[32];
    char first_host[32];
    char last_host[32];
    uint64_t usable_hosts;
    int prefix;
    char scope[32];
} tul_cidr_info_t;

typedef struct {
    int valid;
    char transport;
    char version[16];
    char sni_mode[16];
    int cipher_count;
    int ext_count;
    char alpn[8];
    char hash_b[16];
    char hash_c[16];
} tul_ja4_info_t;

typedef struct {
    int permit;       /* 1 = permit, 0 = deny */
    uint32_t src_net; /* host byte order */
    uint32_t src_mask;
    int src_prefix;
    uint32_t dst_net; /* host byte order */
    uint32_t dst_mask;
    int dst_prefix;
    char proto[16];   /* "tcp", "udp", "icmp", "any" */
    uint16_t port_min;
    uint16_t port_max;
} tul_acl_rule_t;

typedef struct {
    int rule_count;
    int broad_permit_count;
    int shadowed_count;
    int broad_indices[TUL_MAX_ACL_RULES];
    int shadowed_indices[TUL_MAX_ACL_RULES];
    int shadowed_by[TUL_MAX_ACL_RULES];
    int matched_index; /* -1 if implicit deny */
    int verdict_permit;
    char verdict_reason[128];
} tul_acl_audit_t;

int tul_has_shell_metachar(const char *s);
int tul_parse_ipv4(const char *s, uint32_t *out_host_order);
void tul_format_ipv4(uint32_t host_order, char *buf, size_t cap);
int tul_parse_cidr(const char *s, uint32_t *out_net, uint32_t *out_mask, int *out_prefix);

int tul_calc_cidr(const char *cidr_str, tul_cidr_info_t *out);
int tul_validate_mac(const char *mac, char *norm_out, size_t norm_cap);
int tul_decode_ja4(const char *ja4, tul_ja4_info_t *out);
int tul_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);

void tul_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);
int tul_ct_streq(const char *a, const char *b);
void tul_secure_wipe(void *ptr, size_t len);
void tul_json_escape(const char *src, char *dst, size_t dst_cap);
int tul_parse_int_strict(const char *s, long min_val, long max_val, long *out_val);
int tul_append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...);

int tul_preview_rtbh(const char *cidr, const char *community, char *out, size_t out_cap);
int tul_preview_flowspec(const char *cidr, const char *proto, int port, char *out, size_t out_cap);

int tul_parse_acl_rules_ex(const char *spec, tul_acl_rule_t *rules, int max_rules,
                           int *out_count, char *err_json, size_t err_cap);
int tul_parse_acl_rules(const char *spec, tul_acl_rule_t *rules, int max_rules, int *out_count);
int tul_acl_audit_and_simulate_ex(const tul_acl_rule_t *rules, int rule_count,
                                  const char *src_ip, const char *dst_ip,
                                  const char *proto, int dst_port,
                                  tul_acl_audit_t *out, char *err_json, size_t err_cap);
int tul_acl_audit_and_simulate(const tul_acl_rule_t *rules, int rule_count,
                               const char *src_ip, const char *dst_ip,
                               const char *proto, int dst_port,
                               tul_acl_audit_t *out);

#endif /* TUL_UTIL_H */


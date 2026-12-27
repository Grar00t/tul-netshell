#ifndef TUL_NETCONF_SSH_H
#define TUL_NETCONF_SSH_H

#include <stddef.h>

/* RFC 6242 framing helpers (1.0 EOM "]]>]]>" and 1.1 chunked "\n#<n>\n...\n##\n"). */
int tul_netconf_frame_10(const char *xml, char *out, size_t cap);
int tul_netconf_frame_11(const char *xml, char *out, size_t cap);
int tul_netconf_unframe_10(const char *raw, size_t raw_len, char *out, size_t cap);
int tul_netconf_unframe_11(const char *raw, size_t raw_len, char *out, size_t cap);

/* Strictly read-only NETCONF RPC builder (allows only get / get-config(running) / capabilities). */
int tul_netconf_build_readonly_rpc(const char *op, const char *filter_preset,
                                   unsigned int msg_id, char *out, size_t cap);

/* Parse peer <hello> to detect RFC 6242 base:1.1 support and count advertised capabilities. */
int tul_netconf_parse_hello(const char *hello_xml, int *supports_11, int *cap_count);

/* Execute read-only NETCONF/YANG query over SSH (port 830 default) via libssh2 (zero mocks). */
int tul_netconf_query(const char *op, const char *filter_preset, char *out, size_t out_cap);

#endif /* TUL_NETCONF_SSH_H */

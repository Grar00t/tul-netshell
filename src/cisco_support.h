#ifndef TUL_CISCO_SUPPORT_H
#define TUL_CISCO_SUPPORT_H

#include <stddef.h>

/* Strictly require https:// scheme (reject http://, file://, etc.). */
int tul_support_valid_https_url(const char *url);

/* Build strictly read-only Cisco Support API URL (PSIRT, EoX, Bug Search).
 * Ops: psirt-iosxe, psirt-nxos, psirt-cve, eox-pid, eox-sn, bug-id, bug-iosxe. */
int tul_support_build_url(const char *op, const char *arg, char *url_out, size_t url_cap);

/* Extract OAuth2 access_token from JSON token response. */
int tul_support_extract_token(const char *json, char *tok_out, size_t tok_cap);

/* Execute read-only Cisco Support API query via OAuth2 client_credentials (libcurl, zero mocks). */
int tul_support_query(const char *op, const char *arg, char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_SUPPORT_H */

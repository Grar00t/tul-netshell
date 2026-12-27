#ifndef TUL_CISCO_CLOUD_H
#define TUL_CISCO_CLOUD_H

#include <stddef.h>

/* Validation helpers (strict HTTPS, plain DNAC host, safe alphanumeric IDs). */
int tul_cloud_validate_host(const char *host);
int tul_cloud_valid_https_url(const char *url);
int tul_cloud_valid_id(const char *id);

/* Extract Catalyst Center (DNAC) "Token" field from auth JSON response. */
int tul_dnac_extract_token(const char *json, char *tok_out, size_t tok_cap);

/* Build strictly read-only DNAC path or Meraki HTTPS URL. */
int tul_dnac_build_endpoint(const char *op, char *path_out, size_t path_cap);
int tul_meraki_build_url(const char *op, const char *id_arg, char *url_out, size_t url_cap);

/* Execute read-only Catalyst Center (dnac-*) or Meraki Dashboard (meraki-*) query (zero mocks). */
int tul_cloud_query(const char *op, const char *arg,
                    const char *per_user_dnac_auth, const char *per_user_meraki_key,
                    char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_CLOUD_H */

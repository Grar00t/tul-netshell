#ifndef TUL_CISCO_FMC_H
#define TUL_CISCO_FMC_H

#include <stddef.h>

/* Validate FMC domain/policy UUID (strict 36-char hex/hyphen format, zero traversal). */
int tul_fmc_valid_uuid(const char *uuid);

/* Reject non-HTTPS schemes (http://, ftp://, file://) and path/shell injection in host. */
int tul_fmc_validate_host(const char *host);

/* Build strictly read-only FMC REST v1 endpoint path from allowlisted op.
 * For op="access-rules", policy_uuid must be a valid 36-char UUID. */
int tul_fmc_build_endpoint(const char *op, const char *domain_uuid, const char *policy_uuid,
                           int *needs_domain, char *path_out, size_t path_cap);

/* Execute read-only Cisco Secure FMC API query via libcurl (HTTPS-only, zero mocks).
 * arg: optional policy UUID when op="access-rules".
 * per_user_auth: optional inbound X-FMC-Authorization ("Basic ...") header. */
int tul_fmc_query(const char *op, const char *arg, const char *per_user_auth,
                  char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_FMC_H */

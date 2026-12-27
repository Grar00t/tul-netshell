#ifndef TUL_CISCO_FMC_H
#define TUL_CISCO_FMC_H

#include <stddef.h>

/* Validate FMC domain UUID (strict 36-char hex/hyphen format, zero traversal). */
int tul_fmc_valid_uuid(const char *uuid);

/* Build strictly read-only FMC REST v1 endpoint path from allowlisted op. */
int tul_fmc_build_endpoint(const char *op, const char *domain_uuid,
                           int *needs_domain, char *path_out, size_t path_cap);

/* Execute read-only Cisco Secure FMC API query via libcurl (zero mocks).
 * per_user_auth: optional inbound X-FMC-Authorization ("Basic ...") header. */
int tul_fmc_query(const char *op, const char *per_user_auth,
                  char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_FMC_H */

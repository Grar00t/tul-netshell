#ifndef TUL_CISCO_ISE_H
#define TUL_CISCO_ISE_H

#include <stddef.h>

typedef struct {
    int is_mnt;
    int is_heavy;
    char path[256];
    char accept[64];
} tul_ise_endpoint_t;

/* Pure endpoint builder + strict identifier validation (MAC/IP/username). */
int tul_ise_build_endpoint(const char *op, const char *arg, tul_ise_endpoint_t *out);

/* Monotonic MnT rate-gate & 502/503/504 exponential backoff circuit breaker. */
void tul_ise_gate_reset(void);
int tul_ise_gate_check(int is_heavy, double now_s, double *retry_after_s);
void tul_ise_gate_record(int is_heavy, double now_s, long http_code, int transport_err);

/* Execute read-only HTTPS GET against live Cisco ISE (no mocks).
 * per_user_auth: optional inbound X-ISE-Authorization header value (e.g. "Basic ..."). */
int tul_ise_query(const char *op, const char *arg, const char *per_user_auth,
                  char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_ISE_H */

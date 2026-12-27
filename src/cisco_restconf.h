#ifndef TUL_CISCO_RESTCONF_H
#define TUL_CISCO_RESTCONF_H

#include <stddef.h>

typedef struct {
    char host[128];
    int  port;
    char user[64];
    char pass[128];
    int  verify_tls; /* 1 by default (strict TLS verification) */
} tul_cisco_cfg_t;

/* Load Cisco RESTCONF config from env (TUL_CISCO_HOST/PORT/USER/PASS/INSECURE).
 * Returns 1 if host is configured, 0 otherwise. */
int tul_cisco_cfg_from_env(tul_cisco_cfg_t *out);

/* Resolve allowlisted read-only YANG resource to its RFC 8040 RESTCONF path.
 * Allowed resources:
 *   "interfaces"       -> /restconf/data/ietf-interfaces:interfaces
 *   "interfaces-oper"  -> /restconf/data/Cisco-IOS-XE-interfaces-oper:interfaces
 *   "routes"           -> /restconf/data/ietf-routing:routing-state
 *   "static-routes"    -> /restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list
 *   "hostname"         -> /restconf/data/Cisco-IOS-XE-native:native/hostname
 * Returns NULL if rejected. */
const char *tul_cisco_resource_path(const char *resource);

/* Build RFC 8040 comma-separated multi-key path for a specific IOS-XE static route:
 * /restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list=<prefix>,<mask>
 * Accepts either CIDR ("203.0.113.0/24") or dotted prefix + mask.
 * Returns 0 on success, -1 if invalid. */
int tul_cisco_static_route_path(const char *prefix_or_cidr, const char *mask_opt,
                                char *path_out, size_t path_cap);

/* Strict read-only HTTPS GET against a Cisco IOS-XE RESTCONF endpoint. */
int tul_cisco_query(const tul_cisco_cfg_t *cfg, const char *resource,
                    char *out, size_t out_cap, long *http_status_out);

/* Query a single static route using RFC 8040 multi-key encoding. */
int tul_cisco_query_static_route(const tul_cisco_cfg_t *cfg,
                                 const char *prefix_or_cidr, const char *mask_opt,
                                 char *out, size_t out_cap, long *http_status_out);

/* Direct read-only RESTCONF GET (strictly https://.../restconf/data/...). */
int tul_cisco_restconf_get(const char *url, char *out, size_t out_cap);

#endif /* TUL_CISCO_RESTCONF_H */

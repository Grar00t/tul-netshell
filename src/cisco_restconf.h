#ifndef TUL_CISCO_RESTCONF_H
#define TUL_CISCO_RESTCONF_H

#include <stddef.h>

int tul_cisco_query(const char *resource, const char *arg,
                    char *out, size_t out_cap, long *http_code);

#endif /* TUL_CISCO_RESTCONF_H */


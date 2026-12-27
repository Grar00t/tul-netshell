#ifndef TUL_CISCO_CLI_SSH_H
#define TUL_CISCO_CLI_SSH_H

#include <stddef.h>

/* Strictly validates and normalizes read-only Cisco IOS/IOS-XE show commands. */
int tul_cisco_cli_validate_cmd(const char *cmd, char *norm_out, size_t norm_cap);

/* Redacts password/secret/token values in-place before returning output. */
void tul_redact_secrets(char *text);

/* Executes an allowlisted read-only Cisco CLI show command over SSH (port 22) via libssh2. */
int tul_cisco_cli_show(const char *cmd, char *out, size_t out_cap);

#endif /* TUL_CISCO_CLI_SSH_H */

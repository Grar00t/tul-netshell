#include "cisco_cli_ssh.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char norm[128];

    /* 1. All 7 allowlisted read-only show commands pass + whitespace normalization */
    assert(tul_cisco_cli_validate_cmd("show version", norm, sizeof(norm)) == 0);
    assert(strcmp(norm, "show version") == 0);
    assert(tul_cisco_cli_validate_cmd("  SHOW   IP  Interface   Brief  ", norm, sizeof(norm)) == 0);
    assert(strcmp(norm, "show ip interface brief") == 0);
    assert(tul_cisco_cli_validate_cmd("show ip route", norm, sizeof(norm)) == 0);
    assert(tul_cisco_cli_validate_cmd("show bgp summary", norm, sizeof(norm)) == 0);
    assert(tul_cisco_cli_validate_cmd("show ospf neighbor", norm, sizeof(norm)) == 0);
    assert(tul_cisco_cli_validate_cmd("show interfaces", norm, sizeof(norm)) == 0);
    assert(tul_cisco_cli_validate_cmd("show inventory", norm, sizeof(norm)) == 0);

    /* 2. Negative controls: injection & destructive/config commands rejected */
    assert(tul_cisco_cli_validate_cmd("show version; id", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("show ip route | include 0.0.0.0", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("show version > /tmp/out", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("show version & whoami", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("show `id`", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("configure terminal", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("reload", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("write memory", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("erase startup-config", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("delete flash:ios.bin", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("crypto key zeroize rsa", norm, sizeof(norm)) != 0);
    assert(tul_cisco_cli_validate_cmd("show running-config", norm, sizeof(norm)) != 0);

    /* 3. Secret redaction */
    char leak[256];
    snprintf(leak, sizeof(leak), "hostname R1\nenable secret 9 $9$supersecret\npassword 7 0822455D\n");
    tul_redact_secrets(leak);
    assert(strstr(leak, "supersecret") == NULL);
    assert(strstr(leak, "0822455D") == NULL);
    assert(strstr(leak, "hostname R1") != NULL);

    /* 4. Unconfigured fail-closed (no mocks) */
    unsetenv("TUL_CLI_HOST");
    unsetenv("TUL_CLI_USER");
    char out[512];
    assert(tul_cisco_cli_show("show version", out, sizeof(out)) != 0);
    assert(strstr(out, "TUL_CLI_HOST") != NULL);
    assert(tul_cisco_cli_show("reload", out, sizeof(out)) != 0);
    assert(strstr(out, "allowlist") != NULL);

    /* 5. Regression: JSON secret redaction (multi-secret line preserves sibling fields) & port/host validation */
    char json_leak[256];
    snprintf(json_leak, sizeof(json_leak),
             "{\"user\":\"ops\",\"access_token\":\"eyJsecret123\",\"host\":\"r1\",\"api_key\":\"key999\"}");
    tul_redact_secrets(json_leak);
    assert(strstr(json_leak, "eyJsecret123") == NULL);
    assert(strstr(json_leak, "key999") == NULL);
    assert(strstr(json_leak, "\"user\":\"ops\"") != NULL);
    assert(strstr(json_leak, "\"host\":\"r1\"") != NULL);

    char snmp_leak[128];
    snprintf(snmp_leak, sizeof(snmp_leak), "snmp-server community privateRO RO\n");
    tul_redact_secrets(snmp_leak);
    assert(strstr(snmp_leak, "privateRO") == NULL);

    setenv("TUL_CLI_HOST", "127.0.0.1", 1);
    setenv("TUL_CLI_USER", "ops", 1);
    setenv("TUL_CLI_PASS", "pw", 1);
    setenv("TUL_CLI_PORT", "22abc", 1);
    assert(tul_cisco_cli_show("show version", out, sizeof(out)) != 0);
    assert(strstr(out, "TUL_CLI_PORT") != NULL);
    unsetenv("TUL_CLI_HOST");
    unsetenv("TUL_CLI_USER");
    unsetenv("TUL_CLI_PASS");
    unsetenv("TUL_CLI_PORT");

    printf("test_cisco_cli_ssh: OK\n");
    return 0;
}

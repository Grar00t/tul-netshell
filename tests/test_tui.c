#include "tui.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    char out[4096];
    assert(tul_exec_command("summary; id", out, sizeof(out), 0) != 0);
    assert(strstr(out, "BLOCKED") != NULL);

    assert(tul_exec_command("cidr 10.0.0.1/24", out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"network\":\"10.0.0.0/24\"") != NULL);

    assert(tul_exec_command("acl-check 192.168.1.1 10.0.0.5 tcp 443 permit:tcp:0.0.0.0/0:10.0.0.0/8:443",
                            out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"verdict\":\"permit\"") != NULL);

    /* One-shot loopback audit (text & JSON) + negative control */
    assert(tul_exec_command("audit 127.0.0.1 22,80 150", out, sizeof(out), 0) == 0);
    assert(strstr(out, "=== TUL AUDIT: 127.0.0.1") != NULL);
    assert(strstr(out, "[SHA256]") != NULL);

    assert(tul_exec_command("audit 127.0.0.1 22,80 150", out, sizeof(out), 1) == 0);
    assert(strstr(out, "\"audit_sha256\":\"") != NULL);
    assert(strstr(out, "\"target\":\"127.0.0.1\"") != NULL);

    assert(tul_exec_command("audit 127.0.0.1;id 22", out, sizeof(out), 0) != 0);
    assert(strstr(out, "BLOCKED") != NULL);

    printf("test_tui: OK\n");
    return 0;
}


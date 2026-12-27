#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "term_raw.h"
#include "tui.h"

int main(void)
{
    int r = 0, c = 0;
    assert(tul_term_get_size(&r, &c) == 0 && r > 0 && c > 0);

    char out[8192];
    assert(tul_exec_command("help", 0, out, sizeof(out)) == 0);
    assert(strstr(out, "flowspec") != NULL);

    assert(tul_exec_command("cidr 10.0.1.5/24", 1, out, sizeof(out)) == 0);
    assert(strstr(out, "\"wildcard\":\"0.0.0.255\"") != NULL);

    assert(tul_exec_command("ja4 t13d1516h2_8daaf6152771_e5627efa2ab1", 0, out, sizeof(out)) == 0);
    assert(strstr(out, "TLS 1.3") != NULL);

    assert(tul_exec_command("rtbh 203.0.113.0/24", 0, out, sizeof(out)) == 0);
    assert(strstr(out, "Null0") != NULL);

    assert(tul_exec_command("quit", 0, out, sizeof(out)) == 1);

    /* Negative controls: shell injection & disallowed write commands MUST be blocked */
    assert(tul_exec_command("summary; id", 0, out, sizeof(out)) == -1);
    assert(tul_exec_command("routes | cat /etc/passwd", 0, out, sizeof(out)) == -1);
    assert(tul_exec_command("rm -rf /tmp/x", 0, out, sizeof(out)) == -1);
    assert(tul_exec_command("conf t", 0, out, sizeof(out)) == -1);

    puts("TEST_TUI=PASS");
    return 0;
}

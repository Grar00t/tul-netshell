#include "netconf_ssh.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char buf[2048];
    char out[2048];

    /* 1. RFC 6242 1.0 EOM framing & unframing */
    const char *xml = "<rpc message-id=\"1\"><get/></rpc>";
    int n10 = tul_netconf_frame_10(xml, buf, sizeof(buf));
    assert(n10 > 0);
    assert(strstr(buf, "]]>]]>") != NULL);
    assert(tul_netconf_unframe_10(buf, (size_t)n10, out, sizeof(out)) == (int)strlen(xml));
    assert(strcmp(out, xml) == 0);
    /* Reject EOM sequence embedded inside XML */
    assert(tul_netconf_frame_10("<x>]]>]]></x>", buf, sizeof(buf)) < 0);
    /* Reject missing EOM */
    assert(tul_netconf_unframe_10("<rpc/>", 6, out, sizeof(out)) < 0);

    /* 2. RFC 6242 1.1 chunked framing & multi-chunk unframing */
    int n11 = tul_netconf_frame_11(xml, buf, sizeof(buf));
    assert(n11 > 0);
    assert(strncmp(buf, "\n#32\n", 5) == 0);
    assert(strstr(buf, "\n##\n") != NULL);
    assert(tul_netconf_unframe_11(buf, (size_t)n11, out, sizeof(out)) == (int)strlen(xml));
    assert(strcmp(out, xml) == 0);

    const char *multi = "\n#4\n<ok/\n#1\n>\n##\n";
    assert(tul_netconf_unframe_11(multi, strlen(multi), out, sizeof(out)) == 5);
    assert(strcmp(out, "<ok/>") == 0);

    /* Negative controls: leading zero, truncated chunk, missing end marker, huge chunk */
    const char *bad_zero = "\n#04\nabcd\n##\n";
    assert(tul_netconf_unframe_11(bad_zero, strlen(bad_zero), out, sizeof(out)) < 0);
    const char *bad_trunc = "\n#10\nabc\n##\n";
    assert(tul_netconf_unframe_11(bad_trunc, strlen(bad_trunc), out, sizeof(out)) < 0);
    const char *bad_noend = "\n#3\nabc";
    assert(tul_netconf_unframe_11(bad_noend, strlen(bad_noend), out, sizeof(out)) < 0);
    const char *bad_huge = "\n#99999999999\nabc\n##\n";
    assert(tul_netconf_unframe_11(bad_huge, strlen(bad_huge), out, sizeof(out)) < 0);

    /* 3. Hello capability parser */
    const char *hello =
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">"
        "<capabilities>"
        "<capability>urn:ietf:params:netconf:base:1.0</capability>"
        "<capability>urn:ietf:params:netconf:base:1.1</capability>"
        "<capability>urn:ietf:params:xml:ns:yang:ietf-interfaces</capability>"
        "</capabilities></hello>";
    int sup11 = 0, caps = 0;
    assert(tul_netconf_parse_hello(hello, &sup11, &caps) == 0);
    assert(sup11 == 1 && caps == 3);
    assert(tul_netconf_parse_hello("<not-hello/>", &sup11, &caps) != 0);

    /* 4. Read-only RPC builder positive & write-rejection negative controls */
    assert(tul_netconf_build_readonly_rpc("get", "interfaces", 1U, buf, sizeof(buf)) == 0);
    assert(strstr(buf, "xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"") != NULL);
    assert(strstr(buf, "<get><filter type=\"subtree\">") != NULL);
    assert(tul_netconf_build_readonly_rpc("get-config", "hostname", 2U, buf, sizeof(buf)) == 0);
    assert(strstr(buf, "<get-config><source><running/></source>") != NULL);
    assert(tul_netconf_build_readonly_rpc("capabilities", NULL, 3U, buf, sizeof(buf)) == 0);

    assert(tul_netconf_build_readonly_rpc("edit-config", "interfaces", 4U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("delete-config", "interfaces", 5U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("copy-config", "interfaces", 6U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("commit", NULL, 7U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("get", "<edit-config/>", 8U, buf, sizeof(buf)) != 0);

    /* 5. Unconfigured host fails closed (no mocks) */
    unsetenv("TUL_NETCONF_HOST");
    unsetenv("TUL_NETCONF_USER");
    assert(tul_netconf_query("get", "interfaces", out, sizeof(out)) != 0);
    assert(strstr(out, "TUL_NETCONF_HOST") != NULL);

    /* 6. Regression: RFC 6242 1.1 trailing garbage after end-of-chunks rejected;
     * additional write/lock ops rejected; invalid TUL_NETCONF_PORT rejected */
    const char *bad_trail = "\n#4\n<ok/\n#1\n>\n##\nEXTRA";
    assert(tul_netconf_unframe_11(bad_trail, strlen(bad_trail), out, sizeof(out)) < 0);
    assert(tul_netconf_build_readonly_rpc("lock", "interfaces", 9U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("discard-changes", NULL, 10U, buf, sizeof(buf)) != 0);
    assert(tul_netconf_build_readonly_rpc("kill-session", NULL, 11U, buf, sizeof(buf)) != 0);

    setenv("TUL_NETCONF_HOST", "127.0.0.1", 1);
    setenv("TUL_NETCONF_USER", "ops", 1);
    setenv("TUL_NETCONF_PASS", "pw", 1);
    setenv("TUL_NETCONF_PORT", "830abc", 1);
    assert(tul_netconf_query("get", "interfaces", out, sizeof(out)) != 0);
    assert(strstr(out, "TUL_NETCONF_PORT") != NULL);
    unsetenv("TUL_NETCONF_HOST");
    unsetenv("TUL_NETCONF_USER");
    unsetenv("TUL_NETCONF_PASS");
    unsetenv("TUL_NETCONF_PORT");

    printf("test_netconf_ssh: OK\n");
    return 0;
}

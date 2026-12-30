#include "cisco_ise.h"
#include "cisco_restconf.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    tul_ise_endpoint_t ep;

    /* 1. Valid Open API & MnT endpoint mapping */
    assert(tul_ise_build_endpoint("deployment-nodes", NULL, &ep) == 0);
    assert(ep.is_mnt == 0 && ep.is_heavy == 0);
    assert(strcmp(ep.path, "/api/v1/deployment/node") == 0);

    assert(tul_ise_build_endpoint("certificates", NULL, &ep) == 0);
    assert(strcmp(ep.path, "/api/v1/certs/system-certificate") == 0);

    assert(tul_ise_build_endpoint("policy-sets", NULL, &ep) == 0);
    assert(strcmp(ep.path, "/api/v1/policy/network-access/policy-set") == 0);

    assert(tul_ise_build_endpoint("trusted-certs", NULL, &ep) == 0);
    assert(strcmp(ep.path, "/api/v1/certs/trusted-certificate") == 0);

    assert(tul_ise_build_endpoint("authz-profiles", NULL, &ep) == 0);
    assert(strcmp(ep.path, "/ers/config/authorizationprofile") == 0);

    assert(tul_ise_build_endpoint("mnt-version", NULL, &ep) == 0);
    assert(ep.is_mnt == 1 && strcmp(ep.path, "/admin/API/mnt/Version") == 0);

    assert(tul_ise_build_endpoint("auth-failures", NULL, &ep) == 0);
    assert(ep.is_mnt == 1 && strcmp(ep.path, "/admin/API/mnt/FailureReasons") == 0);

    assert(tul_ise_build_endpoint("auth-list", "aa:bb:cc:11:22:33", &ep) == 0);
    assert(ep.is_mnt == 1 && strstr(ep.path, "/admin/API/mnt/AuthStatus/MACAddress/") != NULL);
    assert(tul_ise_build_endpoint("auth-list", "not-a-mac", &ep) != 0);

    assert(tul_ise_build_endpoint("active-count", NULL, &ep) == 0);
    assert(ep.is_mnt == 1 && ep.is_heavy == 0);

    assert(tul_ise_build_endpoint("active-list", NULL, &ep) == 0);
    assert(ep.is_mnt == 1 && ep.is_heavy == 1);

    assert(tul_ise_build_endpoint("session-by-mac", "aa:bb:cc:11:22:33", &ep) == 0);
    assert(ep.is_mnt == 1 && ep.is_heavy == 0);
    assert(strstr(ep.path, "/admin/API/mnt/Session/MACAddress/") != NULL);

    assert(tul_ise_build_endpoint("session-by-ip", "10.20.30.40", &ep) == 0);
    assert(strcmp(ep.path, "/admin/API/mnt/Session/EndPointIPAddress/10.20.30.40") == 0);

    assert(tul_ise_build_endpoint("session-by-user", "netops.admin@corp.local", &ep) == 0);
    assert(strcmp(ep.path, "/admin/API/mnt/Session/UserName/netops.admin@corp.local") == 0);

    /* 2. Negative controls: injection / traversal / malformed identifiers rejected */
    assert(tul_ise_build_endpoint("session-by-mac", "not-a-mac", &ep) != 0);
    assert(tul_ise_build_endpoint("session-by-ip", "999.1.1.1", &ep) != 0);
    assert(tul_ise_build_endpoint("session-by-user", "../etc/passwd", &ep) != 0);
    assert(tul_ise_build_endpoint("session-by-user", "admin;id", &ep) != 0);
    assert(tul_ise_build_endpoint("delete-all", NULL, &ep) != 0);

    /* 3. MnT rate-gate & exponential backoff circuit breaker */
    tul_ise_gate_reset();
    setenv("ISE_MNT_GATE_MIN_INTERVAL_S", "5.0", 1);
    setenv("ISE_MNT_GATE_BACKOFF_BASE_S", "5.0", 1);
    setenv("ISE_MNT_GATE_BACKOFF_MAX_S", "60.0", 1);

    double retry = 0.0;
    assert(tul_ise_gate_check(1, 100.0, &retry) == 0);
    tul_ise_gate_record(1, 100.0, 200L, 0);
    /* Too soon after previous heavy read -> blocked */
    assert(tul_ise_gate_check(1, 102.0, &retry) != 0);
    assert(retry > 2.5 && retry < 3.5);
    /* Cheap per-identifier lookup is NOT gated */
    assert(tul_ise_gate_check(0, 102.0, &retry) == 0);
    /* After interval passes -> allowed */
    assert(tul_ise_gate_check(1, 106.0, &retry) == 0);

    /* 503 MnT distress triggers exponential backoff (5s -> 10s) */
    tul_ise_gate_record(1, 106.0, 503L, 0);
    assert(tul_ise_gate_check(1, 108.0, &retry) != 0);
    assert(retry > 2.5 && retry < 3.5);
    tul_ise_gate_record(1, 112.0, 504L, 0);
    assert(tul_ise_gate_check(1, 115.0, &retry) != 0);
    assert(retry > 6.5 && retry < 7.5);
    tul_ise_gate_reset();

    /* 4. Unconfigured or non-HTTPS ISE_IP returns honest error (no mocks) */
    unsetenv("ISE_IP");
    char out[512];
    long code = 0;
    assert(tul_ise_query("deployment-nodes", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "ISE_IP") != NULL);

    setenv("ISE_IP", "http://127.0.0.1", 1);
    assert(tul_ise_query("deployment-nodes", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "HTTPS") != NULL);

    /* 5. Per-user credential enforcement when ISE_REQUIRE_PER_USER_CREDENTIAL=true */
    setenv("ISE_IP", "127.0.0.1", 1);
    setenv("ISE_REQUIRE_PER_USER_CREDENTIAL", "true", 1);
    assert(tul_ise_query("active-count", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "X-ISE-Authorization") != NULL);
    unsetenv("ISE_IP");
    unsetenv("ISE_REQUIRE_PER_USER_CREDENTIAL");

    /* 6. Regression: ISE port injection & userinfo host rejection */
    setenv("ISE_IP", "user@127.0.0.1", 1);
    assert(tul_ise_query("deployment-nodes", NULL, NULL, out, sizeof(out), &code) != 0);
    setenv("ISE_IP", "127.0.0.1", 1);
    setenv("API_PORT", "443/evil", 1);
    assert(tul_ise_query("deployment-nodes", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "API_PORT") != NULL);
    unsetenv("ISE_IP");
    unsetenv("API_PORT");

    /* 7. Regression: RESTCONF strict host/port validation */
    setenv("TUL_CISCO_HOST", "http://127.0.0.1", 1);
    setenv("TUL_CISCO_USER", "u", 1);
    setenv("TUL_CISCO_PASS", "p", 1);
    assert(tul_cisco_query("hostname", NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "TUL_CISCO_HOST") != NULL);
    setenv("TUL_CISCO_HOST", "127.0.0.1", 1);
    setenv("TUL_CISCO_PORT", "443/bad", 1);
    assert(tul_cisco_query("hostname", NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "TUL_CISCO_PORT") != NULL);
    unsetenv("TUL_CISCO_HOST");
    unsetenv("TUL_CISCO_USER");
    unsetenv("TUL_CISCO_PASS");
    unsetenv("TUL_CISCO_PORT");

    printf("test_cisco_ise: OK\n");
    return 0;
}

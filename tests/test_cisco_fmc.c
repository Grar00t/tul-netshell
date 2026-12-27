#include "cisco_fmc.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const char *dom = "e276abec-e0f2-11e3-8169-6d9ed49b625f";
    char path[256];
    int needs_dom = 0;

    /* 1. UUID validator */
    assert(tul_fmc_valid_uuid(dom) == 1);
    assert(tul_fmc_valid_uuid("../etc/passwd") == 0);
    assert(tul_fmc_valid_uuid("e276abec-e0f2-11e3-8169-6d9ed49b625g") == 0);
    assert(tul_fmc_valid_uuid("") == 0);

    /* 2. All 7 allowlisted read-only FMC endpoints */
    assert(tul_fmc_build_endpoint("server-version", NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 0 && strcmp(path, "/api/fmc_platform/v1/info/serverversion") == 0);

    assert(tul_fmc_build_endpoint("domains", NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 0 && strcmp(path, "/api/fmc_platform/v1/info/domain") == 0);

    assert(tul_fmc_build_endpoint("devices", dom, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/devices/devicerecords") != NULL);

    assert(tul_fmc_build_endpoint("access-policies", dom, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/policy/accesspolicies") != NULL);

    assert(tul_fmc_build_endpoint("network-objects", dom, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/object/networks") != NULL);

    assert(tul_fmc_build_endpoint("intrusion-policies", dom, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/policy/intrusionpolicies") != NULL);

    assert(tul_fmc_build_endpoint("health-alerts", dom, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/health/alerts") != NULL);

    /* 3. Negative controls: write/deploy ops & invalid UUID rejected */
    assert(tul_fmc_build_endpoint("deploy", dom, &needs_dom, path, sizeof(path)) != 0);
    assert(tul_fmc_build_endpoint("delete-policy", dom, &needs_dom, path, sizeof(path)) != 0);
    assert(tul_fmc_build_endpoint("devices", "../../bad", &needs_dom, path, sizeof(path)) != 0);

    /* 4. Unconfigured FMC_HOST returns explicit error (no mocks) */
    unsetenv("FMC_HOST");
    char out[512];
    long code = 0;
    assert(tul_fmc_query("server-version", NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "FMC_HOST") != NULL);

    /* 5. Missing credentials returns explicit error */
    setenv("FMC_HOST", "127.0.0.1", 1);
    unsetenv("FMC_ACCESS_TOKEN");
    unsetenv("FMC_USER");
    unsetenv("FMC_PASS");
    assert(tul_fmc_query("devices", NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "credentials") != NULL);
    unsetenv("FMC_HOST");

    printf("test_cisco_fmc: OK\n");
    return 0;
}

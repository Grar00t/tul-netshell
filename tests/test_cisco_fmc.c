#include "cisco_fmc.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const char *dom = "e276abec-e0f2-11e3-8169-6d9ed49b625f";
    const char *pol = "0050568a-1a2b-0ed3-0000-004294967296";
    char path[320];
    int needs_dom = 0;

    /* 1. UUID & HTTPS-only host validation */
    assert(tul_fmc_valid_uuid(dom) == 1);
    assert(tul_fmc_valid_uuid(pol) == 1);
    assert(tul_fmc_valid_uuid("../etc/passwd") == 0);
    assert(tul_fmc_valid_uuid("e276abec-e0f2-11e3-8169-6d9ed49b625g") == 0);

    assert(tul_fmc_validate_host("fmc.corp.local") == 0);
    assert(tul_fmc_validate_host("10.10.20.5") == 0);
    assert(tul_fmc_validate_host("http://fmc.corp.local") != 0);
    assert(tul_fmc_validate_host("https://fmc.corp.local") != 0);
    assert(tul_fmc_validate_host("ftp://10.0.0.1") != 0);
    assert(tul_fmc_validate_host("10.0.0.1/evil") != 0);

    /* 2. All 8 allowlisted read-only FMC endpoints including access-rules */
    assert(tul_fmc_build_endpoint("server-version", NULL, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 0 && strcmp(path, "/api/fmc_platform/v1/info/serverversion") == 0);

    assert(tul_fmc_build_endpoint("domains", NULL, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 0 && strcmp(path, "/api/fmc_platform/v1/info/domain") == 0);

    assert(tul_fmc_build_endpoint("devices", dom, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/devices/devicerecords") != NULL);

    assert(tul_fmc_build_endpoint("access-policies", dom, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/policy/accesspolicies") != NULL);

    assert(tul_fmc_build_endpoint("access-rules", dom, pol, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/policy/accesspolicies/0050568a-1a2b-0ed3-0000-004294967296/accessrules") != NULL);

    assert(tul_fmc_build_endpoint("network-objects", dom, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/object/networks") != NULL);

    assert(tul_fmc_build_endpoint("intrusion-policies", dom, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/policy/intrusionpolicies") != NULL);

    assert(tul_fmc_build_endpoint("health-alerts", dom, NULL, &needs_dom, path, sizeof(path)) == 0);
    assert(needs_dom == 1 && strstr(path, "/health/alerts") != NULL);

    /* 3. Negative controls: access-rules missing/bad policy UUID, write ops, bad domain */
    assert(tul_fmc_build_endpoint("access-rules", dom, NULL, &needs_dom, path, sizeof(path)) != 0);
    assert(tul_fmc_build_endpoint("access-rules", dom, "../bad", &needs_dom, path, sizeof(path)) != 0);
    assert(tul_fmc_build_endpoint("deploy", dom, NULL, &needs_dom, path, sizeof(path)) != 0);
    assert(tul_fmc_build_endpoint("devices", "../../bad", NULL, &needs_dom, path, sizeof(path)) != 0);

    /* 4. Unconfigured FMC_HOST, non-HTTPS scheme rejection, and FMC_CA_BUNDLE handling */
    char out[512];
    long code = 0;
    unsetenv("FMC_HOST");
    assert(tul_fmc_query("server-version", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "FMC_HOST") != NULL);

    setenv("FMC_HOST", "http://127.0.0.1", 1);
    assert(tul_fmc_query("server-version", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "non-HTTPS") != NULL);

    setenv("FMC_HOST", "127.0.0.1", 1);
    setenv("FMC_CA_BUNDLE", "/nonexistent/ca.pem", 1);
    unsetenv("FMC_ACCESS_TOKEN");
    unsetenv("FMC_USER");
    unsetenv("FMC_PASS");
    assert(tul_fmc_query("devices", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "credentials") != NULL);
    unsetenv("FMC_HOST");
    unsetenv("FMC_CA_BUNDLE");

    /* 5. Regression: FMC port injection & oversized token fail-closed */
    setenv("FMC_HOST", "127.0.0.1", 1);
    setenv("FMC_PORT", "443/evil", 1);
    assert(tul_fmc_query("server-version", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "FMC_PORT") != NULL);
    unsetenv("FMC_PORT");

    char big_fmc_tok[300];
    memset(big_fmc_tok, 'T', sizeof(big_fmc_tok) - 1U);
    big_fmc_tok[sizeof(big_fmc_tok) - 1U] = '\0';
    setenv("FMC_ACCESS_TOKEN", big_fmc_tok, 1);
    assert(tul_fmc_query("server-version", NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "FMC_ACCESS_TOKEN") != NULL);
    unsetenv("FMC_ACCESS_TOKEN");
    unsetenv("FMC_HOST");

    printf("test_cisco_fmc: OK\n");
    return 0;
}

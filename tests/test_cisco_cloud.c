#include "cisco_cloud.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char path[256];
    char url[512];
    char tok[256];
    char out[512];
    long code = 0;

    unsetenv("MERAKI_BASE_URL");
    unsetenv("DNAC_HOST");
    unsetenv("MERAKI_API_KEY");

    /* 1. Validators (strict HTTPS, plain host, safe IDs) */
    assert(tul_cloud_validate_host("sandboxdnac.cisco.com") == 0);
    assert(tul_cloud_validate_host("10.10.20.85") == 0);
    assert(tul_cloud_validate_host("http://sandboxdnac.cisco.com") != 0);
    assert(tul_cloud_validate_host("10.10.20.85/evil") != 0);

    assert(tul_cloud_valid_https_url("https://api.meraki.com") == 1);
    assert(tul_cloud_valid_https_url("http://api.meraki.com") == 0);

    assert(tul_cloud_valid_id("L_646829496481092420") == 1);
    assert(tul_cloud_valid_id("123456") == 1);
    assert(tul_cloud_valid_id("../admin") == 0);
    assert(tul_cloud_valid_id("org/123") == 0);

    /* 2. DNAC endpoints & token extraction */
    assert(tul_dnac_build_endpoint("dnac-devices", path, sizeof(path)) == 0);
    assert(strcmp(path, "/dna/intent/api/v1/network-device") == 0);
    assert(tul_dnac_build_endpoint("dnac-health", path, sizeof(path)) == 0);
    assert(strcmp(path, "/dna/intent/api/v1/network-health") == 0);
    assert(tul_dnac_build_endpoint("dnac-site-health", path, sizeof(path)) == 0);
    assert(tul_dnac_build_endpoint("dnac-client-health", path, sizeof(path)) == 0);
    assert(tul_dnac_build_endpoint("dnac-issues", path, sizeof(path)) == 0);
    assert(tul_dnac_build_endpoint("dnac-reboot", path, sizeof(path)) != 0);

    assert(tul_dnac_extract_token("{\"Token\":\"eyJhbGciOiJSUzI1NiJ9.test\"}", tok, sizeof(tok)) == 0);
    assert(strcmp(tok, "eyJhbGciOiJSUzI1NiJ9.test") == 0);
    assert(tul_dnac_extract_token("{\"error\":\"unauthorized\"}", tok, sizeof(tok)) != 0);

    /* 3. Meraki URL builder positive & negative controls */
    assert(tul_meraki_build_url("meraki-orgs", NULL, url, sizeof(url)) == 0);
    assert(strcmp(url, "https://api.meraki.com/api/v1/organizations") == 0);

    assert(tul_meraki_build_url("meraki-networks", "549236", url, sizeof(url)) == 0);
    assert(strcmp(url, "https://api.meraki.com/api/v1/organizations/549236/networks") == 0);

    assert(tul_meraki_build_url("meraki-org-devices", "549236", url, sizeof(url)) == 0);
    assert(tul_meraki_build_url("meraki-org-statuses", "549236", url, sizeof(url)) == 0);
    assert(tul_meraki_build_url("meraki-net-devices", "L_646829496481092420", url, sizeof(url)) == 0);
    assert(tul_meraki_build_url("meraki-net-clients", "L_646829496481092420", url, sizeof(url)) == 0);

    assert(tul_meraki_build_url("meraki-networks", NULL, url, sizeof(url)) != 0);
    assert(tul_meraki_build_url("meraki-networks", "../etc", url, sizeof(url)) != 0);
    assert(tul_meraki_build_url("meraki-delete-org", "549236", url, sizeof(url)) != 0);

    setenv("MERAKI_BASE_URL", "http://api.meraki.com", 1);
    assert(tul_meraki_build_url("meraki-orgs", NULL, url, sizeof(url)) != 0);
    unsetenv("MERAKI_BASE_URL");

    /* 4. Unconfigured & non-HTTPS fail-closed checks (zero mocks) */
    assert(tul_cloud_query("dnac-devices", NULL, NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "DNAC_HOST") != NULL);

    setenv("DNAC_HOST", "http://127.0.0.1", 1);
    assert(tul_cloud_query("dnac-devices", NULL, NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "HTTPS") != NULL);
    unsetenv("DNAC_HOST");

    assert(tul_cloud_query("meraki-orgs", NULL, NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "MERAKI_API_KEY") != NULL);

    assert(tul_cloud_query("unknown-op", NULL, NULL, NULL, out, sizeof(out), &code) != 0);

    /* 5. Regression: DNAC port injection & truncated token buffer wipe */
    setenv("DNAC_HOST", "127.0.0.1", 1);
    setenv("DNAC_PORT", "443/evil", 1);
    assert(tul_cloud_query("dnac-devices", NULL, NULL, NULL, out, sizeof(out), &code) != 0);
    assert(strstr(out, "DNAC_PORT") != NULL);
    unsetenv("DNAC_PORT");
    unsetenv("DNAC_HOST");

    char small_dtok[16];
    memset(small_dtok, 'Y', sizeof(small_dtok));
    assert(tul_dnac_extract_token("{\"Token\":\"0123456789abcdef0123456789\"}",
                                  small_dtok, sizeof(small_dtok)) != 0);
    for (size_t i = 0U; i < sizeof(small_dtok); ++i) {
        assert(small_dtok[i] == 0);
    }

    printf("test_cisco_cloud: OK\n");
    return 0;
}

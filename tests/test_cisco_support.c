#include "cisco_support.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char url[512];
    char tok[256];
    char out[512];
    long code = 0;

    unsetenv("CISCO_API_BASE_URL");
    unsetenv("CISCO_API_TOKEN_URL");

    /* 1. HTTPS-only validation */
    assert(tul_support_valid_https_url("https://apix.cisco.com") == 1);
    assert(tul_support_valid_https_url("http://apix.cisco.com") == 0);
    assert(tul_support_valid_https_url("file:///etc/passwd") == 0);
    assert(tul_support_valid_https_url("https://apix.cisco.com;id") == 0);

    /* 2. All 7 Support API read-only URL builders (PSIRT, EoX, Bug Search) */
    assert(tul_support_build_url("psirt-iosxe", "17.9.4a", url, sizeof(url)) == 0);
    assert(strcmp(url, "https://apix.cisco.com/security/advisories/v2/OSType/iosxe?version=17.9.4a") == 0);

    assert(tul_support_build_url("psirt-nxos", "10.3.2", url, sizeof(url)) == 0);
    assert(strstr(url, "/OSType/nxos?version=10.3.2") != NULL);

    assert(tul_support_build_url("psirt-cve", "CVE-2023-20198", url, sizeof(url)) == 0);
    assert(strcmp(url, "https://apix.cisco.com/security/advisories/v2/cve/CVE-2023-20198") == 0);

    assert(tul_support_build_url("eox-pid", "C9300-48P", url, sizeof(url)) == 0);
    assert(strstr(url, "/EOXByProductID/1/C9300-48P") != NULL);

    assert(tul_support_build_url("eox-sn", "FCW2140L0AB", url, sizeof(url)) == 0);
    assert(strstr(url, "/EOXBySerialNumber/1/FCW2140L0AB") != NULL);

    assert(tul_support_build_url("bug-id", "CSCwe12345", url, sizeof(url)) == 0);
    assert(strcmp(url, "https://apix.cisco.com/bug/v2.0/bugs/bug_ids/CSCwe12345") == 0);

    assert(tul_support_build_url("bug-iosxe", "17.9.4a", url, sizeof(url)) == 0);
    assert(strstr(url, "/affected_releases/17.9.4a") != NULL);

    /* 3. Negative controls: malformed CVE/BugID, traversal, non-HTTPS base URL */
    assert(tul_support_build_url("psirt-cve", "CVE-99-1", url, sizeof(url)) != 0);
    assert(tul_support_build_url("bug-id", "BAD12345", url, sizeof(url)) != 0);
    assert(tul_support_build_url("eox-pid", "../etc/passwd", url, sizeof(url)) != 0);
    assert(tul_support_build_url("delete-bug", "CSCwe12345", url, sizeof(url)) != 0);

    setenv("CISCO_API_BASE_URL", "http://insecure.example.com", 1);
    assert(tul_support_build_url("psirt-cve", "CVE-2023-20198", url, sizeof(url)) != 0);
    unsetenv("CISCO_API_BASE_URL");

    /* 4. OAuth2 access_token extraction */
    assert(tul_support_extract_token("{\"token_type\":\"Bearer\",\"access_token\":\"abc.def.123\"}", tok, sizeof(tok)) == 0);
    assert(strcmp(tok, "abc.def.123") == 0);
    assert(tul_support_extract_token("{\"error\":\"invalid_client\"}", tok, sizeof(tok)) != 0);

    /* 5. Unconfigured credentials & non-HTTPS token URL fail closed (no mocks) */
    unsetenv("CISCO_API_CLIENT_ID");
    unsetenv("CISCO_API_CLIENT_SECRET");
    assert(tul_support_query("psirt-cve", "CVE-2023-20198", out, sizeof(out), &code) != 0);
    assert(strstr(out, "CISCO_API_CLIENT_ID") != NULL);

    setenv("CISCO_API_TOKEN_URL", "http://id.cisco.com/token", 1);
    assert(tul_support_query("psirt-cve", "CVE-2023-20198", out, sizeof(out), &code) != 0);
    assert(strstr(out, "https://") != NULL);
    unsetenv("CISCO_API_TOKEN_URL");

    /* 6. Regression: truncated access_token fails closed and wipes buffer */
    char small_tok[16];
    memset(small_tok, 'X', sizeof(small_tok));
    assert(tul_support_extract_token("{\"access_token\":\"0123456789abcdef0123456789\"}",
                                     small_tok, sizeof(small_tok)) != 0);
    for (size_t i = 0U; i < sizeof(small_tok); ++i) {
        assert(small_tok[i] == 0);
    }

    printf("test_cisco_support: OK\n");
    return 0;
}

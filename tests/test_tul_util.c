#include "tul_util.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    tul_cidr_info_t ci;
    assert(tul_calc_cidr("192.168.0.139/24", &ci) == 0);
    assert(strcmp(ci.network, "192.168.0.0") == 0);
    assert(strcmp(ci.netmask, "255.255.255.0") == 0);
    assert(strcmp(ci.wildcard, "0.0.0.255") == 0);
    assert(ci.usable_hosts == 254);
    assert(strcmp(ci.scope, "RFC1918_PRIVATE") == 0);

    char mac[32];
    assert(tul_validate_mac("AA-BB-CC-DD-EE-FF", mac, sizeof(mac)) == 0);
    assert(strcmp(mac, "aa:bb:cc:dd:ee:ff") == 0);
    assert(tul_validate_mac("invalid", mac, sizeof(mac)) != 0);

    tul_ja4_info_t ja4;
    assert(tul_decode_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1", &ja4) == 0);
    assert(ja4.valid == 1);
    assert(strcmp(ja4.version, "TLS 1.3") == 0);
    assert(strcmp(ja4.alpn, "h2") == 0);

    char sha[65];
    tul_sha256_hex((const uint8_t *)"abc", 3, sha);
    assert(strcmp(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    assert(tul_ct_streq("secret123", "secret123") == 1);
    assert(tul_ct_streq("secret123", "secret124") == 0);
    assert(tul_has_shell_metachar("summary; id") == 1);
    assert(tul_has_shell_metachar("192.168.1.1") == 0);

    const char *spec = "permit:tcp:0.0.0.0/0:10.0.0.0/8:443;deny:tcp:192.168.1.0/24:10.0.0.5/32:443";
    tul_acl_rule_t rules[TUL_MAX_ACL_RULES];
    int rcount = 0;
    assert(tul_parse_acl_rules(spec, rules, TUL_MAX_ACL_RULES, &rcount) == 0);
    assert(rcount == 2);

    tul_acl_audit_t aud;
    assert(tul_acl_audit_and_simulate(rules, rcount, "192.168.1.10", "10.0.0.5", "tcp", 443, &aud) == 0);
    assert(aud.verdict_permit == 1);
    assert(aud.matched_index == 0);
    assert(aud.broad_permit_count == 1);
    assert(aud.shadowed_count == 1);
    assert(aud.shadowed_indices[0] == 1);

    printf("test_tul_util: OK\n");
    return 0;
}


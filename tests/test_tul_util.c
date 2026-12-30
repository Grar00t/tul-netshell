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
    assert(aud.shadowed_by[0] == 0);

    /* Multi-rule ACL edge cases: multiple broad permits (src 0/0 + dst 0/0),
     * multiple shadowed rules (any shadows tcp/udp, range shadows exact port),
     * and implicit deny fallback. */
    const char *multi_spec =
        "permit:any:0.0.0.0/0:10.0.0.0/8:any;"
        "deny:tcp:10.1.2.0/24:10.0.0.5/32:443;"
        "allow:udp:192.168.0.0/16:0.0.0.0/0:1000-2000;"
        "drop:udp:192.168.1.0/24:8.8.8.8/32:1500";
    assert(tul_parse_acl_rules_ex(multi_spec, rules, TUL_MAX_ACL_RULES, &rcount, NULL, 0U) == 0);
    assert(rcount == 4);

    assert(tul_acl_audit_and_simulate(rules, rcount, "192.168.1.50", "8.8.8.8", "udp", 1500, &aud) == 0);
    assert(aud.verdict_permit == 1);
    assert(aud.matched_index == 2);
    assert(aud.broad_permit_count == 2);
    assert(aud.broad_indices[0] == 0 && aud.broad_indices[1] == 2);
    assert(aud.shadowed_count == 2);
    assert(aud.shadowed_indices[0] == 1 && aud.shadowed_by[0] == 0);
    assert(aud.shadowed_indices[1] == 3 && aud.shadowed_by[1] == 2);

    /* Implicit deny when no rule matches */
    assert(tul_acl_audit_and_simulate(rules, rcount, "172.16.0.1", "1.1.1.1", "tcp", 22, &aud) == 0);
    assert(aud.verdict_permit == 0);
    assert(aud.matched_index == -1);
    assert(strcmp(aud.verdict_reason, "implicit_deny") == 0);

    /* Structured JSON error diagnostics on malformed ACL rules */
    char err_json[512];
    assert(tul_parse_acl_rules_ex("permit:tcp:0.0.0.0/0:10.0.0.0/8", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"error\":\"acl_validation_failed\"") != NULL);
    assert(strstr(err_json, "\"code\":\"bad_field_count\"") != NULL);
    assert(strstr(err_json, "\"rule_index\":0") != NULL);

    /* Extra colon field must be rejected, never silently ignored */
    assert(tul_parse_acl_rules_ex("permit:tcp:0.0.0.0/0:10.0.0.0/8:443:extra", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"bad_field_count\"") != NULL);

    /* Empty colon field (::) must not be collapsed */
    assert(tul_parse_acl_rules_ex("permit::0.0.0.0/0:10.0.0.0/8:443", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_protocol\"") != NULL);

    /* Malformed second rule reports rule_index=1 */
    assert(tul_parse_acl_rules_ex("permit:tcp:10.0.0.0/8:10.0.0.1/32:443;reject:tcp:10.0.0.0/8:10.0.0.2/32:80",
                                  rules, TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_action\"") != NULL);
    assert(strstr(err_json, "\"rule_index\":1") != NULL);

    /* Invalid port range syntax (non-numeric / inverted / trailing garbage) */
    assert(tul_parse_acl_rules_ex("permit:tcp:10.0.0.0/8:10.0.0.1/32:80-abc", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_port_range\"") != NULL);

    assert(tul_parse_acl_rules_ex("permit:tcp:10.0.0.0/8:10.0.0.1/32:443-80", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_port_range\"") != NULL);

    assert(tul_parse_acl_rules_ex("permit:tcp:999.0.0.0/8:10.0.0.1/32:443", rules,
                                  TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_src_cidr\"") != NULL);

    assert(tul_parse_acl_rules_ex("", rules, TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"empty_ruleset\"") != NULL);

    /* Oversized ACL spec diagnostic */
    char huge_spec[4200];
    memset(huge_spec, 'a', sizeof(huge_spec) - 1U);
    huge_spec[sizeof(huge_spec) - 1U] = '\0';
    assert(tul_parse_acl_rules_ex(huge_spec, rules, TUL_MAX_ACL_RULES, &rcount, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"spec_too_large\"") != NULL);

    /* 5-tuple invalid protocol/IP/port diagnostics */
    assert(tul_parse_acl_rules(spec, rules, TUL_MAX_ACL_RULES, &rcount) == 0);
    assert(tul_acl_audit_and_simulate_ex(rules, rcount, "192.168.1.10", "10.0.0.5", "gre", 443,
                                         &aud, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_protocol\"") != NULL);
    assert(tul_acl_audit_and_simulate_ex(rules, rcount, "bad-ip", "10.0.0.5", "tcp", 443,
                                         &aud, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_src_ip\"") != NULL);
    assert(tul_acl_audit_and_simulate_ex(rules, rcount, "192.168.1.10", "10.0.0.5", "tcp", 70000,
                                         &aud, err_json, sizeof(err_json)) != 0);
    assert(strstr(err_json, "\"code\":\"invalid_dst_port\"") != NULL);

    /* Regression: JA4 injection rejection, base64 overflow guard, json_escape boundary, wipe & append */
    assert(tul_decode_ja4("t13d1516\"2_8daaf6152771_e5627efa2ab1", &ja4) != 0);
    assert(tul_decode_ja4("x13d1516h2_8daaf6152771_e5627efa2ab1", &ja4) != 0);
    assert(tul_decode_ja4("t13d1516h2_zzzzzzzzzzzz_e5627efa2ab1", &ja4) != 0);

    char b64_buf[16];
    assert(tul_base64_encode((const uint8_t *)"a", (size_t)-1, b64_buf, sizeof(b64_buf)) != 0);

    char esc2[2];
    tul_json_escape("A", esc2, sizeof(esc2));
    assert(strcmp(esc2, "A") == 0);
    char esc3[3];
    tul_json_escape("\"", esc3, sizeof(esc3));
    assert(strcmp(esc3, "\\\"") == 0);

    char secret_buf[16] = "topsecret123456";
    tul_secure_wipe(secret_buf, sizeof(secret_buf));
    for (size_t i = 0U; i < sizeof(secret_buf); ++i) {
        assert(secret_buf[i] == 0);
    }

    char app_buf[10];
    size_t app_pos = 0U;
    assert(tul_append_fmt(app_buf, sizeof(app_buf), &app_pos, "hello") == 0);
    assert(tul_append_fmt(app_buf, sizeof(app_buf), &app_pos, "world12345") != 0);
    assert(app_pos == sizeof(app_buf) - 1U && app_buf[app_pos] == '\0');

    printf("test_tul_util: OK\n");
    return 0;
}


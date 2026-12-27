#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "tul_util.h"

int main(void)
{
    uint32_t ip = 0U;
    assert(tul_parse_ipv4("192.168.0.1", &ip) && ip == 0xC0A80001U);
    assert(tul_ipv4_is_private(ip));
    assert(!tul_ipv4_is_public_wan_candidate(ip));

    assert(tul_parse_ipv4("100.64.10.5", &ip) && tul_ipv4_is_cgnat(ip));
    assert(!tul_ipv4_is_public_wan_candidate(ip));

    /* Known DNS resolvers must NOT be treated as WAN candidates. */
    assert(tul_parse_ipv4("1.1.1.1", &ip) && tul_ipv4_is_known_dns(ip));
    assert(!tul_ipv4_is_public_wan_candidate(ip));
    assert(tul_parse_ipv4("8.8.8.8", &ip) && !tul_ipv4_is_public_wan_candidate(ip));

    /* Real public IPv4 accepted. */
    assert(tul_parse_ipv4("82.167.43.15", &ip) && tul_ipv4_is_public_wan_candidate(ip));

    /* Negative controls: malformed IPv4. */
    assert(!tul_validate_ipv4("01.2.3.4"));
    assert(!tul_validate_ipv4("256.0.0.1"));
    assert(!tul_validate_ipv4("1.2.3"));
    assert(!tul_validate_ipv4("1.2.3.4.5"));
    assert(!tul_validate_ipv4(""));

    /* CIDR / Cisco wildcard calculation */
    tul_cidr_info_t c;
    assert(tul_parse_cidr("192.168.0.139/24", &c));
    char net[16], mask[16], wc[16], bcast[16];
    tul_format_ipv4(c.network, net);
    tul_format_ipv4(c.mask, mask);
    tul_format_ipv4(c.wildcard, wc);
    tul_format_ipv4(c.broadcast, bcast);
    assert(strcmp(net, "192.168.0.0") == 0);
    assert(strcmp(mask, "255.255.255.0") == 0);
    assert(strcmp(wc, "0.0.0.255") == 0);
    assert(strcmp(bcast, "192.168.0.255") == 0);
    assert(c.usable_hosts == 254ULL);
    assert(!tul_parse_cidr("192.168.0.1/33", &c));
    assert(!tul_parse_cidr("192.168.0.1/-1", &c));

    /* MAC validation (IEEE & Cisco dot notation) */
    assert(tul_validate_mac("aa:bb:cc:dd:ee:ff"));
    assert(tul_validate_mac("AA-BB-CC-DD-EE-FF"));
    assert(tul_validate_mac("aabb.ccdd.eeff"));
    assert(!tul_validate_mac("aa:bb:cc:dd:ee:zz"));
    assert(!tul_validate_mac("aabb.ccdd"));

    /* JA4 fingerprint parsing */
    tul_ja4_info_t j;
    assert(tul_parse_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1", &j));
    assert(j.proto == 't' && strcmp(j.tls_ver, "TLS 1.3") == 0);
    assert(j.sni_mode == 'd' && j.cipher_count == 15 && j.ext_count == 16);
    assert(strcmp(j.alpn, "h2") == 0);
    assert(!tul_parse_ja4("x13d1516h2_8daaf6152771_e5627efa2ab1", &j));
    assert(!tul_parse_ja4("t13d1516h2_UPPERHEX1234_e5627efa2ab1", &j));

    /* SHA-256 NIST test vector ("abc") */
    char hex[65];
    tul_sha256_hex((const uint8_t *)"abc", 3U, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Base64 */
    char b64[32];
    tul_base64_encode((const uint8_t *)"tul", 3U, b64, sizeof(b64));
    assert(strcmp(b64, "dHVs") == 0);

    /* RTBH & FlowSpec template generators + negative injection controls */
    char cfg[1024];
    assert(tul_gen_rtbh_ios("203.0.113.0/24", "65535:666", cfg, sizeof(cfg)) == 0);
    assert(strstr(cfg, "ip route 203.0.113.0 255.255.255.0 Null0 tag 666") != NULL);
    assert(tul_gen_rtbh_ios("203.0.113.0/24", "65535:666;reload", cfg, sizeof(cfg)) != 0);

    assert(tul_gen_flowspec_ios("203.0.113.0/24", "udp", 53, cfg, sizeof(cfg)) == 0);
    assert(strstr(cfg, "match protocol udp") != NULL);
    assert(strstr(cfg, "match destination-port 53") != NULL);
    assert(tul_gen_flowspec_ios("203.0.113.0/24", "icmp;drop", 53, cfg, sizeof(cfg)) != 0);

    puts("TEST_TUL_UTIL=PASS");
    return 0;
}

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "cisco_restconf.h"
#include "net_probe.h"

int main(void)
{
    /* MiniUPnPd XML parser test (non-standard /uexma/ctl/IPConn controlURL) */
    const char *xml =
        "<?xml version=\"1.0\"?><root><device><deviceList><device><serviceList>"
        "<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>"
        "<controlURL>/uexma/ctl/CmnIfCfg</controlURL></service>"
        "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/uexma/ctl/IPConn</controlURL></service>"
        "</serviceList></device></deviceList></device></root>";
    tul_upnp_service_t svcs[4];
    size_t n = tul_parse_upnp_xml(xml, "http://192.168.0.1:1900/uexma/rootDesc.xml", svcs, 4U);
    assert(n == 1U);
    assert(strcmp(svcs[0].host, "192.168.0.1") == 0);
    assert(svcs[0].port == 1900);
    assert(strcmp(svcs[0].control_url, "http://192.168.0.1:1900/uexma/ctl/IPConn") == 0);
    assert(strcmp(svcs[0].service_urn, "urn:schemas-upnp-org:service:WANIPConnection:1") == 0);

    /* Negative controls: malformed XML / bad URL / non-WAN service */
    assert(tul_parse_upnp_xml("<service><broken", "http://192.168.0.1:1900/x.xml", svcs, 4U) == 0U);
    assert(tul_parse_upnp_xml(xml, "file:///etc/passwd", svcs, 4U) == 0U);
    assert(tul_parse_upnp_xml("", "http://192.168.0.1:1900/x.xml", svcs, 4U) == 0U);

    /* Cisco RESTCONF read-only allowlist & RFC 8040 multi-key static route path */
    assert(tul_cisco_resource_path("interfaces") != NULL);
    assert(tul_cisco_resource_path("interfaces-oper") != NULL);
    assert(tul_cisco_resource_path("routes") != NULL);
    assert(tul_cisco_resource_path("static-routes") != NULL);
    assert(tul_cisco_resource_path("hostname") != NULL);
    assert(tul_cisco_resource_path("reload") == NULL);
    assert(tul_cisco_resource_path("../operations/cisco-ia:save-config") == NULL);

    char rpath[256];
    assert(tul_cisco_static_route_path("203.0.113.5/24", NULL, rpath, sizeof(rpath)) == 0);
    assert(strcmp(rpath, "/restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list=203.0.113.0,255.255.255.0") == 0);
    assert(tul_cisco_static_route_path("192.0.2.1", "255.255.255.255", rpath, sizeof(rpath)) == 0);
    assert(strcmp(rpath, "/restconf/data/Cisco-IOS-XE-native:native/ip/route/ip-route-interface-forwarding-list=192.0.2.1,255.255.255.255") == 0);
    assert(tul_cisco_static_route_path("203.0.113.0/99", NULL, rpath, sizeof(rpath)) != 0);
    assert(tul_cisco_static_route_path("203.0.113.0;reload", "255.255.255.0", rpath, sizeof(rpath)) != 0);

    char buf[256];
    assert(tul_cisco_restconf_get("http://192.168.0.1/restconf/data/x", buf, sizeof(buf)) != 0);
    assert(tul_cisco_restconf_get("https://192.168.0.1/restconf/operations/reload", buf, sizeof(buf)) != 0);
    assert(tul_cisco_restconf_get("https://192.168.0.1/restconf/data/../operations/x", buf, sizeof(buf)) != 0);

    puts("TEST_NET_PROBE=PASS");
    return 0;
}

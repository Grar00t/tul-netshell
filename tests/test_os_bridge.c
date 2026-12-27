#include "os_bridge.h"

#include <assert.h>
#include <stdio.h>

int main(void)
{
    tul_iface_t ifs[TUL_MAX_IFACES];
    int n = 0;
    assert(tul_get_ifaces(ifs, TUL_MAX_IFACES, &n) == 0);
    assert(n >= 1);

    tul_route_t rt[TUL_MAX_ROUTES];
    int rn = 0;
    assert(tul_get_routes(rt, TUL_MAX_ROUTES, &rn) == 0);

    tul_route_hop_t hop;
    assert(tul_route_lookup_v4("127.0.0.1", &hop) == 0);
    assert(hop.found == 1);

    assert(tul_route_lookup_v4("not-an-ip", &hop) != 0);

    printf("test_os_bridge: OK\n");
    return 0;
}


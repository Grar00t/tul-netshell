#include "mcp_server.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    char resp[16384];
    unsetenv("TUL_MCP_TOKEN");

    assert(tul_mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
                               resp, sizeof(resp)) == 0);
    assert(strstr(resp, "2025-11-25") != NULL);

    assert(tul_mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}",
                               resp, sizeof(resp)) == 0);
    assert(strstr(resp, "tul_port_scan") != NULL);
    assert(strstr(resp, "tul_path_diagnose") != NULL);
    assert(strstr(resp, "tul_acl_audit") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_acl_audit\","
        "\"arguments\":{\"src_ip\":\"192.168.1.5\",\"dst_ip\":\"10.0.0.8\",\"proto\":\"tcp\","
        "\"dst_port\":443,\"rules\":\"permit:tcp:0.0.0.0/0:10.0.0.0/8:443\"}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":false") != NULL);

    setenv("TUL_MCP_TOKEN", "topsecret", 1);
    assert(tul_mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}",
                               resp, sizeof(resp)) == 0);
    assert(strstr(resp, "Unauthorized") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\",\"params\":{\"auth_token\":\"topsecret\"}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "tul_interfaces") != NULL);
    unsetenv("TUL_MCP_TOKEN");

    printf("test_mcp_server: OK\n");
    return 0;
}

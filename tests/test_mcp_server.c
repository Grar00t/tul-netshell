#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcp_server.h"

int main(void)
{
    char resp[32768];
    unsetenv("TUL_MCP_TOKEN");

    /* 1. initialize */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"protocolVersion\":\"2025-11-25\"") != NULL);
    assert(strstr(resp, "\"name\":\"tul-netshell\"") != NULL);

    /* 2. notification -> no response */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
        resp, sizeof(resp)) == 0);

    /* 3. tools/list */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"tul_interfaces\"") != NULL);
    assert(strstr(resp, "\"tul_nat_probe\"") != NULL);
    assert(strstr(resp, "\"tul_cisco_restconf\"") != NULL);
    assert(strstr(resp, "\"tul_net_calc\"") != NULL);

    /* 4. tools/call: tul_net_calc (cidr + rtbh + flowspec + ja4) */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"tul_net_calc\",\"arguments\":{\"op\":\"cidr\",\"value\":\"192.168.0.139/24\"}}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"isError\":false") != NULL);
    assert(strstr(resp, "0.0.0.255") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"tul_net_calc\",\"arguments\":{\"op\":\"flowspec\",\"value\":\"203.0.113.0/24\",\"proto\":\"udp\",\"port\":53}}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"isError\":false") != NULL);
    assert(strstr(resp, "TUL-FS-POLICY") != NULL);

    /* 5. tools/call: live tul_routes */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"tul_routes\",\"arguments\":{}}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"isError\":false") != NULL);

    /* 6. Negative controls: malformed JSON, unknown method, unknown tool */
    assert(tul_mcp_handle_line("not json", resp, sizeof(resp)) == 1);
    assert(strstr(resp, "-32700") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"evil/exec\",\"params\":{}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "-32601") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"shell_exec\"}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "-32601") != NULL);

    /* 7. Local-client auth gate (TUL_MCP_TOKEN) */
    assert(setenv("TUL_MCP_TOKEN", "local-secret-niyah-token-99", 1) == 0);
    /* Missing token -> rejected (-32001) */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/list\",\"params\":{}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "-32001") != NULL);
    /* Wrong token -> rejected (-32001) */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\",\"params\":{\"auth_token\":\"wrong\"}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "-32001") != NULL);
    /* Valid token -> accepted */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\",\"params\":{\"auth_token\":\"local-secret-niyah-token-99\"}}",
        resp, sizeof(resp)) == 1);
    assert(strstr(resp, "\"tul_routes\"") != NULL);
    unsetenv("TUL_MCP_TOKEN");

    puts("TEST_MCP_SERVER=PASS");
    return 0;
}

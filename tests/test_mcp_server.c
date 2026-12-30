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
    assert(strstr(resp, "tul_dns_lookup") != NULL);
    unsetenv("TUL_MCP_TOKEN");

    /* Streamable HTTP MCP transport unit + negative tests */
    char http_resp[24576];
    const char *req_health = "GET / HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n";
    assert(tul_mcp_handle_http(req_health, strlen(req_health), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(http_resp, "streamable-http") != NULL);

    const char *req_opt = "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n";
    assert(tul_mcp_handle_http(req_opt, strlen(req_opt), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 204 No Content") != NULL);
    assert(strstr(http_resp, "Access-Control-Allow-Methods:") != NULL);

    const char *req_get_mcp = "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n";
    assert(tul_mcp_handle_http(req_get_mcp, strlen(req_get_mcp), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 406 Not Acceptable") != NULL);

    const char *req_del = "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n";
    assert(tul_mcp_handle_http(req_del, strlen(req_del), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 204 No Content") != NULL);

    const char *init_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}";
    char req_post[1024];
    snprintf(req_post, sizeof(req_post),
             "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Type: application/json\r\n"
             "Content-Length: %zu\r\n\r\n%s",
             strlen(init_body), init_body);
    assert(tul_mcp_handle_http(req_post, strlen(req_post), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(http_resp, "Mcp-Session-Id:") != NULL);
    assert(strstr(http_resp, "2025-11-25") != NULL);

    const char *notif_body = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    snprintf(req_post, sizeof(req_post),
             "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(notif_body), notif_body);
    assert(tul_mcp_handle_http(req_post, strlen(req_post), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 202 Accepted") != NULL);

    /* HTTP Bearer auth gate: missing/wrong -> 401, valid -> 200 */
    setenv("TUL_MCP_TOKEN", "httpsecret42", 1);
    const char *list_body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}";
    snprintf(req_post, sizeof(req_post),
             "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(list_body), list_body);
    assert(tul_mcp_handle_http(req_post, strlen(req_post), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 401 Unauthorized") != NULL);

    snprintf(req_post, sizeof(req_post),
             "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer httpsecret42\r\n"
             "Content-Length: %zu\r\n\r\n%s",
             strlen(list_body), list_body);
    assert(tul_mcp_handle_http(req_post, strlen(req_post), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(http_resp, "tul_dns_lookup") != NULL);
    assert(strstr(http_resp, "tul_tls_inspect") != NULL);
    assert(strstr(http_resp, "tul_cisco_ise") != NULL);
    assert(strstr(http_resp, "tul_audit") != NULL);
    assert(strstr(http_resp, "tul_netconf") != NULL);
    assert(strstr(http_resp, "tul_cisco_cli_show") != NULL);
    assert(strstr(http_resp, "tul_cisco_fmc") != NULL);
    assert(strstr(http_resp, "tul_cisco_support") != NULL);
    assert(strstr(http_resp, "tul_cisco_cloud") != NULL);
    unsetenv("TUL_MCP_TOKEN");

    /* Trailing-slash /mcp/ compatibility (matches Cisco ISE & standard MCP client configs) */
    snprintf(req_post, sizeof(req_post),
             "POST /mcp/ HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: %zu\r\n\r\n%s",
             strlen(init_body), init_body);
    assert(tul_mcp_handle_http(req_post, strlen(req_post), http_resp, sizeof(http_resp)) > 0);
    assert(strstr(http_resp, "HTTP/1.1 200 OK") != NULL);

    /* Unconfigured tul_cisco_ise returns honest error (no mocks) */
    unsetenv("ISE_IP");
    const char *ise_body = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_cisco_ise\",\"arguments\":{\"op\":\"deployment-nodes\"}}}";
    assert(tul_mcp_handle_line(ise_body, resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "ISE_IP") != NULL);

    /* Hardened tul_acl_audit: multi-rule shadowed & broad permits + structured JSON error cases */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_acl_audit\","
        "\"arguments\":{\"src_ip\":\"192.168.1.5\",\"dst_ip\":\"10.0.0.8\",\"proto\":\"tcp\","
        "\"dst_port\":443,\"rules\":\"permit:any:0.0.0.0/0:10.0.0.0/8:any;"
        "deny:tcp:192.168.1.0/24:10.0.0.8/32:443;"
        "permit:udp:172.16.0.0/12:0.0.0.0/0:53;"
        "deny:udp:172.16.1.0/24:8.8.8.8/32:53\"}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":false") != NULL);
    assert(strstr(resp, "broad_permits\\\":2") != NULL);
    assert(strstr(resp, "shadowed_rules\\\":2") != NULL);
    assert(strstr(resp, "broad_indices\\\":[0,2]") != NULL);
    assert(strstr(resp, "shadowed_by\\\":0") != NULL);
    assert(strstr(resp, "shadowed_by\\\":2") != NULL);

    /* Malformed ACL rule (missing colon fields) -> structured JSON diagnostic */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_acl_audit\","
        "\"arguments\":{\"src_ip\":\"192.168.1.5\",\"dst_ip\":\"10.0.0.8\",\"proto\":\"tcp\","
        "\"dst_port\":443,\"rules\":\"permit:tcp:0.0.0.0/0\"}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "acl_validation_failed") != NULL);
    assert(strstr(resp, "bad_field_count") != NULL);
    assert(strstr(resp, "rule_index\\\":0") != NULL);

    /* Malformed ACL rule (unsupported protocol on rule 1) -> structured JSON diagnostic */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_acl_audit\","
        "\"arguments\":{\"src_ip\":\"192.168.1.5\",\"dst_ip\":\"10.0.0.8\",\"proto\":\"tcp\","
        "\"dst_port\":443,\"rules\":\"permit:tcp:10.0.0.0/8:10.0.0.1/32:443;permit:gre:0.0.0.0/0:10.0.0.0/8:443\"}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "invalid_protocol") != NULL);
    assert(strstr(resp, "rule_index\\\":1") != NULL);

    /* Hardened tul_tls_inspect error paths (invalid port, URL injection host, missing host) */
    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_tls_inspect\","
        "\"arguments\":{\"host\":\"example.com\",\"port\":0}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "INVALID_PORT") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_tls_inspect\","
        "\"arguments\":{\"host\":\"user@127.0.0.1\",\"port\":443}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "INVALID_HOST") != NULL);

    assert(tul_mcp_handle_line(
        "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"tul_tls_inspect\","
        "\"arguments\":{\"port\":443}}}",
        resp, sizeof(resp)) == 0);
    assert(strstr(resp, "\"isError\":true") != NULL);
    assert(strstr(resp, "MISSING_HOST") != NULL);

    printf("test_mcp_server: OK\n");
    return 0;
}

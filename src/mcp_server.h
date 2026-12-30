#ifndef TUL_MCP_SERVER_H
#define TUL_MCP_SERVER_H

#include <stddef.h>

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap);
int tul_mcp_handle_http(const char *raw_req, size_t raw_len, char *http_out, size_t http_cap);
int tul_mcp_serve_stdio(void);
int tul_mcp_serve_pipe(void);
int tul_mcp_serve_http(int port);

#endif /* TUL_MCP_SERVER_H */


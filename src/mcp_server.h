#ifndef TUL_MCP_SERVER_H
#define TUL_MCP_SERVER_H

#include <stddef.h>

int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap);
int tul_mcp_serve_stdio(void);

#endif /* TUL_MCP_SERVER_H */


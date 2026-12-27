#ifndef TUL_MCP_SERVER_H
#define TUL_MCP_SERVER_H

#include <stddef.h>

/* Handle one JSON-RPC 2.0 request line.
 * Returns 1 if resp_out should be written, 0 for notifications (no response),
 * or -1 on fatal buffer error. */
int tul_mcp_handle_line(const char *line, char *resp_out, size_t resp_cap);

/* Stdio JSON-RPC 2.0 MCP loop for Claude CLI / Gemini CLI / Cisco MCP Inspector. */
int tul_mcp_run_stdio(void);

#endif /* TUL_MCP_SERVER_H */

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcp_server.h"
#include "tui.h"
#include "tul_util.h"

static void print_help(void)
{
    puts(
        "tul-netshell v1.0.0 - Direct-Terminal C99 Read-Only Network Diagnostics Shell\n"
        "Usage:\n"
        "  tul-netshell                  Launch interactive 4-zone dark c99-style TUI\n"
        "  tul-netshell --cmd \"<cmd>\"    Run one read-only command (add --json for JSON)\n"
        "  tul-netshell --mcp            Run JSON-RPC 2.0 MCP server over stdio\n"
        "  tul-netshell --version        Print version\n"
        "  tul-netshell --help           Show this help\n"
    );
}

int main(int argc, char **argv)
{
    int mcp_mode = 0;
    int json_mode = 0;
    const char *cmd = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help();
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            puts("tul-netshell 1.0.0 (C99)");
            return 0;
        }
        if (strcmp(argv[i], "--mcp") == 0) {
            mcp_mode = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_mode = 1;
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            cmd = argv[++i];
        } else {
            fprintf(stderr, "Unknown option: %s (use --help)\n", argv[i]);
            return 2;
        }
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    int rc = 0;
    if (mcp_mode) {
        rc = tul_mcp_run_stdio();
    } else if (cmd != NULL) {
        char *out = (char *)malloc(32768U);
        if (!out) {
            curl_global_cleanup();
            return 1;
        }
        int exec_rc = tul_exec_command(cmd, json_mode, out, 32768U);
        puts(out);
        free(out);
        rc = (exec_rc < 0) ? 1 : 0;
    } else {
        rc = tul_tui_run();
    }
    curl_global_cleanup();
    return rc;
}

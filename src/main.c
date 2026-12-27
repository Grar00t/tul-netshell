#include "mcp_server.h"
#include "tui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void)
{
    printf("Usage: tul-netshell [--cmd \"<command>\" [--diagnose] [--json]] [--watch [ms] [target]] [--mcp] [--mcp-http [port]] [--help]\n");
}

int main(int argc, char **argv)
{
    const char *cmd = NULL;
    int as_json = 0;
    int diag_mode = 0;
    int watch_mode = 0;
    int watch_ms = 1000;
    const char *watch_target = NULL;
    int mcp_mode = 0;
    int mcp_http = 0;
    int http_port = 9000;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mcp") == 0) {
            mcp_mode = 1;
        } else if (strcmp(argv[i], "--mcp-http") == 0) {
            mcp_http = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                http_port = atoi(argv[++i]);
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = 1;
        } else if (strcmp(argv[i], "--diagnose") == 0) {
            diag_mode = 1;
        } else if (strcmp(argv[i], "--watch") == 0) {
            watch_mode = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                watch_ms = atoi(argv[++i]);
                if (i + 1 < argc && argv[i + 1][0] != '-') {
                    watch_target = argv[++i];
                }
            }
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            cmd = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    if (mcp_http) {
        return tul_mcp_serve_http(http_port);
    }
    if (mcp_mode) {
        return tul_mcp_serve_stdio();
    }
    if (watch_mode) {
        return tul_run_watch(watch_ms, watch_target);
    }
    if (cmd) {
        char out[16384];
        tul_view_t view = diag_mode ? TUL_VIEW_DIAGNOSE : TUL_VIEW_USER;
        int rc = tul_exec_command_view(cmd, &view, out, sizeof(out), as_json);
        printf("%s\n", out);
        return (rc == 0) ? 0 : 1;
    }
    return tul_run_tui();
}


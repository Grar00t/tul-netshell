#include "mcp_server.h"
#include "tui.h"
#include "tul_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_usage(void)
{
    printf("Usage: tul-netshell [--shell] [--tui] [--cmd \"<command>\" [--diagnose] [--json]]\n"
           "                    [--watch [ms] [target]] [--no-color] [--banner]\n"
           "                    [--mcp] [--pipe] [--mcp-http [port]] [--help]\n");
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
    int pipe_mode = 0;
    int mcp_http = 0;
    int http_port = 9000;
    int tui_mode = 0;
    int banner_only = 0;
    int no_color = (getenv("NO_COLOR") != NULL) ? 1 : 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mcp") == 0) {
            mcp_mode = 1;
        } else if (strcmp(argv[i], "--pipe") == 0) {
            pipe_mode = 1;
        } else if (strcmp(argv[i], "--mcp-http") == 0) {
            mcp_http = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                long pv = 0L;
                if (tul_parse_int_strict(argv[++i], 1L, 65535L, &pv) != 0) {
                    fprintf(stderr, "tul-netshell: invalid --mcp-http port: %s\n", argv[i]);
                    return 1;
                }
                http_port = (int)pv;
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = 1;
        } else if (strcmp(argv[i], "--diagnose") == 0) {
            diag_mode = 1;
        } else if (strcmp(argv[i], "--no-color") == 0) {
            no_color = 1;
        } else if (strcmp(argv[i], "--tui") == 0) {
            tui_mode = 1;
        } else if (strcmp(argv[i], "--shell") == 0) {
            tui_mode = 0;
        } else if (strcmp(argv[i], "--banner") == 0) {
            banner_only = 1;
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

    int use_color = (!no_color && isatty(STDOUT_FILENO)) ? 1 : 0;

    if (mcp_http) {
        return tul_mcp_serve_http(http_port);
    }
    if (pipe_mode) {
        return tul_mcp_serve_pipe();
    }
    if (mcp_mode) {
        return tul_mcp_serve_stdio();
    }
    if (banner_only) {
        tul_print_skull_banner(use_color, "TUL-NETSHELL // BGP & KERNEL OPS CONSOLE");
        return 0;
    }
    if (watch_mode) {
        return tul_run_watch(watch_ms, watch_target);
    }
    if (cmd) {
        char out[16384];
        out[0] = '\0';
        tul_view_t view = diag_mode ? TUL_VIEW_DIAGNOSE : TUL_VIEW_USER;
        int rc = tul_exec_command_view(cmd, &view, out, sizeof(out), as_json);
        if (!as_json && use_color) {
            if (strncmp(cmd, "rtbh ", 5) == 0 || strncmp(cmd, "flowspec ", 9) == 0) {
                tul_print_skull_banner(1, "READ-ONLY MITIGATION PREVIEW (NO DEVICE PUSH)");
            }
            tul_print_colorized(out, 1);
            printf("\n");
        } else {
            printf("%s\n", out);
        }
        return (rc == 0) ? 0 : 1;
    }
    if (tui_mode) {
        return tul_run_tui();
    }
    return tul_run_shell(use_color);
}


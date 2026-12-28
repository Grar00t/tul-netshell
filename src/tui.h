#ifndef TUL_TUI_H
#define TUL_TUI_H

#include "os_bridge.h"

#include <stddef.h>

typedef enum {
    TUL_VIEW_USER = 0,
    TUL_VIEW_DIAGNOSE = 1
} tul_view_t;

int tul_exec_command_view(const char *cmd, tul_view_t *view, char *out, size_t out_cap, int as_json);
int tul_exec_command(const char *cmd, char *out, size_t out_cap, int as_json);
int tul_format_watch_frame(const tul_iface_t *prev_if, int prev_n,
                           const tul_iface_t *curr_if, int curr_n,
                           double elapsed_s, int sock_estab, int sock_listen,
                           int sock_tw, int sock_cw,
                           const char *rtt_target, double rtt_ms, int rtt_ok,
                           uint64_t retrans_delta, uint64_t softnet_drop_delta,
                           char *out, size_t out_cap);
void tul_print_skull_banner(int use_color, const char *subtitle);
void tul_print_colorized(const char *text, int use_color);
int tul_run_watch(int interval_ms, const char *rtt_target);
int tul_run_tui(void);
int tul_run_shell(int use_color);

#endif /* TUL_TUI_H */


#ifndef TUL_TUI_H
#define TUL_TUI_H

#include <stddef.h>

/* Execute a single read-only command string (used by both --cmd and interactive TUI).
 * Returns 0 on success, -1 if blocked/invalid, 1 if user requested quit. */
int tul_exec_command(const char *cmdline, int json_mode, char *out, size_t out_cap);

/* Direct-terminal VT100/ANSI 4-zone c99-style interactive dashboard & REPL. */
int tul_tui_run(void);

#endif /* TUL_TUI_H */

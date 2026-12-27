#ifndef TUL_TUI_H
#define TUL_TUI_H

#include <stddef.h>

int tul_exec_command(const char *cmd, char *out, size_t out_cap, int as_json);
int tul_run_tui(void);

#endif /* TUL_TUI_H */


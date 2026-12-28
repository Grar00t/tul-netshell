#ifndef TUL_TERM_RAW_H
#define TUL_TERM_RAW_H

enum {
    TUL_KEY_NONE = 0,
    TUL_KEY_UP = 1001,
    TUL_KEY_DOWN = 1002,
    TUL_KEY_RIGHT = 1003,
    TUL_KEY_LEFT = 1004,
    TUL_KEY_HOME = 1005,
    TUL_KEY_END = 1006,
    TUL_KEY_DELETE = 1007,
    TUL_KEY_ESC = 27
};

int tul_term_enter_raw(void);
void tul_term_leave_raw(void);
int tul_term_read_key(void);
int tul_term_read_key_timeout(int timeout_ms);
int tul_term_read_event(void);
void tul_term_get_size(int *cols, int *rows);

#endif /* TUL_TERM_RAW_H */


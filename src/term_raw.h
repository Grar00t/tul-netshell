#ifndef TUL_TERM_RAW_H
#define TUL_TERM_RAW_H

enum tul_key {
    TUL_KEY_NONE = 0,
    TUL_KEY_ENTER = 1000,
    TUL_KEY_BACKSPACE,
    TUL_KEY_TAB,
    TUL_KEY_ESC,
    TUL_KEY_UP,
    TUL_KEY_DOWN,
    TUL_KEY_LEFT,
    TUL_KEY_RIGHT,
    TUL_KEY_PGUP,
    TUL_KEY_PGDN,
    TUL_KEY_CTRL_C,
    TUL_KEY_CTRL_D,
    TUL_KEY_CTRL_L
};

int tul_term_is_tty(void);
int tul_term_get_size(int *rows, int *cols);
int tul_term_enter_raw(void);
void tul_term_leave_raw(void);
int tul_term_resized(void);
int tul_term_interrupted(void);
int tul_term_read_key(void);

#endif /* TUL_TERM_RAW_H */

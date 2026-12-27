#ifndef TUL_TERM_RAW_H
#define TUL_TERM_RAW_H

int tul_term_enter_raw(void);
void tul_term_leave_raw(void);
int tul_term_read_key(void);
int tul_term_read_key_timeout(int timeout_ms);

#endif /* TUL_TERM_RAW_H */


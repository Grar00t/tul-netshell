#include "term_raw.h"

#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static struct termios g_orig_tios;
static int g_raw_active = 0;

int tul_term_enter_raw(void)
{
    if (!isatty(STDIN_FILENO)) {
        return -1;
    }
    if (tcgetattr(STDIN_FILENO, &g_orig_tios) != 0) {
        return -1;
    }
    struct termios raw = g_orig_tios;
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | ISIG);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) {
        return -1;
    }
    g_raw_active = 1;
    return 0;
}

void tul_term_leave_raw(void)
{
    if (g_raw_active) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_tios);
        g_raw_active = 0;
    }
}

int tul_term_read_key(void)
{
    unsigned char c = 0;
    ssize_t n = read(STDIN_FILENO, &c, 1);
    if (n <= 0) {
        return -1;
    }
    return (int)c;
}

int tul_term_read_key_timeout(int timeout_ms)
{
    struct pollfd pfd;
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc == 0) {
        return 0; /* timeout: no key pressed */
    }
    if (rc < 0) {
        return -1;
    }
    if (pfd.revents & POLLIN) {
        return tul_term_read_key();
    }
    return -1;
}

int tul_term_read_event(void)
{
    int k = tul_term_read_key();
    if (k != 27) {
        return k;
    }
    int n1 = tul_term_read_key_timeout(35);
    if (n1 <= 0) {
        return TUL_KEY_ESC;
    }
    if (n1 == '[') {
        int n2 = tul_term_read_key_timeout(35);
        if (n2 <= 0) {
            return TUL_KEY_ESC;
        }
        if (n2 == 'A') return TUL_KEY_UP;
        if (n2 == 'B') return TUL_KEY_DOWN;
        if (n2 == 'C') return TUL_KEY_RIGHT;
        if (n2 == 'D') return TUL_KEY_LEFT;
        if (n2 == 'H') return TUL_KEY_HOME;
        if (n2 == 'F') return TUL_KEY_END;
        if (n2 >= '1' && n2 <= '9') {
            int n3 = tul_term_read_key_timeout(35);
            if (n3 == '~') {
                if (n2 == '1' || n2 == '7') return TUL_KEY_HOME;
                if (n2 == '3') return TUL_KEY_DELETE;
                if (n2 == '4' || n2 == '8') return TUL_KEY_END;
            }
        }
    } else if (n1 == 'O') {
        int n2 = tul_term_read_key_timeout(35);
        if (n2 == 'H') return TUL_KEY_HOME;
        if (n2 == 'F') return TUL_KEY_END;
    }
    return TUL_KEY_ESC;
}

void tul_term_get_size(int *cols, int *rows)
{
    int c = 100;
    int r = 30;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_col >= 40) c = (int)ws.ws_col;
        if (ws.ws_row >= 12) r = (int)ws.ws_row;
    }
    if (cols) *cols = c;
    if (rows) *rows = r;
}


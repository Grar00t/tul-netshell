#include "term_raw.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static struct termios g_orig_termios;
static int g_raw_active = 0;
static volatile sig_atomic_t g_sigwinch = 0;
static volatile sig_atomic_t g_sigint = 0;

static void on_sigwinch(int sig)
{
    (void)sig;
    g_sigwinch = 1;
}

static void on_sigint(int sig)
{
    (void)sig;
    g_sigint = 1;
}

int tul_term_is_tty(void)
{
    return isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
}

int tul_term_get_size(int *rows, int *cols)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        if (rows) *rows = (int)ws.ws_row;
        if (cols) *cols = (int)ws.ws_col;
        return 0;
    }
    if (rows) *rows = 24;
    if (cols) *cols = 80;
    return 0;
}

void tul_term_leave_raw(void)
{
    if (!g_raw_active) return;
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_termios);
    fputs("\033[0m\033[?25h\033[?1049l", stdout);
    fflush(stdout);
    g_raw_active = 0;
}

int tul_term_enter_raw(void)
{
    if (!tul_term_is_tty()) return -1;
    if (tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) return -1;

    struct termios raw = g_orig_termios;
    raw.c_iflag &= (tcflag_t)~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag |= (tcflag_t)OPOST;
    raw.c_cflag |= (tcflag_t)CS8;
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | IEXTEN | ISIG);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 1; /* 100 ms poll timeout */

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return -1;
    g_raw_active = 1;
    atexit(tul_term_leave_raw);

    struct sigaction sa;
    sa.sa_handler = on_sigwinch;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGWINCH, &sa, NULL);

    sa.sa_handler = on_sigint;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    fputs("\033[?1049h\033[2J\033[H", stdout);
    fflush(stdout);
    return 0;
}

int tul_term_resized(void)
{
    if (g_sigwinch) {
        g_sigwinch = 0;
        return 1;
    }
    return 0;
}

int tul_term_interrupted(void)
{
    return g_sigint != 0;
}

int tul_term_read_key(void)
{
    unsigned char c = 0U;
    ssize_t n = read(STDIN_FILENO, &c, 1U);
    if (n <= 0) return TUL_KEY_NONE;

    if (c == 3U) return TUL_KEY_CTRL_C;
    if (c == 4U) return TUL_KEY_CTRL_D;
    if (c == 12U) return TUL_KEY_CTRL_L;
    if (c == '\r' || c == '\n') return TUL_KEY_ENTER;
    if (c == '\t') return TUL_KEY_TAB;
    if (c == 127U || c == 8U) return TUL_KEY_BACKSPACE;

    if (c == 27U) {
        unsigned char seq[3] = {0U, 0U, 0U};
        if (read(STDIN_FILENO, &seq[0], 1U) <= 0) return TUL_KEY_ESC;
        if (read(STDIN_FILENO, &seq[1], 1U) <= 0) return TUL_KEY_ESC;
        if (seq[0] == '[') {
            if (seq[1] == 'A') return TUL_KEY_UP;
            if (seq[1] == 'B') return TUL_KEY_DOWN;
            if (seq[1] == 'C') return TUL_KEY_RIGHT;
            if (seq[1] == 'D') return TUL_KEY_LEFT;
            if (seq[1] == '5' || seq[1] == '6') {
                if (read(STDIN_FILENO, &seq[2], 1U) < 0) return TUL_KEY_ESC;
                return (seq[1] == '5') ? TUL_KEY_PGUP : TUL_KEY_PGDN;
            }
        }
        return TUL_KEY_ESC;
    }
    return (int)c;
}

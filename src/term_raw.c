#include "term_raw.h"

#include <poll.h>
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


/*
 * g4_tul_ipc.c - Minimal zero-dependency C99 IPC bridge between `tul-netshell --pipe`
 * and `gemma4-asm/build/g4-run` using raw POSIX pipe() + fork() + dup2() + execve().
 *
 * Zero Python, zero Node.js, zero HTTP, zero shell/popen() overhead.
 *
 * Usage:
 *   ./build/g4-tul-ipc [tul-netshell-path] [g4-run-path]
 *
 * Defaults:
 *   tul-netshell-path = ./build/tul-netshell
 *   g4-run-path       = ../gemma4-asm/build/g4-run
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static double mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static ssize_t read_line_fd(int fd, char *buf, size_t cap)
{
    if (!buf || cap < 2U) {
        return -1;
    }
    size_t n = 0U;
    while (n + 1U < cap) {
        char c = '\0';
        ssize_t r = read(fd, &c, 1U);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            break;
        }
        buf[n++] = c;
        if (c == '\n') {
            break;
        }
    }
    buf[n] = '\0';
    return (ssize_t)n;
}

static ssize_t read_all_fd(int fd, char *buf, size_t cap)
{
    if (!buf || cap < 2U) {
        return -1;
    }
    size_t total = 0U;
    while (total + 1U < cap) {
        ssize_t r = read(fd, buf + total, cap - 1U - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    buf[total] = '\0';
    return (ssize_t)total;
}

static pid_t spawn_piped(const char *exe, char *const argv[],
                         int *parent_write_fd, int *parent_read_fd)
{
    int to_child[2] = { -1, -1 };
    int from_child[2] = { -1, -1 };
    if (pipe(to_child) != 0) {
        return -1;
    }
    if (pipe(from_child) != 0) {
        close(to_child[0]);
        close(to_child[1]);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        return -1;
    }
    if (pid == 0) {
        /* Child: wire stdin/stdout to kernel pipes and execve directly (zero shell) */
        if (dup2(to_child[0], STDIN_FILENO) < 0 || dup2(from_child[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        execve(exe, argv, environ);
        _exit(127);
    }
    close(to_child[0]);
    close(from_child[1]);
    *parent_write_fd = to_child[1];
    *parent_read_fd = from_child[0];
    return pid;
}

int main(int argc, char **argv)
{
    const char *tul_bin = (argc >= 2) ? argv[1] : "./build/tul-netshell";
    const char *g4_bin  = (argc >= 3) ? argv[2] : "../gemma4-asm/build/g4-run";

    double t0 = mono_us();

    /* 1. Spawn `tul-netshell --pipe` over direct POSIX pipes (zero HTTP/Python) */
    char *tul_argv[] = { (char *)tul_bin, (char *)"--pipe", NULL };
    int tul_in = -1, tul_out = -1;
    pid_t tul_pid = spawn_piped(tul_bin, tul_argv, &tul_in, &tul_out);
    if (tul_pid < 0) {
        perror("spawn tul-netshell");
        return 1;
    }

    const char *req_init =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n";
    const char *req_acl =
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{"
        "\"name\":\"tul_acl_audit\",\"arguments\":{"
        "\"src_ip\":\"192.168.1.5\",\"dst_ip\":\"10.0.0.8\",\"proto\":\"tcp\","
        "\"dst_port\":443,\"rules\":\"permit:tcp:0.0.0.0/0:10.0.0.0/8:443;"
        "deny:tcp:192.168.1.0/24:10.0.0.8/32:443\"}}}\n";

    char resp1[4096], resp2[4096];
    if (write_full(tul_in, req_init, strlen(req_init)) != 0 ||
        read_line_fd(tul_out, resp1, sizeof(resp1)) <= 0 ||
        write_full(tul_in, req_acl, strlen(req_acl)) != 0 ||
        read_line_fd(tul_out, resp2, sizeof(resp2)) <= 0) {
        fprintf(stderr, "g4-tul-ipc: tul-netshell pipe exchange failed\n");
        close(tul_in);
        close(tul_out);
        (void)waitpid(tul_pid, NULL, 0);
        return 1;
    }
    close(tul_in);
    close(tul_out);
    int tul_status = 0;
    (void)waitpid(tul_pid, &tul_status, 0);
    double t_tul_us = mono_us() - t0;

    if (!WIFEXITED(tul_status) || WEXITSTATUS(tul_status) != 0) {
        fprintf(stderr, "g4-tul-ipc: tul-netshell exited abnormally\n");
        return 1;
    }

    /* 2. Build a 4-logit decision fixture from tul-netshell's ACL telemetry and
     *    invoke `g4-run --logits-in ... --temp 0 --max-tokens 1` via pipe+fork+execve.
     *    Token 1 = ALERT (broad/shadowed rule detected), Token 0 = CLEAN. */
    int has_finding = (strstr(resp2, "shadowed_rules\\\":1") != NULL ||
                       strstr(resp2, "broad_permits\\\":1") != NULL);
    float logits[4] = { has_finding ? -1.0f : 4.0f, has_finding ? 5.0f : -1.0f, -2.0f, -2.0f };

    char tmp_tpl[] = "/tmp/g4_tul_ipc_XXXXXX";
    int tmp_fd = mkstemp(tmp_tpl);
    if (tmp_fd < 0) {
        perror("mkstemp");
        return 1;
    }
    if (write_full(tmp_fd, logits, sizeof(logits)) != 0) {
        close(tmp_fd);
        unlink(tmp_tpl);
        return 1;
    }
    close(tmp_fd);

    double t1 = mono_us();
    char *g4_argv[] = {
        (char *)g4_bin,
        (char *)"--logits-in", tmp_tpl,
        (char *)"--temp", (char *)"0",
        (char *)"--max-tokens", (char *)"1",
        (char *)"--quiet",
        NULL
    };
    int g4_in = -1, g4_out = -1;
    pid_t g4_pid = spawn_piped(g4_bin, g4_argv, &g4_in, &g4_out);
    if (g4_pid < 0) {
        perror("spawn g4-run");
        unlink(tmp_tpl);
        return 1;
    }
    close(g4_in);
    char g4_resp[1024];
    ssize_t g4_n = read_all_fd(g4_out, g4_resp, sizeof(g4_resp));
    close(g4_out);
    int g4_status = 0;
    (void)waitpid(g4_pid, &g4_status, 0);
    unlink(tmp_tpl);
    double t_g4_us = mono_us() - t1;

    if (g4_n <= 0 || !WIFEXITED(g4_status) || WEXITSTATUS(g4_status) != 0) {
        fprintf(stderr, "g4-tul-ipc: g4-run failed (exe=%s)\n", g4_bin);
        return 1;
    }
    while (g4_n > 0 && (g4_resp[g4_n - 1] == '\n' || g4_resp[g4_n - 1] == '\r')) {
        g4_resp[--g4_n] = '\0';
    }

    printf("G4_TUL_IPC=OK tul_pipe_us=%.0f g4_pipe_us=%.0f finding=%d g4_out=%s\n",
           t_tul_us, t_g4_us, has_finding, g4_resp);
    printf("TUL_MCP_RESP=%s", resp2);
    return 0;
}

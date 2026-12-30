#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int write_all_fd(int fd, const char *s)
{
    size_t len = strlen(s);
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, s + off, len - off);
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

int main(void)
{
    unsetenv("TUL_MCP_TOKEN");

    /* 1. Direct pipe() + fork() + execve() IPC with `./build/tul-netshell --pipe` */
    int to_child[2], from_child[2];
    assert(pipe(to_child) == 0);
    assert(pipe(from_child) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        assert(dup2(to_child[0], STDIN_FILENO) == STDIN_FILENO);
        assert(dup2(from_child[1], STDOUT_FILENO) == STDOUT_FILENO);
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        char *argv[] = { (char *)"./build/tul-netshell", (char *)"--pipe", NULL };
        execve("./build/tul-netshell", argv, environ);
        _exit(127);
    }
    close(to_child[0]);
    close(from_child[1]);

    char line[16384];
    assert(write_all_fd(to_child[1],
                        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n") == 0);
    assert(read_line_fd(from_child[0], line, sizeof(line)) > 0);
    assert(strstr(line, "\"protocolVersion\":\"2025-11-25\"") != NULL);

    assert(write_all_fd(to_child[1],
                        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{"
                        "\"name\":\"tul_acl_audit\",\"arguments\":{\"src_ip\":\"10.1.1.5\","
                        "\"dst_ip\":\"10.2.2.8\",\"proto\":\"tcp\",\"dst_port\":443,"
                        "\"rules\":\"permit:tcp:10.1.1.0/24:10.2.2.0/24\"}}}\n") == 0);
    assert(read_line_fd(from_child[0], line, sizeof(line)) > 0);
    assert(strstr(line, "\"isError\":true") != NULL);
    assert(strstr(line, "bad_field_count") != NULL);

    close(to_child[1]);
    close(from_child[0]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* 2. If sibling gemma4-asm/build/g4-run is present, also verify full dual-process IPC bridge */
    if (access("../gemma4-asm/build/g4-run", X_OK) == 0 && access("./build/g4-tul-ipc", X_OK) == 0) {
        int ipc_out[2];
        assert(pipe(ipc_out) == 0);
        pid_t bpid = fork();
        assert(bpid >= 0);
        if (bpid == 0) {
            assert(dup2(ipc_out[1], STDOUT_FILENO) == STDOUT_FILENO);
            close(ipc_out[0]);
            close(ipc_out[1]);
            char *bargv[] = {
                (char *)"./build/g4-tul-ipc",
                (char *)"./build/tul-netshell",
                (char *)"../gemma4-asm/build/g4-run",
                NULL
            };
            execve("./build/g4-tul-ipc", bargv, environ);
            _exit(127);
        }
        close(ipc_out[1]);
        char buf[8192];
        size_t tot = 0U;
        ssize_t r;
        while (tot + 1U < sizeof(buf) && (r = read(ipc_out[0], buf + tot, sizeof(buf) - 1U - tot)) > 0) {
            tot += (size_t)r;
        }
        buf[tot] = '\0';
        close(ipc_out[0]);
        int bst = 0;
        assert(waitpid(bpid, &bst, 0) == bpid);
        assert(WIFEXITED(bst) && WEXITSTATUS(bst) == 0);
        assert(strstr(buf, "G4_TUL_IPC=OK") != NULL);
        assert(strstr(buf, "g4_out=next_token_id=1") != NULL);
    }

    printf("test_ipc_pipe: OK\n");
    return 0;
}

#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libssh2.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static const char *const k_show_allowlist[] = {
    "show version",
    "show ip interface brief",
    "show ip route",
    "show bgp summary",
    "show ospf neighbor",
    "show interfaces",
    "show inventory",
    NULL
};

int tul_cisco_cli_validate_cmd(const char *cmd, char *norm_out, size_t norm_cap)
{
    if (!cmd || !norm_out || norm_cap < 32U) {
        return -1;
    }
    if (tul_has_shell_metachar(cmd)) {
        return -1;
    }
    for (const char *p = cmd; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU || c == '<' || c == '>' || c == '|' ||
            c == ';' || c == '&' || c == '`' || c == '$' || c == '\\' ||
            c == '"' || c == '\'' || c == '(' || c == ')') {
            return -1;
        }
    }

    /* Collapse internal spaces and lowercase into norm_out */
    size_t pos = 0U;
    int in_space = 1;
    for (const char *p = cmd; *p != '\0'; ++p) {
        if (*p == ' ' || *p == '\t') {
            if (!in_space && pos + 1U < norm_cap) {
                norm_out[pos++] = ' ';
            }
            in_space = 1;
        } else {
            if (pos + 1U >= norm_cap) {
                return -1;
            }
            norm_out[pos++] = (char)tolower((unsigned char)*p);
            in_space = 0;
        }
    }
    while (pos > 0U && norm_out[pos - 1U] == ' ') {
        pos--;
    }
    norm_out[pos] = '\0';
    if (pos == 0U) {
        return -1;
    }

    for (int i = 0; k_show_allowlist[i] != NULL; ++i) {
        if (strcmp(norm_out, k_show_allowlist[i]) == 0) {
            return 0;
        }
    }
    return -1;
}

static int valid_ssh_host(const char *host)
{
    if (!host || host[0] == '\0' || strlen(host) > 253U) {
        return 0;
    }
    if (tul_has_shell_metachar(host) || strstr(host, "://") != NULL) {
        return 0;
    }
    for (const char *p = host; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '-' || c == ':')) {
            return 0;
        }
    }
    return 1;
}

void tul_redact_secrets(char *text)
{
    if (!text) {
        return;
    }
    static const char *const k_json_keys[] = {
        "password", "secret", "access_token", "refresh_token", "token",
        "api_key", "apikey", "client_secret", "private_key", "passphrase",
        "authorization", "x-auth-access-token", "x-auth-token",
        "x-cisco-meraki-api-key", NULL
    };
    static const char *const k_markers[] = {
        "password ", "password:", "password=",
        "secret ", "secret:", "secret=",
        "api_key=", "apikey=", "api_key:", "apikey:",
        "authorization:", "x-auth-access-token:", "x-auth-token:",
        "x-cisco-meraki-api-key:", "x-ise-authorization:",
        "x-fmc-authorization:", "x-dnac-authorization:",
        "token=", "bearer ", "snmp-server community ",
        "pre-shared-key ", "shared-secret ", NULL
    };

    /* Pass 1: Redact JSON "key":"value" secret fields without corrupting sibling JSON fields */
    for (char *q = text; *q != '\0'; ++q) {
        if (*q != '"') {
            continue;
        }
        char *kstart = q + 1;
        char *kend = kstart;
        while (*kend != '\0' && *kend != '"' && *kend != '\n' && *kend != '\r') {
            if (*kend == '\\' && kend[1] != '\0') {
                kend += 2;
            } else {
                kend++;
            }
        }
        if (*kend != '"') {
            continue;
        }
        size_t klen = (size_t)(kend - kstart);
        int is_secret_key = 0;
        for (int k = 0; k_json_keys[k] != NULL; ++k) {
            if (strlen(k_json_keys[k]) == klen && strncasecmp(kstart, k_json_keys[k], klen) == 0) {
                is_secret_key = 1;
                break;
            }
        }
        if (!is_secret_key) {
            q = kend;
            continue;
        }
        char *v = kend + 1;
        while (*v == ' ' || *v == '\t') {
            v++;
        }
        if (*v != ':') {
            q = kend;
            continue;
        }
        v++;
        while (*v == ' ' || *v == '\t') {
            v++;
        }
        if (*v != '"') {
            q = kend;
            continue;
        }
        v++;
        while (*v != '\0' && *v != '"' && *v != '\n' && *v != '\r') {
            if (*v == '\\' && v[1] != '\0' && v[1] != '\n' && v[1] != '\r') {
                *v++ = '*';
                *v++ = '*';
            } else {
                *v++ = '*';
            }
        }
        q = (*v == '"') ? v : (v - 1);
    }

    /* Pass 2: Redact line-oriented CLI / header / query secrets */
    char *p = text;
    while (*p != '\0') {
        char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        for (int m = 0; k_markers[m] != NULL; ++m) {
            size_t mlen = strlen(k_markers[m]);
            for (size_t i = 0U; i + mlen <= llen; ++i) {
                if (strncasecmp(p + i, k_markers[m], mlen) == 0) {
                    size_t vstart = i + mlen;
                    while (vstart < llen && (p[vstart] == ' ' || p[vstart] == '\t')) {
                        vstart++;
                    }
                    for (size_t j = vstart; j < llen && p[j] != '\r'; ++j) {
                        p[j] = '*';
                    }
                    break;
                }
            }
        }
        if (!eol) {
            break;
        }
        p = eol + 1;
    }
}

static int cli_tcp_connect(const char *host, const char *port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) {
            continue;
        }
        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(s, F_SETFL, fl | O_NONBLOCK);
        }
        int rc = connect(s, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            if (fl >= 0) (void)fcntl(s, F_SETFL, fl);
            fd = s;
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = s;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr;
            do {
                pr = poll(&pfd, 1, timeout_ms);
            } while (pr < 0 && errno == EINTR);
            if (pr > 0) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                    if (fl >= 0) (void)fcntl(s, F_SETFL, fl);
                    fd = s;
                    break;
                }
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    return fd;
}

static int cli_verify_hostkey(LIBSSH2_SESSION *sess, const char *host, int port,
                              char *err_out, size_t err_cap)
{
    const char *insecure = getenv("TUL_CLI_INSECURE_HOSTKEY");
    const char *pin_hex = getenv("TUL_CLI_HOSTKEY_SHA256");
    const char *kh_path = getenv("TUL_CLI_KNOWN_HOSTS");

    const char *hash = libssh2_hostkey_hash(sess, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (!hash) {
        snprintf(err_out, err_cap, "{\"error\":\"unable to compute SSH hostkey SHA-256\"}");
        return -1;
    }
    char got_hex[65];
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        unsigned char b = (unsigned char)hash[i];
        got_hex[i * 2] = hex[(b >> 4) & 0x0FU];
        got_hex[i * 2 + 1] = hex[b & 0x0FU];
    }
    got_hex[64] = '\0';

    if (pin_hex && pin_hex[0] != '\0') {
        if (!tul_ct_streq(pin_hex, got_hex)) {
            snprintf(err_out, err_cap,
                     "{\"error\":\"SSH hostkey SHA-256 mismatch\",\"observed_sha256\":\"%s\"}",
                     got_hex);
            return -1;
        }
        return 0;
    }
    if (kh_path && kh_path[0] != '\0') {
        size_t hk_len = 0;
        int hk_type = 0;
        const char *hk = libssh2_session_hostkey(sess, &hk_len, &hk_type);
        LIBSSH2_KNOWNHOSTS *nh = libssh2_knownhost_init(sess);
        if (!nh || !hk ||
            libssh2_knownhost_readfile(nh, kh_path, LIBSSH2_KNOWNHOST_FILE_OPENSSH) < 0) {
            if (nh) libssh2_knownhost_free(nh);
            snprintf(err_out, err_cap, "{\"error\":\"failed to read TUL_CLI_KNOWN_HOSTS\"}");
            return -1;
        }
        struct libssh2_knownhost *match = NULL;
        int chk = libssh2_knownhost_checkp(nh, host, port, hk, hk_len,
                                           LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW,
                                           &match);
        libssh2_knownhost_free(nh);
        if (chk != LIBSSH2_KNOWNHOST_CHECK_MATCH) {
            snprintf(err_out, err_cap,
                     "{\"error\":\"SSH hostkey not in known_hosts\",\"observed_sha256\":\"%s\"}",
                     got_hex);
            return -1;
        }
        return 0;
    }
    if (insecure && strcmp(insecure, "1") == 0) {
        return 0;
    }
    snprintf(err_out, err_cap,
             "{\"error\":\"SSH hostkey verification required (set TUL_CLI_HOSTKEY_SHA256, TUL_CLI_KNOWN_HOSTS, or TUL_CLI_INSECURE_HOSTKEY=1)\",\"observed_sha256\":\"%s\"}",
             got_hex);
    return -1;
}

typedef struct {
    const char *pass;
} cli_kbd_ctx_t;

static void cli_kbd_cb(const char *name, int name_len,
                       const char *instruction, int instruction_len,
                       int num_prompts,
                       const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
                       LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                       void **abstract)
{
    (void)name;
    (void)name_len;
    (void)instruction;
    (void)instruction_len;
    (void)prompts;
    if (!abstract || !*abstract || num_prompts <= 0) {
        return;
    }
    const cli_kbd_ctx_t *ctx = (const cli_kbd_ctx_t *)(*abstract);
    if (!ctx->pass) {
        return;
    }
    size_t plen = strlen(ctx->pass);
    for (int i = 0; i < num_prompts; ++i) {
        char *copy = (char *)malloc(plen + 1U);
        if (!copy) {
            responses[i].text = NULL;
            responses[i].length = 0U;
            continue;
        }
        memcpy(copy, ctx->pass, plen + 1U);
        responses[i].text = copy;
        responses[i].length = (unsigned int)plen;
    }
}

int tul_cisco_cli_show(const char *cmd, char *out, size_t out_cap)
{
    if (!cmd || !out || out_cap < 256U) {
        return -1;
    }
    char norm[128];
    if (tul_cisco_cli_validate_cmd(cmd, norm, sizeof(norm)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"command rejected by read-only allowlist (allowed: show version, show ip interface brief, show ip route, show bgp summary, show ospf neighbor, show interfaces, show inventory)\"}");
        return -1;
    }

    const char *host = getenv("TUL_CLI_HOST");
    const char *port_s = getenv("TUL_CLI_PORT");
    const char *user = getenv("TUL_CLI_USER");
    const char *pass = getenv("TUL_CLI_PASS");
    const char *privkey = getenv("TUL_CLI_KEY");
    const char *pubkey = getenv("TUL_CLI_PUBKEY");

    if (!host || host[0] == '\0' || !user || user[0] == '\0' ||
        !valid_ssh_host(host) || tul_has_shell_metachar(user)) {
        snprintf(out, out_cap, "{\"error\":\"TUL_CLI_HOST and TUL_CLI_USER must be set and valid\"}");
        return -1;
    }
    if ((!pass || pass[0] == '\0') && (!privkey || privkey[0] == '\0')) {
        snprintf(out, out_cap, "{\"error\":\"TUL_CLI_PASS or TUL_CLI_KEY must be set\"}");
        return -1;
    }
    const char *pstr = (port_s && port_s[0] != '\0') ? port_s : "22";
    long port_val = 0L;
    if (tul_parse_int_strict(pstr, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid TUL_CLI_PORT\"}");
        return -1;
    }
    int port_num = (int)port_val;

    if (libssh2_init(0) != 0) {
        snprintf(out, out_cap, "{\"error\":\"libssh2_init failed\"}");
        return -1;
    }
    int sock = cli_tcp_connect(host, pstr, 5000);
    if (sock < 0) {
        libssh2_exit();
        snprintf(out, out_cap, "{\"error\":\"SSH TCP connect failed to %s:%s\"}", host, pstr);
        return -1;
    }

    cli_kbd_ctx_t kbd_ctx = { pass };
    LIBSSH2_SESSION *sess = libssh2_session_init_ex(NULL, NULL, NULL, &kbd_ctx);
    if (!sess) {
        close(sock);
        libssh2_exit();
        snprintf(out, out_cap, "{\"error\":\"libssh2_session_init failed\"}");
        return -1;
    }
    libssh2_session_set_timeout(sess, 8000L);

    int rc = -1;
    LIBSSH2_CHANNEL *ch = NULL;
    char *raw = (char *)malloc(16384U);
    char *esc = (char *)malloc(24576U);
    if (!raw || !esc) {
        goto cleanup;
    }

    if (libssh2_session_handshake(sess, sock) != 0) {
        snprintf(out, out_cap, "{\"error\":\"SSH handshake failed\"}");
        goto cleanup;
    }
    if (cli_verify_hostkey(sess, host, port_num, out, out_cap) != 0) {
        goto cleanup;
    }

    int auth_rc = -1;
    if (privkey && privkey[0] != '\0') {
        auth_rc = libssh2_userauth_publickey_fromfile(sess, user,
                                                      (pubkey && pubkey[0]) ? pubkey : NULL,
                                                      privkey, pass ? pass : "");
    } else {
        auth_rc = libssh2_userauth_password(sess, user, pass);
        if (auth_rc != 0) {
            auth_rc = libssh2_userauth_keyboard_interactive(sess, user, cli_kbd_cb);
        }
    }
    if (auth_rc != 0) {
        char *emsg = NULL;
        int ecode = libssh2_session_last_error(sess, &emsg, NULL, 0);
        char eesc[256];
        tul_json_escape(emsg ? emsg : "unknown", eesc, sizeof(eesc));
        snprintf(out, out_cap,
                 "{\"error\":\"SSH authentication failed\",\"ssh_rc\":%d,\"detail\":\"%s\"}",
                 ecode, eesc);
        goto cleanup;
    }

    ch = libssh2_channel_open_session(sess);
    if (!ch || libssh2_channel_exec(ch, norm) != 0) {
        snprintf(out, out_cap, "{\"error\":\"SSH exec failed\"}");
        goto cleanup;
    }

    size_t total = 0U;
    while (total + 1U < 16384U) {
        ssize_t n = libssh2_channel_read(ch, raw + total, 16383U - total);
        if (n > 0) {
            total += (size_t)n;
        } else {
            break;
        }
    }
    raw[total] = '\0';
    tul_redact_secrets(raw);

    char sha[65];
    tul_sha256_hex((const uint8_t *)raw, strlen(raw), sha);
    tul_json_escape(raw, esc, 24576U);
    char e_host[300];
    tul_json_escape(host, e_host, sizeof(e_host));
    snprintf(out, out_cap,
             "{\"host\":\"%s\",\"port\":%d,\"command\":\"%s\",\"output\":\"%s\",\"sha256\":\"%s\"}",
             e_host, port_num, norm, esc, sha);
    rc = 0;

cleanup:
    if (raw) {
        tul_secure_wipe(raw, 16384U);
        free(raw);
    }
    if (esc) {
        tul_secure_wipe(esc, 24576U);
        free(esc);
    }
    tul_secure_wipe(&kbd_ctx, sizeof(kbd_ctx));
    if (ch) {
        libssh2_channel_close(ch);
        libssh2_channel_free(ch);
    }
    libssh2_session_disconnect(sess, "tul-netshell done");
    libssh2_session_free(sess);
    close(sock);
    libssh2_exit();
    return rc;
}

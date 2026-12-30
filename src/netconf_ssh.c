#include "netconf_ssh.h"
#include "cisco_cli_ssh.h"
#include "tul_util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libssh2.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define NETCONF_EOM "]]>]]>"
#define NETCONF_EOM_LEN 6U
#define NETCONF_BASE_10 "urn:ietf:params:netconf:base:1.0"
#define NETCONF_BASE_11 "urn:ietf:params:netconf:base:1.1"
#define NETCONF_XML_NS  "urn:ietf:params:xml:ns:netconf:base:1.0"

int tul_netconf_frame_10(const char *xml, char *out, size_t cap)
{
    if (!xml || !out || cap == 0U) {
        return -1;
    }
    size_t len = strlen(xml);
    if (len == 0U || strstr(xml, NETCONF_EOM) != NULL) {
        return -1;
    }
    if (len + NETCONF_EOM_LEN + 1U > cap) {
        return -1;
    }
    memcpy(out, xml, len);
    memcpy(out + len, NETCONF_EOM, NETCONF_EOM_LEN);
    out[len + NETCONF_EOM_LEN] = '\0';
    return (int)(len + NETCONF_EOM_LEN);
}

int tul_netconf_frame_11(const char *xml, char *out, size_t cap)
{
    if (!xml || !out || cap == 0U) {
        return -1;
    }
    size_t len = strlen(xml);
    if (len == 0U || len > 1048576U) {
        return -1;
    }
    int n = snprintf(out, cap, "\n#%zu\n%s\n##\n", len, xml);
    if (n <= 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

int tul_netconf_unframe_10(const char *raw, size_t raw_len, char *out, size_t cap)
{
    if (!raw || raw_len == 0U || !out || cap == 0U) {
        return -1;
    }
    const char *eom = NULL;
    for (size_t i = 0U; i + NETCONF_EOM_LEN <= raw_len; ++i) {
        if (memcmp(raw + i, NETCONF_EOM, NETCONF_EOM_LEN) == 0) {
            eom = raw + i;
            break;
        }
    }
    if (!eom) {
        return -1;
    }
    size_t body_len = (size_t)(eom - raw);
    if (body_len >= cap) {
        return -1;
    }
    memcpy(out, raw, body_len);
    out[body_len] = '\0';
    return (int)body_len;
}

int tul_netconf_unframe_11(const char *raw, size_t raw_len, char *out, size_t cap)
{
    if (!raw || raw_len < 6U || !out || cap == 0U) {
        return -1;
    }
    size_t pos = 0U;
    size_t out_len = 0U;
    int saw_end = 0;

    while (pos < raw_len) {
        if (pos + 2U > raw_len || raw[pos] != '\n' || raw[pos + 1U] != '#') {
            return -1;
        }
        pos += 2U;
        if (pos < raw_len && raw[pos] == '#') {
            pos++;
            if (pos >= raw_len || raw[pos] != '\n') {
                return -1;
            }
            pos++; /* consume trailing LF of "\n##\n" */
            saw_end = 1;
            break;
        }
        if (pos >= raw_len || raw[pos] < '1' || raw[pos] > '9') {
            return -1; /* RFC 6242: chunk-size must start with 1..9 */
        }
        uint64_t chunk_len = 0ULL;
        int digits = 0;
        while (pos < raw_len && isdigit((unsigned char)raw[pos])) {
            if (++digits > 10) {
                return -1; /* RFC 6242: max 4294967295 (10 digits) */
            }
            chunk_len = chunk_len * 10ULL + (uint64_t)(raw[pos] - '0');
            if (chunk_len > 1048576ULL) {
                return -1; /* bounded memory guard */
            }
            pos++;
        }
        if (pos >= raw_len || raw[pos] != '\n') {
            return -1;
        }
        pos++;
        if (chunk_len > (uint64_t)(raw_len - pos)) {
            return -1; /* truncated chunk */
        }
        if (out_len + (size_t)chunk_len >= cap) {
            return -1; /* destination buffer overflow guard */
        }
        memcpy(out + out_len, raw + pos, (size_t)chunk_len);
        out_len += (size_t)chunk_len;
        pos += (size_t)chunk_len;
    }
    if (!saw_end || out_len == 0U || pos != raw_len) {
        return -1;
    }
    out[out_len] = '\0';
    return (int)out_len;
}

int tul_netconf_parse_hello(const char *hello_xml, int *supports_11, int *cap_count)
{
    if (!hello_xml || strstr(hello_xml, "<hello") == NULL) {
        return -1;
    }
    if (supports_11) {
        *supports_11 = (strstr(hello_xml, NETCONF_BASE_11) != NULL) ? 1 : 0;
    }
    if (cap_count) {
        int cnt = 0;
        const char *p = hello_xml;
        while ((p = strstr(p, "<capability>")) != NULL) {
            cnt++;
            p += 12;
        }
        *cap_count = cnt;
    }
    return 0;
}

static const char *subtree_filter_xml(const char *preset)
{
    if (!preset || preset[0] == '\0' || strcmp(preset, "interfaces") == 0) {
        return "<interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"/>";
    }
    if (strcmp(preset, "interfaces-state") == 0) {
        return "<interfaces-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"/>";
    }
    if (strcmp(preset, "routing") == 0) {
        return "<routing-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-routing\"/>";
    }
    if (strcmp(preset, "hostname") == 0) {
        return "<native xmlns=\"http://cisco.com/ns/yang/Cisco-IOS-XE-native\"><hostname/></native>";
    }
    if (strcmp(preset, "ios-interfaces") == 0) {
        return "<interfaces xmlns=\"http://cisco.com/ns/yang/Cisco-IOS-XE-interfaces-oper\"/>";
    }
    if (strcmp(preset, "bgp") == 0) {
        return "<bgp-state-data xmlns=\"http://cisco.com/ns/yang/Cisco-IOS-XE-bgp-oper\"/>";
    }
    if (strcmp(preset, "ospf") == 0) {
        return "<ospf-oper-data xmlns=\"http://cisco.com/ns/yang/Cisco-IOS-XE-ospf-oper\"/>";
    }
    return NULL;
}

int tul_netconf_build_readonly_rpc(const char *op, const char *filter_preset,
                                   unsigned int msg_id, char *out, size_t cap)
{
    if (!op || !out || cap < 256U || msg_id == 0U) {
        return -1;
    }
    if (tul_has_shell_metachar(op) || (filter_preset && tul_has_shell_metachar(filter_preset))) {
        return -1;
    }
    if (strcmp(op, "capabilities") == 0) {
        /* Capabilities come from <hello>; return close-session only if needed */
        int n = snprintf(out, cap,
                         "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                         "<rpc message-id=\"%u\" xmlns=\"%s\"><close-session/></rpc>",
                         msg_id, NETCONF_XML_NS);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }

    const char *flt = subtree_filter_xml(filter_preset);
    if (!flt) {
        return -1; /* reject arbitrary/unknown XML filters */
    }

    if (strcmp(op, "get") == 0) {
        int n = snprintf(out, cap,
                         "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                         "<rpc message-id=\"%u\" xmlns=\"%s\">"
                         "<get><filter type=\"subtree\">%s</filter></get></rpc>",
                         msg_id, NETCONF_XML_NS, flt);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    if (strcmp(op, "get-config") == 0) {
        int n = snprintf(out, cap,
                         "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                         "<rpc message-id=\"%u\" xmlns=\"%s\">"
                         "<get-config><source><running/></source>"
                         "<filter type=\"subtree\">%s</filter></get-config></rpc>",
                         msg_id, NETCONF_XML_NS, flt);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    /* Explicitly reject edit-config, copy-config, delete-config, commit, lock, etc. */
    return -1;
}

static int tcp_connect_timeout(const char *host, const char *port, int timeout_ms)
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
            if (fl >= 0) {
                (void)fcntl(s, F_SETFL, fl);
            }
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
                    if (fl >= 0) {
                        (void)fcntl(s, F_SETFL, fl);
                    }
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

static int verify_ssh_hostkey(LIBSSH2_SESSION *sess, const char *host, int port,
                              char *err_out, size_t err_cap)
{
    const char *insecure = getenv("TUL_NETCONF_INSECURE_HOSTKEY");
    const char *pin_hex = getenv("TUL_NETCONF_HOSTKEY_SHA256");
    const char *kh_path = getenv("TUL_NETCONF_KNOWN_HOSTS");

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
            snprintf(err_out, err_cap, "{\"error\":\"failed to read TUL_NETCONF_KNOWN_HOSTS\"}");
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
             "{\"error\":\"SSH hostkey verification required (set TUL_NETCONF_HOSTKEY_SHA256, TUL_NETCONF_KNOWN_HOSTS, or TUL_NETCONF_INSECURE_HOSTKEY=1)\",\"observed_sha256\":\"%s\"}",
             got_hex);
    return -1;
}

static ssize_t read_until_frame(LIBSSH2_CHANNEL *ch, int use_11, char *buf, size_t cap)
{
    size_t total = 0U;
    while (total + 1U < cap) {
        ssize_t n = libssh2_channel_read(ch, buf + total, cap - 1U - total);
        if (n > 0) {
            if (memchr(buf + total, '\0', (size_t)n) != NULL) {
                return -1; /* reject embedded NUL bytes in NETCONF frame */
            }
            total += (size_t)n;
            buf[total] = '\0';
            if (!use_11 && strstr(buf, NETCONF_EOM) != NULL) {
                return (ssize_t)total;
            }
            if (use_11 && total >= 4U && memcmp(buf + total - 4U, "\n##\n", 4U) == 0) {
                return (ssize_t)total;
            }
        } else if (n == 0) {
            break;
        } else {
            return -1;
        }
    }
    return (ssize_t)total;
}

static int valid_netconf_host(const char *host)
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

typedef struct {
    const char *pass;
} nc_kbd_ctx_t;

static void nc_kbd_cb(const char *name, int name_len,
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
    const nc_kbd_ctx_t *ctx = (const nc_kbd_ctx_t *)(*abstract);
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

int tul_netconf_query(const char *op, const char *filter_preset, char *out, size_t out_cap)
{
    if (!op || !out || out_cap < 256U) {
        return -1;
    }

    char rpc_xml[1024];
    if (tul_netconf_build_readonly_rpc(op, filter_preset, 1U, rpc_xml, sizeof(rpc_xml)) != 0) {
        snprintf(out, out_cap,
                 "{\"error\":\"invalid or non-readonly NETCONF op/filter (ops: capabilities, get, get-config; filters: interfaces, interfaces-state, routing, hostname, ios-interfaces, bgp, ospf)\"}");
        return -1;
    }

    const char *host = getenv("TUL_NETCONF_HOST");
    const char *port_s = getenv("TUL_NETCONF_PORT");
    const char *user = getenv("TUL_NETCONF_USER");
    const char *pass = getenv("TUL_NETCONF_PASS");
    const char *privkey = getenv("TUL_NETCONF_KEY");
    const char *pubkey = getenv("TUL_NETCONF_PUBKEY");

    if (!host || host[0] == '\0' || !user || user[0] == '\0' ||
        !valid_netconf_host(host) || tul_has_shell_metachar(user)) {
        snprintf(out, out_cap, "{\"error\":\"TUL_NETCONF_HOST and TUL_NETCONF_USER must be set and valid\"}");
        return -1;
    }
    if ((!pass || pass[0] == '\0') && (!privkey || privkey[0] == '\0')) {
        snprintf(out, out_cap, "{\"error\":\"TUL_NETCONF_PASS or TUL_NETCONF_KEY must be set\"}");
        return -1;
    }
    const char *pstr = (port_s && port_s[0] != '\0') ? port_s : "830";
    long port_val = 0L;
    if (tul_parse_int_strict(pstr, 1L, 65535L, &port_val) != 0) {
        snprintf(out, out_cap, "{\"error\":\"invalid TUL_NETCONF_PORT\"}");
        return -1;
    }
    int port_num = (int)port_val;

    if (libssh2_init(0) != 0) {
        snprintf(out, out_cap, "{\"error\":\"libssh2_init failed\"}");
        return -1;
    }

    int sock = tcp_connect_timeout(host, pstr, 5000);
    if (sock < 0) {
        libssh2_exit();
        snprintf(out, out_cap, "{\"error\":\"NETCONF TCP connect failed to %s:%s\"}", host, pstr);
        return -1;
    }

    nc_kbd_ctx_t kbd_ctx = { pass };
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
    char *raw = (char *)malloc(32768U);
    if (!raw) {
        goto cleanup;
    }

    if (libssh2_session_handshake(sess, sock) != 0) {
        snprintf(out, out_cap, "{\"error\":\"SSH handshake failed\"}");
        goto cleanup;
    }

    if (verify_ssh_hostkey(sess, host, port_num, out, out_cap) != 0) {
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
            auth_rc = libssh2_userauth_keyboard_interactive(sess, user, nc_kbd_cb);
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
    if (!ch || libssh2_channel_subsystem(ch, "netconf") != 0) {
        snprintf(out, out_cap, "{\"error\":\"failed to open SSH netconf subsystem\"}");
        goto cleanup;
    }

    /* Send client <hello> (always framed with 1.0 EOM per RFC 6242 §4.1) */
    const char *client_hello =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">"
        "<capabilities>"
        "<capability>urn:ietf:params:netconf:base:1.0</capability>"
        "<capability>urn:ietf:params:netconf:base:1.1</capability>"
        "</capabilities></hello>";
    char framed[2048];
    int flen = tul_netconf_frame_10(client_hello, framed, sizeof(framed));
    if (flen <= 0 || libssh2_channel_write(ch, framed, (size_t)flen) != flen) {
        snprintf(out, out_cap, "{\"error\":\"failed to send NETCONF hello\"}");
        goto cleanup;
    }

    ssize_t hbytes = read_until_frame(ch, 0, raw, 32768U);
    if (hbytes <= 0) {
        snprintf(out, out_cap, "{\"error\":\"failed to read peer NETCONF hello\"}");
        goto cleanup;
    }
    char *hello_xml = (char *)malloc(32768U);
    if (!hello_xml) {
        goto cleanup;
    }
    int hlen = tul_netconf_unframe_10(raw, (size_t)hbytes, hello_xml, 32768U);
    int use_11 = 0, caps = 0;
    if (hlen <= 0 || tul_netconf_parse_hello(hello_xml, &use_11, &caps) != 0) {
        tul_secure_wipe(hello_xml, 32768U);
        free(hello_xml);
        snprintf(out, out_cap, "{\"error\":\"invalid peer NETCONF hello\"}");
        goto cleanup;
    }
    tul_secure_wipe(hello_xml, 32768U);
    free(hello_xml);

    if (strcmp(op, "capabilities") == 0) {
        char e_host[300];
        tul_json_escape(host, e_host, sizeof(e_host));
        snprintf(out, out_cap,
                 "{\"host\":\"%s\",\"port\":%d,\"framing\":\"%s\",\"capabilities_count\":%d}",
                 e_host, port_num, use_11 ? "rfc6242-1.1-chunked" : "rfc6242-1.0-eom", caps);
        rc = 0;
    } else {
        flen = use_11 ? tul_netconf_frame_11(rpc_xml, framed, sizeof(framed))
                      : tul_netconf_frame_10(rpc_xml, framed, sizeof(framed));
        if (flen <= 0 || libssh2_channel_write(ch, framed, (size_t)flen) != flen) {
            snprintf(out, out_cap, "{\"error\":\"failed to send NETCONF RPC\"}");
            goto cleanup;
        }
        ssize_t rbytes = read_until_frame(ch, use_11, raw, 32768U);
        if (rbytes <= 0) {
            snprintf(out, out_cap, "{\"error\":\"failed to read NETCONF rpc-reply\"}");
            goto cleanup;
        }
        int ulen = use_11 ? tul_netconf_unframe_11(raw, (size_t)rbytes, out, out_cap)
                          : tul_netconf_unframe_10(raw, (size_t)rbytes, out, out_cap);
        if (ulen <= 0) {
            snprintf(out, out_cap, "{\"error\":\"failed to unframe NETCONF rpc-reply\"}");
            goto cleanup;
        }
        tul_redact_secrets(out);
        rc = 0;
    }

    /* Best-effort graceful <close-session/> */
    const char *close_rpc =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<rpc message-id=\"999\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><close-session/></rpc>";
    flen = use_11 ? tul_netconf_frame_11(close_rpc, framed, sizeof(framed))
                  : tul_netconf_frame_10(close_rpc, framed, sizeof(framed));
    if (flen > 0) {
        (void)libssh2_channel_write(ch, framed, (size_t)flen);
    }

cleanup:
    if (raw) {
        tul_secure_wipe(raw, 32768U);
        free(raw);
    }
    tul_secure_wipe(&kbd_ctx, sizeof(kbd_ctx));
    if (ch) {
        libssh2_channel_send_eof(ch);
        libssh2_channel_close(ch);
        libssh2_channel_free(ch);
    }
    libssh2_session_disconnect(sess, "tul-netshell done");
    libssh2_session_free(sess);
    close(sock);
    libssh2_exit();
    return rc;
}

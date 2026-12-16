// clearenv(), memfd_create(), and close_range() are GNU extensions exposed by
// _GNU_SOURCE, which is defined globally via meson.build.

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <syslog.h>
#include <systemd/sd-journal.h>
#include <time.h>
#include <unistd.h>

#include "forward.h"
#include "notify.h"
#include "ps_cleanup.h"
#include "utils.h"

// --- JSON escaping ---
//
// RFC 8259 §7 requires escaping for `"`, `\`, and the control range 0x00–0x1F.
// Upstream sanitize_string() already replaces control bytes with `?`, but we
// escape them defensively here too: a sanitization regression must not be
// able to inject raw control characters into an alert payload.

// Decode the UTF-8 sequence at p. Returns its length (1-4) and stores the
// code point, or returns 0 if the bytes are not well-formed UTF-8 (stray
// continuation byte, truncated or overlong sequence, surrogate, or a value
// above U+10FFFF). Never reads past a NUL: a NUL is not a continuation byte.
static int utf8_decode(const unsigned char *p, uint32_t *cp) {
    unsigned char c = p[0];
    int n;
    uint32_t v;
    uint32_t min;

    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        v = c & 0x1Fu;
        min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        v = c & 0x0Fu;
        min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        v = c & 0x07u;
        min = 0x10000;
    } else {
        return 0;
    }
    for (int k = 1; k < n; k++) {
        if ((p[k] & 0xC0) != 0x80)
            return 0;
        v = (v << 6) | (p[k] & 0x3Fu);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
        return 0;
    *cp = v;
    return n;
}

// Escape src as the content of a JSON string. Bytes that are not well-formed
// UTF-8 become '?': a body with invalid UTF-8 is rejected outright by the
// chat APIs and by strict JSON parsers, which would let one crafted field
// suppress the whole alert. If truncated is non-NULL it is set to 1 when src
// did not fit; the output is always a valid, terminated (shorter) string.
static size_t json_escape_ex(const char *src, char *dst, size_t dst_len,
                             int *truncated) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0;
    size_t j = 0;
    if (truncated)
        *truncated = 0;
    if (dst_len == 0) {
        if (truncated)
            *truncated = 1;
        return 0;
    }
    while (src[i]) {
        if (j + 6 >= dst_len) {
            if (truncated)
                *truncated = 1;
            break;
        }
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x80) {
            uint32_t cp;
            int n = utf8_decode((const unsigned char *)src + i, &cp);
            if (n == 0) {
                dst[j++] = '?';
                i++;
            } else {
                memcpy(dst + j, src + i, (size_t)n);
                j += (size_t)n;
                i += (size_t)n;
            }
            continue;
        }
        switch (c) {
        case '"':
            dst[j++] = '\\';
            dst[j++] = '"';
            break;
        case '\\':
            dst[j++] = '\\';
            dst[j++] = '\\';
            break;
        case '\b':
            dst[j++] = '\\';
            dst[j++] = 'b';
            break;
        case '\f':
            dst[j++] = '\\';
            dst[j++] = 'f';
            break;
        case '\n':
            dst[j++] = '\\';
            dst[j++] = 'n';
            break;
        case '\r':
            dst[j++] = '\\';
            dst[j++] = 'r';
            break;
        case '\t':
            dst[j++] = '\\';
            dst[j++] = 't';
            break;
        default:
            if (c < 0x20) {
                dst[j++] = '\\';
                dst[j++] = 'u';
                dst[j++] = '0';
                dst[j++] = '0';
                dst[j++] = hex[(c >> 4) & 0xF];
                dst[j++] = hex[c & 0xF];
            } else {
                dst[j++] = (char)c;
            }
            break;
        }
        i++;
    }
    dst[j] = '\0';
    return j;
}

static size_t json_escape(const char *src, char *dst, size_t dst_len) {
    return json_escape_ex(src, dst, dst_len, NULL);
}

// --- Truncation-safe snprintf ---
//
// snprintf returns the would-be length, so n >= size means the result was
// truncated. Truncated alerts are dropped: sending a partial JSON body or a
// half-formed URL is worse than silently doing nothing, and validated config
// values mean truncation only happens on logic bugs.

#define PS_FMT_OK(buf, fmt, ...)                                   \
    ({                                                             \
        int _n = snprintf((buf), sizeof(buf), (fmt), __VA_ARGS__); \
        (_n >= 0 && (size_t)_n < sizeof(buf));                     \
    })

// --- Curl invocation ---
//
// Secrets (webhook URLs, bearer tokens, Telegram bot tokens) MUST NOT appear
// in the curl child's argv: argv is exposed via /proc/<pid>/cmdline to every
// local user. We write a curl config file to a memfd and pass it to curl as
// "-K /dev/fd/<N>". The memfd has CLOEXEC cleared via dup2 so it survives
// execv; everything else is closed in the child before exec.
//
// TLS client-cert paths are not themselves secret (the file *contents* are,
// and stay on disk under the daemon's trust boundary), but we route them
// through the same memfd config so argv stays minimal and uniform.

typedef struct {
    const char *url;
    const char *auth_header; // optional
    const char *client_cert; // optional
    const char *client_key;  // optional, paired with client_cert
    const char *ca_bundle;   // optional
} curl_config_t;

static int build_secrets_memfd(const curl_config_t *cfg) {
    _cleanup_close_ int fd = memfd_create("pamsignal-curl", MFD_CLOEXEC);
    if (fd < 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: memfd_create failed: %m, dropping alert");
        return -1;
    }

    char buf[4096];
    int n = snprintf(buf, sizeof(buf), "url = \"%s\"\n", cfg->url);
    if (n < 0 || (size_t)n >= sizeof(buf))
        return -1;

    if (cfg->auth_header) {
        int m = snprintf(buf + n, sizeof(buf) - (size_t)n, "header = \"%s\"\n",
                         cfg->auth_header);
        if (m < 0 || (size_t)n + (size_t)m >= sizeof(buf))
            return -1;
        n += m;
    }
    if (cfg->client_cert) {
        int m = snprintf(buf + n, sizeof(buf) - (size_t)n, "cert = \"%s\"\n",
                         cfg->client_cert);
        if (m < 0 || (size_t)n + (size_t)m >= sizeof(buf))
            return -1;
        n += m;
    }
    if (cfg->client_key) {
        int m = snprintf(buf + n, sizeof(buf) - (size_t)n, "key = \"%s\"\n",
                         cfg->client_key);
        if (m < 0 || (size_t)n + (size_t)m >= sizeof(buf))
            return -1;
        n += m;
    }
    if (cfg->ca_bundle) {
        int m = snprintf(buf + n, sizeof(buf) - (size_t)n, "cacert = \"%s\"\n",
                         cfg->ca_bundle);
        if (m < 0 || (size_t)n + (size_t)m >= sizeof(buf))
            return -1;
        n += m;
    }

    ssize_t total = 0;
    while (total < n) {
        ssize_t w = write(fd, buf + total, (size_t)(n - total));
        if (w < 0)
            return -1;
        total += w;
    }
    if (lseek(fd, 0, SEEK_SET) < 0)
        return -1;

    /* Ownership transfer: the caller will dup2 and manage lifetime.
     * Disarm _cleanup_close_; the store is read by ps_closep through
     * __attribute__((cleanup)), which clang-analyzer cannot see.
     */
    int ret = fd;
    // NOLINTNEXTLINE(clang-analyzer-deadcode.DeadStores)
    fd = -1;
    return ret;
}

// --test-alert support. Normal dispatch is fire-and-forget; in sync mode the
// parent waits for each curl child and records its exit code here so the
// operator gets a per-channel verdict. PS_SYNC_NOT_RUN means no curl was
// started for the channel (alert dropped before the fork).
#define PS_SYNC_NOT_RUN (-1)

static int sync_dispatch = 0;
static int sync_result = PS_SYNC_NOT_RUN;

// How a curl child is run.
typedef enum {
    PS_CURL_ASYNC,   // alert: fire-and-forget, retried, lifetime capped
    PS_CURL_TEST,    // --test-alert: HTTP errors fail, body to /dev/null
    PS_CURL_FORWARD, // forwarder: body to /dev/null, headers to stdout
} ps_curl_mode_t;

// Fire-and-forget alerts retry what curl calls transient (a timeout, a
// refused connection, HTTP 408, 429, 500, 502, 503, 504), never a 4xx such
// as a wrong token. curl stops starting new attempts after
// PS_CURL_RETRY_MAX_SEC. curl 7.88 also skips a Retry-After beyond that,
// but curl 7.68 (Ubuntu 20.04) sleeps for it, even an hour, so the child
// also gets an alarm: no alert child outlives PS_CURL_LIFETIME_SEC,
// and a down receiver cannot fill the RLIMIT_NPROC cap with sleeping
// children. The alarm survives execv and SIGALRM kills curl.
#define PS_CURL_TIMEOUT_SEC   10
#define PS_CURL_RETRIES       3
#define PS_CURL_RETRY_MAX_SEC 60
#define PS_CURL_LIFETIME_SEC  (PS_CURL_RETRY_MAX_SEC + 2 * PS_CURL_TIMEOUT_SEC)
#define PS_STR_(x)            #x
#define PS_STR(x)             PS_STR_(x)
#define PS_CURL_ARGV_MAX      32

// Fills argv (PS_CURL_ARGV_MAX entries) for one curl run and returns the
// number of arguments, NULL-terminated. fdpath names the secrets config;
// body is the JSON payload.
static int ps_curl_argv(char **argv, ps_curl_mode_t mode, char *fdpath,
                        char *body) {
    int argc = 0;
    argv[argc++] = "curl";
    argv[argc++] = "-s";
    argv[argc++] = "-S";
    // Drop the response body in every mode. The child inherits the
    // daemon's stdout, which systemd sends to the journal, so a body would
    // land there as an unstructured entry (or on the operator's terminal
    // under --test-alert). Errors still reach stderr through -S.
    argv[argc++] = "-o";
    argv[argc++] = "/dev/null";
    if (mode == PS_CURL_TEST) {
        // --test-alert: make an HTTP error status (bad token, revoked
        // webhook) a non-zero exit.
        argv[argc++] = "-f";
    } else if (mode == PS_CURL_FORWARD) {
        // Forwarder: write the response headers (status line, Retry-After)
        // to stdout for ps_parse_http_headers. It retries on its own, with
        // the journal as the queue.
        argv[argc++] = "-D";
        argv[argc++] = "-";
    } else {
        argv[argc++] = "--retry";
        argv[argc++] = PS_STR(PS_CURL_RETRIES);
        argv[argc++] = "--retry-connrefused";
        argv[argc++] = "--retry-max-time";
        argv[argc++] = PS_STR(PS_CURL_RETRY_MAX_SEC);
    }
    argv[argc++] = "--max-time";
    argv[argc++] = PS_STR(PS_CURL_TIMEOUT_SEC);
    argv[argc++] = "--proto";
    argv[argc++] = "=https";
    argv[argc++] = "--proto-redir";
    argv[argc++] = "=https";
    argv[argc++] = "-H";
    argv[argc++] = "Content-Type: application/json";
    argv[argc++] = "-K";
    argv[argc++] = fdpath;
    argv[argc++] = "-d";
    argv[argc++] = body;
    argv[argc] = NULL;
    return argc;
}

// Makes fd available as target across execv. dup2 clears FD_CLOEXEC on the
// copy, but does nothing when fd already is target: the memfd is created
// with MFD_CLOEXEC and can be handed out as fd 9 itself, so clear the flag
// explicitly in that case. Returns 0 or -1.
static int keep_fd_at(int fd, int target) {
    if (fd != target)
        return dup2(fd, target) < 0 ? -1 : 0;
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) < 0 ? -1 : 0;
}

// Forks and execs curl with the secrets memfd at fd 9. out_fd >= 0 becomes
// the child's stdout. Returns the child PID, or -1 when fork failed. The
// caller keeps ownership of memfd and out_fd.
static pid_t spawn_curl(int memfd, char *body, ps_curl_mode_t mode,
                        int out_fd) {
    pid_t pid = fork();
    if (pid < 0) {
        sd_journal_print(LOG_WARNING, "pamsignal: fork failed for alert");
        return -1;
    }
    if (pid > 0)
        return pid;

    // Child: the response headers go to out_fd (forwarder only).
    if (out_fd >= 0 && keep_fd_at(out_fd, STDOUT_FILENO) < 0)
        _exit(127);

    // Pin memfd at fd 9 so curl inherits it across execv.
    const int target_fd = 9;
    if (memfd >= 0 && keep_fd_at(memfd, target_fd) < 0) {
        _exit(127);
    }

    // Close every other inherited fd (journal stream, pidfile, pipe ends,
    // etc.). close_range avoids the RLIMIT_NOFILE>1024 leak hazard of a
    // manual loop. We split into two ranges so we keep target_fd. Fall back
    // to a bounded loop if the kernel doesn't have close_range (Linux <5.9).
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3, (unsigned)target_fd - 1, 0) != 0 &&
        errno == ENOSYS) {
        for (int fd = 3; fd < target_fd; fd++)
            close(fd);
    }
    if (syscall(SYS_close_range, (unsigned)target_fd + 1, ~0U, 0) != 0 &&
        errno == ENOSYS) {
        for (int fd = target_fd + 1; fd < 1024; fd++)
            close(fd);
    }
#else
    for (int fd = 3; fd < 1024; fd++) {
        if (fd == target_fd)
            continue;
        close(fd);
    }
#endif

    // Reset signal handlers inherited from the parent.
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGALRM, SIG_DFL);
    if (mode == PS_CURL_ASYNC)
        alarm(PS_CURL_LIFETIME_SEC);

    // Sanitize the environment so a tampered PATH or LD_PRELOAD cannot
    // redirect the curl invocation.
    clearenv();
    setenv("PATH", "/usr/bin:/bin", 1);

    char fdpath[32];
    snprintf(fdpath, sizeof(fdpath), "/dev/fd/%d", target_fd);

    char *argv[PS_CURL_ARGV_MAX];
    (void)ps_curl_argv(argv, mode, fdpath, body);

    // Absolute path: avoid PATH search even though we just sanitized PATH.
    execv("/usr/bin/curl", argv);
    _exit(127);
}

// Waits for a curl child. Returns its exit code, or 128 when it was killed
// by a signal or could not be reaped, so it is never mistaken for 0.
static int wait_curl(pid_t pid) {
    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    return (w == pid && WIFEXITED(status)) ? WEXITSTATUS(status) : 128;
}

static void fire_curl(int raw_memfd, char *body) {
    _cleanup_close_ int memfd =
        raw_memfd; /* RAII close on all function exits (parent path) */
    pid_t pid = spawn_curl(memfd, body,
                           sync_dispatch ? PS_CURL_TEST : PS_CURL_ASYNC, -1);
    if (pid < 0)
        return; /* memfd closed automatically by _cleanup_close_ */

    if (sync_dispatch) {
        sync_result = wait_curl(pid);
        return;
    }
    // Parent: fire-and-forget; SIGCHLD is set to SIG_IGN | SA_NOCLDWAIT so
    // the kernel reaps the child.
    // memfd is closed automatically by the _cleanup_close_ parameter.
}

static void post_alert(const curl_config_t *cc, char *body) {
    int memfd = build_secrets_memfd(cc);
    if (memfd < 0)
        return;
    fire_curl(memfd, body); /* ownership transferred; closed inside fire_curl
                               via local _cleanup_close_ */
}

// Returns 1 when the daemon itself posts to the custom webhook. In journal
// mode (webhook_delivery = journal) pamsignal --forward posts every event
// from the journal instead, so the daemon only writes the journal.
static int webhook_direct(const ps_config_t *cfg) {
    return cfg->webhook_url[0] != '\0' &&
           cfg->webhook_delivery == PS_WEBHOOK_DIRECT;
}

static curl_config_t webhook_curl_config(const ps_config_t *cfg) {
    return (curl_config_t){
        .url = cfg->webhook_url,
        .auth_header =
            cfg->webhook_auth_header[0] ? cfg->webhook_auth_header : NULL,
        .client_cert =
            cfg->webhook_client_cert[0] ? cfg->webhook_client_cert : NULL,
        .client_key =
            cfg->webhook_client_key[0] ? cfg->webhook_client_key : NULL,
        .ca_bundle = cfg->webhook_ca_bundle[0] ? cfg->webhook_ca_bundle : NULL,
    };
}

// --- Message formatting ---
//
// Output format follows Elastic Common Schema (ECS) conventions:
//   - chat text: severity-prefixed key=value pairs in a fixed field order
//   - JSON webhook: nested ECS objects (event.*, host.*, user.*, source.*,
//     service.*, process.*) plus pamsignal.* for vendor-specific fields
//
// Field order in chat text is intentional: severity → action → identity
// → location → metadata → pid → ts. PID is placed immediately before ts so
// `kill <pid>` is an easy copy-paste from any alert message.

static void format_event_text(const ps_config_t *cfg,
                              const ps_pam_event_t *event, char *buf,
                              size_t len) {
    char timebuf[32];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));

    const char *severity = ps_event_severity_label(event->type);
    const char *action = ps_event_action_str(event->type);

    char context[256] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(context, sizeof(context), " provider=%s service_name=%s",
                     cfg->provider, cfg->service_name);
        } else if (cfg->provider[0]) {
            snprintf(context, sizeof(context), " provider=%s", cfg->provider);
        } else {
            snprintf(context, sizeof(context), " service_name=%s",
                     cfg->service_name);
        }
    }

    if (event->type == PS_EVENT_SESSION_OPEN ||
        event->type == PS_EVENT_SESSION_CLOSE) {
        // actor= (who ran sudo/su) sits right after the user it became.
        char actor[80] = "";
        if (event->actor[0])
            snprintf(actor, sizeof(actor), " actor=%s", event->actor);
        snprintf(
            buf, len, "%s auth.%s user=%s%s host=%s service=%s pid=%d ts=%s%s",
            severity, action, event->username, actor, event->hostname,
            ps_service_str(event->service), (int)event->pid, timebuf, context);
    } else {
        // key= (the public key's fingerprint) sits right after auth=.
        char key[PS_SSH_KEY_FP_MAX + PS_SSH_KEY_TYPE_MAX + 24] = "";
        if (event->ssh_key_fingerprint[0])
            snprintf(key, sizeof(key), " key=%s key_type=%s",
                     event->ssh_key_fingerprint, event->ssh_key_type);
        snprintf(buf, len,
                 "%s auth.%s user=%s src=%s:%d host=%s service=%s "
                 "auth=%s%s pid=%d ts=%s%s",
                 severity, action, event->username, event->source_ip,
                 event->port, event->hostname, ps_service_str(event->service),
                 ps_auth_method_str(event->auth_method), key, (int)event->pid,
                 timebuf, context);
    }
}

static void format_brute_text(const ps_config_t *cfg, const char *ip,
                              int attempts, int window, const char *user,
                              const char *host, uint64_t ts, pid_t last_pid,
                              char *buf, size_t len) {
    char timebuf[32];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));

    char context[256] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(context, sizeof(context), " provider=%s service_name=%s",
                     cfg->provider, cfg->service_name);
        } else if (cfg->provider[0]) {
            snprintf(context, sizeof(context), " provider=%s", cfg->provider);
        } else {
            snprintf(context, sizeof(context), " service_name=%s",
                     cfg->service_name);
        }
    }

    snprintf(buf, len,
             "[ALERT]  auth.brute_force_detected src=%s attempts=%d "
             "window=%ds user=%s host=%s pid=%d ts=%s%s",
             ip, attempts, window, user, host, (int)last_pid, timebuf, context);
}

// Render ECS event.id as the first key of the "event" object, comma
// included, or nothing. IDs are hex digits, letters and dashes (see
// ps_event_id_from_cursor); anything else, an over-long ID, or a result that
// would not fit buf is left out rather than escaped or shortened, because a
// changed ID could match another event's.
static void format_event_id_json(const char *event_id, char *buf, size_t len) {
    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    if (!event_id || event_id[0] == '\0')
        return;

    size_t n = 0;
    for (; event_id[n] != '\0'; n++) {
        unsigned char c = (unsigned char)event_id[n];
        if (n + 1 >= PS_EVENT_ID_MAX ||
            !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-'))
            return;
    }

    static const char head[] = "\"id\":\"";
    static const char tail[] = "\",";
    size_t head_len = sizeof(head) - 1;
    size_t tail_len = sizeof(tail) - 1;
    if (head_len + n + tail_len >= len)
        return;
    memcpy(buf, head, head_len);
    memcpy(buf + head_len, event_id, n);
    memcpy(buf + head_len + n, tail, tail_len + 1);
}

// Render ",\"ssh_key\":{\"type\":...,\"fingerprint\":...}" for the
// pamsignal object, or nothing when the event names no key. Both values were
// checked character by character by the parser; they are escaped anyway,
// since the forwarder fills them from journal fields.
static void format_ssh_key_json(const ps_pam_event_t *event, char *buf,
                                size_t len) {
    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    if (!event->ssh_key_fingerprint[0])
        return;
    char esc_type[2 * PS_SSH_KEY_TYPE_MAX];
    char esc_fp[2 * PS_SSH_KEY_FP_MAX];
    json_escape(event->ssh_key_type, esc_type, sizeof(esc_type));
    json_escape(event->ssh_key_fingerprint, esc_fp, sizeof(esc_fp));
    int n = snprintf(buf, len,
                     ",\"ssh_key\":{\"type\":\"%s\",\"fingerprint\":\"%s\"}",
                     esc_type, esc_fp);
    if (n < 0 || (size_t)n >= len)
        buf[0] = '\0';
}

static void format_event_json(const ps_config_t *cfg,
                              const ps_pam_event_t *event, char *buf,
                              size_t len) {
    char timebuf[32];
    char esc_user[128], esc_host[512];
    char id_json[PS_EVENT_ID_MAX + 8];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(event->username, esc_user, sizeof(esc_user));
    json_escape(event->hostname, esc_host, sizeof(esc_host));
    format_event_id_json(event->event_id, id_json, sizeof(id_json));

    char labels_json[320] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        char esc_prov[128] = "", esc_srv[128] = "";
        json_escape(cfg->provider, esc_prov, sizeof(esc_prov));
        json_escape(cfg->service_name, esc_srv, sizeof(esc_srv));
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(
                labels_json, sizeof(labels_json),
                ",\"labels\":{\"provider\":\"%s\",\"service_name\":\"%s\"}",
                esc_prov, esc_srv);
        } else if (cfg->provider[0]) {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"provider\":\"%s\"}", esc_prov);
        } else {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"service_name\":\"%s\"}", esc_srv);
        }
    }

    // ECS event.category is an array. For session events it's
    // ["authentication","session"]; for login events ["authentication"].
    const char *category_array = (event->type == PS_EVENT_SESSION_OPEN ||
                                  event->type == PS_EVENT_SESSION_CLOSE)
                                     ? "[\"authentication\",\"session\"]"
                                     : "[\"authentication\"]";

    if (event->type == PS_EVENT_SESSION_OPEN ||
        event->type == PS_EVENT_SESSION_CLOSE) {
        // pamsignal.actor (who ran sudo/su) is added only when known.
        // user.name keeps meaning the session's user so existing consumers
        // see no change.
        char actor_json[160] = "";
        if (event->actor[0]) {
            char esc_actor[128];
            json_escape(event->actor, esc_actor, sizeof(esc_actor));
            snprintf(actor_json, sizeof(actor_json), ",\"actor\":\"%s\"",
                     esc_actor);
        }
        snprintf(
            buf, len,
            "{\"@timestamp\":\"%s\","
            "\"event\":{%s\"action\":\"%s\",\"category\":%s,"
            "\"kind\":\"%s\",\"outcome\":\"%s\",\"severity\":%d,"
            "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
            "\"host\":{\"hostname\":\"%s\"},"
            "\"user\":{\"name\":\"%s\"},"
            "\"service\":{\"name\":\"%s\"},"
            "\"process\":{\"pid\":%d,\"user\":{\"id\":\"%d\"}},"
            "\"pamsignal\":{\"event_type\":\"%s\"%s}%s}",
            timebuf, id_json, ps_event_action_str(event->type), category_array,
            ps_event_kind_str(event->type), ps_event_outcome_str(event->type),
            ps_event_severity_num(event->type), esc_host, esc_user,
            ps_service_str(event->service), (int)event->pid, (int)event->uid,
            ps_event_type_str(event->type), actor_json, labels_json);
    } else {
        char key_json[2 * (PS_SSH_KEY_FP_MAX + PS_SSH_KEY_TYPE_MAX) + 64] = "";
        format_ssh_key_json(event, key_json, sizeof(key_json));
        snprintf(
            buf, len,
            "{\"@timestamp\":\"%s\","
            "\"event\":{%s\"action\":\"%s\",\"category\":%s,"
            "\"kind\":\"%s\",\"outcome\":\"%s\",\"severity\":%d,"
            "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
            "\"host\":{\"hostname\":\"%s\"},"
            "\"user\":{\"name\":\"%s\"},"
            "\"service\":{\"name\":\"%s\"},"
            "\"source\":{\"ip\":\"%s\",\"port\":%d},"
            "\"process\":{\"pid\":%d,\"user\":{\"id\":\"%d\"}},"
            "\"pamsignal\":{\"event_type\":\"%s\","
            "\"auth_method\":\"%s\"%s}%s}",
            timebuf, id_json, ps_event_action_str(event->type), category_array,
            ps_event_kind_str(event->type), ps_event_outcome_str(event->type),
            ps_event_severity_num(event->type), esc_host, esc_user,
            ps_service_str(event->service), event->source_ip, event->port,
            (int)event->pid, (int)event->uid, ps_event_type_str(event->type),
            ps_auth_method_str(event->auth_method), key_json, labels_json);
    }
}

static void format_local_brute_text(const ps_config_t *cfg,
                                    ps_service_t service, const char *actor,
                                    const char *target, int attempts,
                                    int window, const char *host, uint64_t ts,
                                    pid_t last_pid, char *buf, size_t len) {
    char timebuf[32];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));

    char context[256] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(context, sizeof(context), " provider=%s service_name=%s",
                     cfg->provider, cfg->service_name);
        } else if (cfg->provider[0]) {
            snprintf(context, sizeof(context), " provider=%s", cfg->provider);
        } else {
            snprintf(context, sizeof(context), " service_name=%s",
                     cfg->service_name);
        }
    }

    snprintf(buf, len,
             "[ALERT]  auth.brute_force_detected actor=%s target=%s "
             "attempts=%d window=%ds service=%s host=%s pid=%d ts=%s%s",
             actor, target, attempts, window, ps_service_str(service), host,
             (int)last_pid, timebuf, context);
}

static void format_local_brute_json(const ps_config_t *cfg,
                                    const char *event_id, ps_service_t service,
                                    const char *actor, const char *target,
                                    int attempts, int window, const char *host,
                                    uint64_t ts, pid_t last_pid, char *buf,
                                    size_t len) {
    char timebuf[32];
    char esc_actor[128], esc_target[128], esc_host[512];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));
    json_escape(actor, esc_actor, sizeof(esc_actor));
    json_escape(target, esc_target, sizeof(esc_target));
    json_escape(host, esc_host, sizeof(esc_host));
    char id_json[PS_EVENT_ID_MAX + 8];
    format_event_id_json(event_id, id_json, sizeof(id_json));

    char labels_json[320] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        char esc_prov[128] = "", esc_srv[128] = "";
        json_escape(cfg->provider, esc_prov, sizeof(esc_prov));
        json_escape(cfg->service_name, esc_srv, sizeof(esc_srv));
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(
                labels_json, sizeof(labels_json),
                ",\"labels\":{\"provider\":\"%s\",\"service_name\":\"%s\"}",
                esc_prov, esc_srv);
        } else if (cfg->provider[0]) {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"provider\":\"%s\"}", esc_prov);
        } else {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"service_name\":\"%s\"}", esc_srv);
        }
    }

    // ECS: user.name = actor, user.target.name = the elevation target. No
    // source.* (no remote endpoint for a pure-local elevation attempt).
    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{%s\"action\":\"brute_force_detected\","
             "\"category\":[\"authentication\",\"intrusion_detection\"],"
             "\"kind\":\"alert\",\"outcome\":\"unknown\","
             "\"severity\":8,\"module\":\"pamsignal\","
             "\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"user\":{\"name\":\"%s\",\"target\":{\"name\":\"%s\"}},"
             "\"service\":{\"name\":\"%s\"},"
             "\"process\":{\"pid\":%d},"
             "\"pamsignal\":{\"event_type\":\"BRUTE_FORCE_DETECTED\","
             "\"attempts\":%d,\"window_sec\":%d}%s}",
             timebuf, id_json, esc_host, esc_actor, esc_target,
             ps_service_str(service), (int)last_pid, attempts, window,
             labels_json);
}

static void format_brute_json(const ps_config_t *cfg, const char *event_id,
                              const char *ip, int attempts, int window,
                              const char *user, const char *host, uint64_t ts,
                              pid_t last_pid, char *buf, size_t len) {
    char timebuf[32];
    char esc_user[128], esc_host[512];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));
    json_escape(user, esc_user, sizeof(esc_user));
    json_escape(host, esc_host, sizeof(esc_host));
    char id_json[PS_EVENT_ID_MAX + 8];
    format_event_id_json(event_id, id_json, sizeof(id_json));

    char labels_json[320] = "";
    if (cfg->provider[0] || cfg->service_name[0]) {
        char esc_prov[128] = "", esc_srv[128] = "";
        json_escape(cfg->provider, esc_prov, sizeof(esc_prov));
        json_escape(cfg->service_name, esc_srv, sizeof(esc_srv));
        if (cfg->provider[0] && cfg->service_name[0]) {
            snprintf(
                labels_json, sizeof(labels_json),
                ",\"labels\":{\"provider\":\"%s\",\"service_name\":\"%s\"}",
                esc_prov, esc_srv);
        } else if (cfg->provider[0]) {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"provider\":\"%s\"}", esc_prov);
        } else {
            snprintf(labels_json, sizeof(labels_json),
                     ",\"labels\":{\"service_name\":\"%s\"}", esc_srv);
        }
    }

    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{%s\"action\":\"brute_force_detected\","
             "\"category\":[\"authentication\",\"intrusion_detection\"],"
             "\"kind\":\"alert\",\"outcome\":\"unknown\","
             "\"severity\":8,\"module\":\"pamsignal\","
             "\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"user\":{\"name\":\"%s\"},"
             "\"source\":{\"ip\":\"%s\"},"
             "\"process\":{\"pid\":%d},"
             "\"pamsignal\":{\"event_type\":\"BRUTE_FORCE_DETECTED\","
             "\"attempts\":%d,\"window_sec\":%d}%s}",
             timebuf, id_json, esc_host, esc_user, ip, (int)last_pid, attempts,
             window, labels_json);
}

// Render the optional provider / service_name tags as a " key=value" suffix
// for chat text. Leaves buf empty when neither tag is configured.
static void format_context_text(const ps_config_t *cfg, char *buf, size_t len) {
    buf[0] = '\0';
    if (cfg->provider[0] && cfg->service_name[0]) {
        snprintf(buf, len, " provider=%s service_name=%s", cfg->provider,
                 cfg->service_name);
    } else if (cfg->provider[0]) {
        snprintf(buf, len, " provider=%s", cfg->provider);
    } else if (cfg->service_name[0]) {
        snprintf(buf, len, " service_name=%s", cfg->service_name);
    }
}

// Render the same tags as a `,"labels":{...}` JSON fragment.
static void format_labels_json(const ps_config_t *cfg, char *buf, size_t len) {
    buf[0] = '\0';
    char esc_prov[128] = "", esc_srv[128] = "";
    json_escape(cfg->provider, esc_prov, sizeof(esc_prov));
    json_escape(cfg->service_name, esc_srv, sizeof(esc_srv));
    if (cfg->provider[0] && cfg->service_name[0]) {
        snprintf(buf, len,
                 ",\"labels\":{\"provider\":\"%s\",\"service_name\":\"%s\"}",
                 esc_prov, esc_srv);
    } else if (cfg->provider[0]) {
        snprintf(buf, len, ",\"labels\":{\"provider\":\"%s\"}", esc_prov);
    } else if (cfg->service_name[0]) {
        snprintf(buf, len, ",\"labels\":{\"service_name\":\"%s\"}", esc_srv);
    }
}

static void format_login_after_failures_text(const ps_config_t *cfg,
                                             const ps_pam_event_t *event,
                                             int failures, int window,
                                             char *buf, size_t len) {
    char timebuf[32];
    char context[256];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));
    format_context_text(cfg, context, sizeof(context));

    snprintf(buf, len,
             "[CRIT]   auth.login_after_failures user=%s src=%s:%d "
             "failures=%d window=%ds host=%s service=%s auth=%s pid=%d "
             "ts=%s%s",
             event->username, event->source_ip, event->port, failures, window,
             event->hostname, ps_service_str(event->service),
             ps_auth_method_str(event->auth_method), (int)event->pid, timebuf,
             context);
}

static void format_login_after_failures_json(const ps_config_t *cfg,
                                             const char *event_id,
                                             const ps_pam_event_t *event,
                                             int failures, int window,
                                             char *buf, size_t len) {
    char timebuf[32];
    char esc_user[128], esc_host[512];
    // 2 x 127 escaped bytes plus the fixed JSON scaffolding: 256 could
    // truncate mid-string and emit malformed JSON for quote-heavy tags.
    char labels_json[320];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(event->username, esc_user, sizeof(esc_user));
    json_escape(event->hostname, esc_host, sizeof(esc_host));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    char id_json[PS_EVENT_ID_MAX + 8];
    format_event_id_json(event_id, id_json, sizeof(id_json));

    // event.outcome is "success" (the login itself succeeded); event.kind
    // "alert" plus the intrusion_detection category mark it as a detection.
    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{%s\"action\":\"login_after_failures\","
             "\"category\":[\"authentication\",\"intrusion_detection\"],"
             "\"kind\":\"alert\",\"outcome\":\"success\","
             "\"severity\":9,\"module\":\"pamsignal\","
             "\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"user\":{\"name\":\"%s\"},"
             "\"service\":{\"name\":\"%s\"},"
             "\"source\":{\"ip\":\"%s\",\"port\":%d},"
             "\"process\":{\"pid\":%d},"
             "\"pamsignal\":{\"event_type\":\"LOGIN_AFTER_FAILURES\","
             "\"auth_method\":\"%s\",\"failures\":%d,\"window_sec\":%d}%s}",
             timebuf, id_json, esc_host, esc_user,
             ps_service_str(event->service), event->source_ip, event->port,
             (int)event->pid, ps_auth_method_str(event->auth_method), failures,
             window, labels_json);
}

// --- Fail2Ban ---

// ",\"banned_at\":\"...\"" style fragment for a realtime stamp, or nothing
// when the time is unknown (0).
static void format_time_field(const char *name, uint64_t usec, char *buf,
                              size_t len) {
    buf[0] = '\0';
    if (usec == 0)
        return;
    char timebuf[32];
    ps_format_timestamp(usec, timebuf, sizeof(timebuf));
    int n = snprintf(buf, len, ",\"%s\":\"%s\"", name, timebuf);
    if (n < 0 || (size_t)n >= len)
        buf[0] = '\0';
}

static void format_f2b_json(const ps_config_t *cfg, const ps_f2b_event_t *ev,
                            const char *event_id, const char *hostname,
                            uint64_t timestamp_usec, char *buf, size_t len) {
    char timebuf[32];
    char esc_host[512], esc_jail[2 * PS_F2B_JAIL_MAX],
        esc_ip[2 * PS_F2B_IP_MAX];
    char labels_json[320];
    char id_json[PS_EVENT_ID_MAX + 8];
    ps_format_timestamp(timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(hostname ? hostname : "", esc_host, sizeof(esc_host));
    json_escape(ev->jail, esc_jail, sizeof(esc_jail));
    json_escape(ev->ip, esc_ip, sizeof(esc_ip));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    format_event_id_json(event_id, id_json, sizeof(id_json));

    // failures and bantime_sec only when the action reported them;
    // bantime_sec -1 is a permanent ban.
    char extra[96] = "";
    if (ev->action == PS_F2B_BAN) {
        size_t pos = 0;
        int n = 0;
        if (ev->failures >= 0)
            n = snprintf(extra, sizeof(extra), ",\"failures\":%d",
                         ev->failures);
        if (n > 0)
            pos = (size_t)n;
        if (ev->bantime_sec != PS_F2B_BANTIME_UNKNOWN && pos < sizeof(extra))
            snprintf(extra + pos, sizeof(extra) - pos, ",\"bantime_sec\":%lld",
                     ev->bantime_sec);
        pos = strlen(extra);
        if (pos < sizeof(extra))
            snprintf(extra + pos, sizeof(extra) - pos, ",\"restored\":%s",
                     ev->restored ? "true" : "false");
    }

    int ban = ev->action == PS_F2B_BAN;
    int n = snprintf(
        buf, len,
        "{\"@timestamp\":\"%s\","
        "\"event\":{%s\"action\":\"%s\","
        "\"category\":[\"network\",\"intrusion_detection\"],"
        "\"kind\":\"event\",\"outcome\":\"unknown\",\"severity\":3,"
        "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
        "\"host\":{\"hostname\":\"%s\"},"
        "\"source\":{\"ip\":\"%s\"},"
        "\"pamsignal\":{\"event_type\":\"%s\","
        "\"fail2ban\":{\"jail\":\"%s\"%s}}%s}",
        timebuf, id_json, ban ? "ip_banned" : "ip_unbanned", esc_host, esc_ip,
        ban ? "IP_BANNED" : "IP_UNBANNED", esc_jail, extra, labels_json);
    if (n < 0 || (size_t)n >= len)
        buf[0] = '\0';
}

// "2026-03-29T14:23:01+0000", or "unknown" for 0.
static void format_time_or_unknown(uint64_t usec, char *buf, size_t len) {
    if (usec == 0)
        snprintf(buf, len, "unknown");
    else
        ps_format_timestamp(usec, buf, len);
}

static void format_banned_login_text(const ps_config_t *cfg,
                                     const ps_pam_event_t *event,
                                     const ps_f2b_ban_info_t *ban, char *buf,
                                     size_t len) {
    char timebuf[32], banned[32], ended[48];
    char context[256];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));
    format_time_or_unknown(ban->banned_usec, banned, sizeof(banned));
    if (ban->still_banned)
        snprintf(ended, sizeof(ended), "active");
    else
        format_time_or_unknown(ban->ended_usec, ended, sizeof(ended));
    format_context_text(cfg, context, sizeof(context));
    char key[PS_SSH_KEY_FP_MAX + PS_SSH_KEY_TYPE_MAX + 24] = "";
    if (event->ssh_key_fingerprint[0])
        snprintf(key, sizeof(key), " key=%s key_type=%s",
                 event->ssh_key_fingerprint, event->ssh_key_type);

    snprintf(buf, len,
             "[CRIT]   auth.login_from_banned_ip user=%s src=%s:%d jail=%s "
             "banned=%s ban_end=%s host=%s service=%s auth=%s%s pid=%d "
             "ts=%s%s",
             event->username, event->source_ip, event->port, ban->jail, banned,
             ended, event->hostname, ps_service_str(event->service),
             ps_auth_method_str(event->auth_method), key, (int)event->pid,
             timebuf, context);
}

static void format_banned_login_json(const ps_config_t *cfg,
                                     const char *event_id,
                                     const ps_pam_event_t *event,
                                     const ps_f2b_ban_info_t *ban,
                                     int window_sec, char *buf, size_t len) {
    char timebuf[32];
    char esc_user[128], esc_host[512], esc_jail[2 * PS_F2B_JAIL_MAX];
    char labels_json[320];
    char id_json[PS_EVENT_ID_MAX + 8];
    char banned_json[64], ended_json[64];
    char key_json[2 * (PS_SSH_KEY_FP_MAX + PS_SSH_KEY_TYPE_MAX) + 64] = "";
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(event->username, esc_user, sizeof(esc_user));
    json_escape(event->hostname, esc_host, sizeof(esc_host));
    json_escape(ban->jail, esc_jail, sizeof(esc_jail));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    format_event_id_json(event_id, id_json, sizeof(id_json));
    format_time_field("banned_at", ban->banned_usec, banned_json,
                      sizeof(banned_json));
    format_time_field("ended_at", ban->still_banned ? 0 : ban->ended_usec,
                      ended_json, sizeof(ended_json));
    format_ssh_key_json(event, key_json, sizeof(key_json));

    int n = snprintf(
        buf, len,
        "{\"@timestamp\":\"%s\","
        "\"event\":{%s\"action\":\"login_from_banned_ip\","
        "\"category\":[\"authentication\",\"intrusion_detection\"],"
        "\"kind\":\"alert\",\"outcome\":\"success\","
        "\"severity\":9,\"module\":\"pamsignal\","
        "\"dataset\":\"pamsignal.events\"},"
        "\"host\":{\"hostname\":\"%s\"},"
        "\"user\":{\"name\":\"%s\"},"
        "\"service\":{\"name\":\"%s\"},"
        "\"source\":{\"ip\":\"%s\",\"port\":%d},"
        "\"process\":{\"pid\":%d},"
        "\"pamsignal\":{\"event_type\":\"LOGIN_FROM_BANNED_IP\","
        "\"auth_method\":\"%s\"%s,"
        "\"fail2ban\":{\"jail\":\"%s\"%s,\"still_banned\":%s%s,"
        "\"window_sec\":%d}}%s}",
        timebuf, id_json, esc_host, esc_user, ps_service_str(event->service),
        event->source_ip, event->port, (int)event->pid,
        ps_auth_method_str(event->auth_method), key_json, esc_jail, banned_json,
        ban->still_banned ? "true" : "false", ended_json, window_sec,
        labels_json);
    if (n < 0 || (size_t)n >= len)
        buf[0] = '\0';
}

// ECS JSON for a heartbeat. event.kind "state" marks it as a report on the
// daemon itself, not an authentication event.
static void format_heartbeat_json(const ps_config_t *cfg,
                                  const ps_heartbeat_t *hb, char *buf,
                                  size_t len) {
    char timebuf[32];
    char esc_host[512], esc_stream[80], esc_version[80];
    char labels_json[320];
    char id_json[PS_EVENT_ID_MAX + 8];
    ps_format_timestamp(hb->timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(hb->hostname ? hb->hostname : "", esc_host, sizeof(esc_host));
    json_escape(hb->stream ? hb->stream : "", esc_stream, sizeof(esc_stream));
    json_escape(hb->version ? hb->version : PAMSIGNAL_VERSION, esc_version,
                sizeof(esc_version));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    format_event_id_json(hb->event_id, id_json, sizeof(id_json));

    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{%s\"action\":\"heartbeat\","
             "\"category\":[\"process\"],\"kind\":\"state\","
             "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"pamsignal\":{\"event_type\":\"HEARTBEAT\","
             "\"version\":\"%s\",\"stream\":\"%s\","
             "\"last_sequence\":%" PRIu64 ",\"heartbeat_sec\":%d}%s}",
             timebuf, id_json, esc_host, esc_version, esc_stream,
             hb->last_sequence, hb->interval_sec, labels_json);
}

static void format_test_text(const ps_config_t *cfg, const char *host,
                             uint64_t ts, char *buf, size_t len) {
    char timebuf[32];
    char context[256];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));
    format_context_text(cfg, context, sizeof(context));

    snprintf(buf, len,
             "[INFO]   pamsignal.test_alert host=%s ts=%s%s msg=\"test message "
             "from pamsignal --test-alert; this channel is working\"",
             host, timebuf, context);
}

static void format_test_json(const ps_config_t *cfg, const char *host,
                             uint64_t ts, char *buf, size_t len) {
    char timebuf[32];
    char esc_host[512];
    // 2 x 127 escaped bytes plus the fixed JSON scaffolding: 256 could
    // truncate mid-string and emit malformed JSON for quote-heavy tags.
    char labels_json[320];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));
    json_escape(host, esc_host, sizeof(esc_host));
    format_labels_json(cfg, labels_json, sizeof(labels_json));

    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{\"action\":\"test_alert\","
             "\"category\":[\"configuration\"],"
             "\"kind\":\"event\",\"outcome\":\"success\","
             "\"severity\":3,\"module\":\"pamsignal\","
             "\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"pamsignal\":{\"event_type\":\"TEST_ALERT\"}%s}",
             timebuf, esc_host, labels_json);
}

// --- sudo events ---
//
// Chat text names the program only: arguments, directory and variables can
// hold secrets, so they go to the webhook alone, and only at the detail
// level the admin chose (sudo_command_detail).

static void format_sudo_text(const ps_config_t *cfg, ps_sudo_event_t kind,
                             const ps_sudo_cmd_t *cmd, char *buf, size_t len) {
    char timebuf[32];
    char context[256];
    ps_format_timestamp(cmd->timestamp_usec, timebuf, sizeof(timebuf));
    format_context_text(cfg, context, sizeof(context));

    switch (kind) {
    case PS_SUDO_EV_DENIED:
        snprintf(buf, len,
                 "[ALERT]  auth.sudo_denied actor=%s target=%s reason=%s "
                 "program=%s host=%s pid=%d ts=%s%s",
                 cmd->actor, cmd->target, ps_sudo_reason_str(cmd->reason),
                 cmd->program, cmd->hostname, (int)cmd->pid, timebuf, context);
        return;
    case PS_SUDO_EV_SECRET: {
        char rules[PS_SECRET_RULES_MAX];
        ps_secret_rules_str(cmd->secret_rules, rules, sizeof(rules));
        snprintf(buf, len,
                 "[WARN]   auth.secret_on_command_line actor=%s target=%s "
                 "program=%s rules=%s host=%s pid=%d ts=%s%s",
                 cmd->actor, cmd->target, cmd->program, rules, cmd->hostname,
                 (int)cmd->pid, timebuf, context);
        return;
    }
    case PS_SUDO_EV_FORGED:
        snprintf(buf, len,
                 "[ALERT]  auth.sudo_log_forged actor=%s host=%s pid=%d "
                 "ts=%s%s",
                 cmd->actor, cmd->hostname, (int)cmd->pid, timebuf, context);
        return;
    case PS_SUDO_EV_COMMAND:
    case PS_SUDO_EV_COUNT:
        break;
    }
    snprintf(buf, len,
             "[INFO]   auth.sudo_command actor=%s target=%s program=%s "
             "host=%s pid=%d ts=%s%s",
             cmd->actor, cmd->target, cmd->program, cmd->hostname,
             (int)cmd->pid, timebuf, context);
}

// Appends ,"name":"<escaped value>" to the builder unless value is empty.
static void sudo_json_str(char *buf, size_t len, size_t *pos, const char *name,
                          const char *value) {
    if (!value[0] || *pos >= len)
        return;
    char esc[2 * PS_SUDO_PROGRAM_MAX + 2 * PS_SUDO_ARGS_MAX + 16];
    json_escape(value, esc, sizeof(esc));
    int n = snprintf(buf + *pos, len - *pos, ",\"%s\":\"%s\"", name, esc);
    *pos = n < 0 ? len : *pos + (size_t)n;
}

// ECS JSON for a sudo event. Fields the detail level dropped are empty in
// cmd and left out here.
static void format_sudo_json(const ps_config_t *cfg, ps_sudo_event_t kind,
                             const ps_sudo_cmd_t *cmd, const char *event_id,
                             char *buf, size_t len) {
    const ps_sudo_event_info_t *info = ps_sudo_event_info(kind);
    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    if (!info)
        return;

    char timebuf[32];
    char esc_host[512], esc_actor[128], esc_target[128];
    char labels_json[320];
    char id_json[PS_EVENT_ID_MAX + 8];
    ps_format_timestamp(cmd->timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(cmd->hostname, esc_host, sizeof(esc_host));
    json_escape(cmd->actor, esc_actor, sizeof(esc_actor));
    json_escape(cmd->target, esc_target, sizeof(esc_target));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    format_event_id_json(event_id, id_json, sizeof(id_json));

    size_t pos = 0;
    int n = snprintf(
        buf, len,
        "{\"@timestamp\":\"%s\","
        "\"event\":{%s\"action\":\"%s\",\"category\":%s,"
        "\"kind\":\"%s\",\"outcome\":\"%s\",\"severity\":%d,"
        "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
        "\"host\":{\"hostname\":\"%s\"},"
        "\"user\":{\"name\":\"%s\"",
        timebuf, id_json, info->action, info->category_json, info->kind,
        info->outcome, info->severity, esc_host, esc_actor);
    pos = n < 0 ? len : (size_t)n;
    if (cmd->target[0] && pos < len) {
        n = snprintf(buf + pos, len - pos, ",\"target\":{\"name\":\"%s\"}",
                     esc_target);
        pos = n < 0 ? len : pos + (size_t)n;
    }
    if (pos < len) {
        n = snprintf(buf + pos, len - pos,
                     "},\"service\":{\"name\":\"sudo\"},"
                     "\"process\":{\"pid\":%d,\"user\":{\"id\":\"%d\"}",
                     (int)cmd->pid, (int)cmd->uid);
        pos = n < 0 ? len : pos + (size_t)n;
    }
    sudo_json_str(buf, len, &pos, "executable", cmd->program);
    if (cmd->detail == PS_SUDO_DETAIL_REDACTED ||
        cmd->detail == PS_SUDO_DETAIL_FULL) {
        char line[PS_SUDO_PROGRAM_MAX + PS_SUDO_ARGS_MAX + 2] = "";
        if (cmd->program[0])
            snprintf(line, sizeof(line), "%s%s%s", cmd->program,
                     cmd->args[0] ? " " : "", cmd->args);
        sudo_json_str(buf, len, &pos, "command_line", line);
        sudo_json_str(buf, len, &pos, "working_directory", cmd->cwd);
    }
    if (pos < len) {
        n = snprintf(buf + pos, len - pos,
                     "},\"pamsignal\":{\"event_type\":\"%s\","
                     "\"sudo\":{\"detail\":\"%s\"",
                     info->event_type, ps_sudo_detail_str(cmd->detail));
        pos = n < 0 ? len : pos + (size_t)n;
    }
    sudo_json_str(buf, len, &pos, "tty", cmd->tty);
    sudo_json_str(buf, len, &pos, "env", cmd->env);
    if (cmd->truncated && pos < len) {
        n = snprintf(buf + pos, len - pos, ",\"truncated\":true");
        pos = n < 0 ? len : pos + (size_t)n;
    }
    if (pos < len) {
        n = snprintf(buf + pos, len - pos, "}");
        pos = n < 0 ? len : pos + (size_t)n;
    }
    if (kind == PS_SUDO_EV_DENIED && cmd->reason != PS_SUDO_REASON_NONE)
        sudo_json_str(buf, len, &pos, "reason",
                      ps_sudo_reason_str(cmd->reason));
    if (cmd->secret_rules && pos < len) {
        // Rule names are fixed identifiers: no escaping needed.
        char rules[PS_SECRET_RULES_MAX];
        char arr[2 * PS_SECRET_RULES_MAX] = "";
        size_t an = 0;
        ps_secret_rules_str(cmd->secret_rules, rules, sizeof(rules));
        char *save = NULL;
        for (char *r = strtok_r(rules, ",", &save); r;
             r = strtok_r(NULL, ",", &save)) {
            int k = snprintf(arr + an, sizeof(arr) - an, "%s\"%s\"",
                             an ? "," : "", r);
            if (k < 0 || (size_t)k >= sizeof(arr) - an)
                break;
            an += (size_t)k;
        }
        n = snprintf(buf + pos, len - pos, ",\"secret_rules\":[%s]", arr);
        pos = n < 0 ? len : pos + (size_t)n;
    }
    if (pos < len) {
        n = snprintf(buf + pos, len - pos, "}%s}", labels_json);
        pos = n < 0 ? len : pos + (size_t)n;
    }
    // Anything cut is dropped rather than sent as broken JSON.
    if (pos >= len)
        buf[0] = '\0';
}

// --- Pretty messages (message_style = pretty) ---
//
// A pretty message is a headline plus label/value rows, rendered in each chat
// platform's own markup: bold labels, monospace values. The structure is
// built once per alert and rendered once per channel.
//
// Every value is untrusted (usernames and hostnames come from the journal)
// and is only ever emitted inside a code span, with the characters that
// could close that span or open markup of its own neutralised for the target
// platform. That is what stops a login attempt as "<!channel>" or
// "</code><a href=...>" from pinging a channel or injecting a link.

typedef enum {
    PS_MARKUP_TELEGRAM, // HTML parse mode: <b>, <code>
    PS_MARKUP_SLACK,    // mrkdwn: *bold*, `code`
    PS_MARKUP_WHATSAPP, // *bold*, `code`
    PS_MARKUP_DISCORD   // markdown: **bold**, `code`
} ps_markup_t;

#define PS_PRETTY_MAX_ROWS 10

typedef struct {
    const char *label; // string literal
    char value[192];
} ps_pretty_row_t;

typedef struct {
    const char *emoji; // string literal
    const char *title; // string literal
    const char *note;  // optional string literal shown under the headline
    ps_pretty_row_t rows[PS_PRETTY_MAX_ROWS];
    int row_count;
} ps_pretty_msg_t;

__attribute__((format(printf, 3, 4))) static void
pretty_add(ps_pretty_msg_t *m, const char *label, const char *fmt, ...) {
    va_list ap;
    if (m->row_count >= PS_PRETTY_MAX_ROWS)
        return;
    ps_pretty_row_t *row = &m->rows[m->row_count++];
    row->label = label;
    va_start(ap, fmt);
    // Truncation is acceptable here: a value is display text, and a clipped
    // hostname is still a valid row.
    //
    // ap is initialised by the va_start directly above; the analyzer loses
    // track of it across the early return and reports a false positive.
    // NOLINTNEXTLINE(clang-analyzer-valist.Uninitialized)
    vsnprintf(row->value, sizeof(row->value), fmt, ap);
    va_end(ap);
}

// Rows shared by every message: when it happened and the operator's tags.
static void pretty_add_common(ps_pretty_msg_t *m, const ps_config_t *cfg,
                              uint64_t ts) {
    char timebuf[32];
    ps_format_timestamp(ts, timebuf, sizeof(timebuf));
    // "2026-03-29T14:23:01+0000" -> "2026-03-29 14:23:01 +0000"
    if (strlen(timebuf) == 24 && timebuf[10] == 'T')
        pretty_add(m, "Time", "%.10s %.8s %s", timebuf, timebuf + 11,
                   timebuf + 19);
    else
        pretty_add(m, "Time", "%s", timebuf);

    if (cfg->provider[0])
        pretty_add(m, "Provider", "%s", cfg->provider);
    if (cfg->service_name[0])
        pretty_add(m, "Service name", "%s", cfg->service_name);
}

// A pam_unix session from sudo or su is not a login: it is someone already on
// the box acting as another account. Name it that way in the headline and
// rows. The title stays a string literal (never built from the username), so
// a hostile account name can only ever appear inside a code-span row value.
static void build_pretty_session(const ps_pam_event_t *event,
                                 ps_pretty_msg_t *m) {
    bool open = event->type == PS_EVENT_SESSION_OPEN;
    bool to_root = strcmp(event->username, "root") == 0;

    switch (event->service) {
    case PS_SERVICE_SUDO:
        m->emoji = open ? "\xF0\x9F\x94\x91"  // key
                        : "\xF0\x9F\x94\x92"; // closed lock
        m->title =
            open ? (to_root ? "Sudo to root" : "Sudo used") : "Sudo ended";
        pretty_add(m, "Host", "%s", event->hostname);
        if (event->actor[0])
            pretty_add(m, "By", "%s", event->actor);
        pretty_add(m, "Run as", "%s", event->username);
        return;
    case PS_SERVICE_SU:
        m->emoji = open ? "\xF0\x9F\x94\x81"  // repeat arrows
                        : "\xF0\x9F\x94\x92"; // closed lock
        m->title = open ? (to_root ? "Switched to root" : "User switched")
                        : "User switch ended";
        pretty_add(m, "Host", "%s", event->hostname);
        if (event->actor[0])
            pretty_add(m, "From", "%s", event->actor);
        pretty_add(m, "Switched to", "%s", event->username);
        return;
    case PS_SERVICE_LOGIN:
        m->title = open ? "Console login" : "Console logout";
        break;
    case PS_SERVICE_SSHD:
    case PS_SERVICE_OTHER:
        m->title = open ? "Session opened" : "Session closed";
        break;
    }
    m->emoji = open ? "\xF0\x9F\x94\x93"  // open lock
                    : "\xF0\x9F\x94\x92"; // closed lock
    pretty_add(m, "Host", "%s", event->hostname);
    pretty_add(m, "User", "%s", event->username);
    if (event->actor[0])
        pretty_add(m, "Actor", "%s", event->actor);
    pretty_add(m, "Service", "%s", ps_service_str(event->service));
}

static void build_pretty_event(const ps_config_t *cfg,
                               const ps_pam_event_t *event,
                               ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    if (event->type == PS_EVENT_SESSION_OPEN ||
        event->type == PS_EVENT_SESSION_CLOSE) {
        build_pretty_session(event, m);
        pretty_add(m, "PID", "%d", (int)event->pid);
        pretty_add_common(m, cfg, event->timestamp_usec);
        return;
    }

    switch (event->type) {
    case PS_EVENT_LOGIN_SUCCESS:
        m->emoji = "\xE2\x9C\x85"; // check mark
        m->title = "Login success";
        break;
    case PS_EVENT_LOGIN_FAILED:
        m->emoji = "\xE2\x9D\x8C"; // cross mark
        m->title = "Login failed";
        break;
    case PS_EVENT_SESSION_OPEN:
    case PS_EVENT_SESSION_CLOSE:
        break; // handled above
    case PS_EVENT_UNKNOWN:
        m->emoji = "\xE2\x84\xB9"; // information
        m->title = "Authentication event";
        break;
    }

    pretty_add(m, "Host", "%s", event->hostname);
    pretty_add(m, "User", "%s", event->username);
    if (event->type == PS_EVENT_LOGIN_SUCCESS ||
        event->type == PS_EVENT_LOGIN_FAILED) {
        // A local sudo/su failure has no remote endpoint.
        if (event->source_ip[0])
            pretty_add(m, "Source", "%s:%d", event->source_ip, event->port);
        pretty_add(m, "Auth", "%s (%s)", ps_auth_method_str(event->auth_method),
                   ps_service_str(event->service));
        if (event->ssh_key_fingerprint[0])
            pretty_add(m, "Key", "%s %s", event->ssh_key_type,
                       event->ssh_key_fingerprint);
    } else {
        pretty_add(m, "Service", "%s", ps_service_str(event->service));
    }
    pretty_add(m, "PID", "%d", (int)event->pid);
    pretty_add_common(m, cfg, event->timestamp_usec);
}

static void build_pretty_brute(const ps_config_t *cfg, const char *ip,
                               int attempts, int window, const char *user,
                               const char *host, uint64_t ts,
                               ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->emoji = "\xF0\x9F\x9A\xA8"; // rotating light
    m->title = "Brute force detected";
    pretty_add(m, "Host", "%s", host);
    pretty_add(m, "Source", "%s", ip);
    pretty_add(m, "User", "%s", user);
    pretty_add(m, "Attempts", "%d in %ds", attempts, window);
    pretty_add_common(m, cfg, ts);
}

static void build_pretty_local_brute(const ps_config_t *cfg,
                                     ps_service_t service, const char *actor,
                                     const char *target, int attempts,
                                     int window, const char *host, uint64_t ts,
                                     ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->emoji = "\xF0\x9F\x9A\xA8"; // rotating light
    m->title = "Brute force detected (local)";
    pretty_add(m, "Host", "%s", host);
    pretty_add(m, "Actor", "%s", actor);
    pretty_add(m, "Target", "%s", target);
    pretty_add(m, "Service", "%s", ps_service_str(service));
    pretty_add(m, "Attempts", "%d in %ds", attempts, window);
    pretty_add_common(m, cfg, ts);
}

static void build_pretty_login_after_failures(const ps_config_t *cfg,
                                              const ps_pam_event_t *event,
                                              int failures, int window,
                                              ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->emoji = "\xF0\x9F\x94\xA5"; // fire
    m->title = "Login after failed attempts";
    m->note = "Possible guessed password";
    pretty_add(m, "Host", "%s", event->hostname);
    pretty_add(m, "User", "%s", event->username);
    pretty_add(m, "Source", "%s:%d", event->source_ip, event->port);
    pretty_add(m, "Failures", "%d in %ds", failures, window);
    pretty_add(m, "Auth", "%s (%s)", ps_auth_method_str(event->auth_method),
               ps_service_str(event->service));
    pretty_add(m, "PID", "%d", (int)event->pid);
    pretty_add_common(m, cfg, event->timestamp_usec);
}

// Short pretty time: "2026-03-29 14:23 +0000".
static void pretty_time(uint64_t usec, char *buf, size_t len) {
    char timebuf[32];
    ps_format_timestamp(usec, timebuf, sizeof(timebuf));
    if (strlen(timebuf) == 24 && timebuf[10] == 'T')
        snprintf(buf, len, "%.10s %.5s %s", timebuf, timebuf + 11,
                 timebuf + 19);
    else
        snprintf(buf, len, "%s", timebuf);
}

static void build_pretty_banned_login(const ps_config_t *cfg,
                                      const ps_pam_event_t *event,
                                      const ps_f2b_ban_info_t *ban,
                                      ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->emoji = "\xF0\x9F\x9A\xA8"; // rotating light
    m->title = "Login from a banned IP";
    m->note = ban->still_banned ? "Fail2Ban still bans this address"
                                : "Fail2Ban banned this address before";
    pretty_add(m, "Host", "%s", event->hostname);
    pretty_add(m, "User", "%s", event->username);
    pretty_add(m, "Source", "%s:%d", event->source_ip, event->port);
    char banned[40] = "unknown", ended[40] = "";
    if (ban->banned_usec)
        pretty_time(ban->banned_usec, banned, sizeof(banned));
    if (ban->still_banned)
        pretty_add(m, "Ban", "%s since %s, still active", ban->jail, banned);
    else {
        pretty_time(ban->ended_usec, ended, sizeof(ended));
        pretty_add(m, "Ban", "%s, %s to %s", ban->jail, banned, ended);
    }
    pretty_add(m, "Auth", "%s (%s)", ps_auth_method_str(event->auth_method),
               ps_service_str(event->service));
    if (event->ssh_key_fingerprint[0])
        pretty_add(m, "Key", "%s %s", event->ssh_key_type,
                   event->ssh_key_fingerprint);
    pretty_add(m, "PID", "%d", (int)event->pid);
    pretty_add_common(m, cfg, event->timestamp_usec);
}

static void build_pretty_test(const ps_config_t *cfg, const char *host,
                              uint64_t ts, ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->emoji = "\xF0\x9F\x94\x94"; // bell
    m->title = "PAMSignal test alert";
    m->note = "This channel is working";
    pretty_add(m, "Host", "%s", host);
    pretty_add_common(m, cfg, ts);
}

static void build_pretty_sudo(const ps_config_t *cfg, ps_sudo_event_t kind,
                              const ps_sudo_cmd_t *cmd, ps_pretty_msg_t *m) {
    memset(m, 0, sizeof(*m));
    switch (kind) {
    case PS_SUDO_EV_DENIED:
        m->emoji = "\xF0\x9F\x9A\xAB"; // no entry sign
        m->title = "Sudo denied";
        break;
    case PS_SUDO_EV_SECRET:
        m->emoji = "\xF0\x9F\x94\x90"; // closed lock with key
        m->title = "Secret on the command line";
        m->note = "The value stays on the host";
        break;
    case PS_SUDO_EV_FORGED:
        m->emoji = "\xE2\x9A\xA0"; // warning sign
        m->title = "Forged sudo log line";
        m->note = "The logged command cannot be trusted";
        break;
    case PS_SUDO_EV_COMMAND:
    case PS_SUDO_EV_COUNT:
        m->emoji = "\xF0\x9F\x94\x91"; // key
        m->title = "Sudo command";
        break;
    }
    pretty_add(m, "Host", "%s", cmd->hostname);
    pretty_add(m, "By", "%s", cmd->actor);
    if (kind != PS_SUDO_EV_FORGED) {
        pretty_add(m, "Run as", "%s", cmd->target);
        pretty_add(m, "Program", "%s", cmd->program);
    }
    if (kind == PS_SUDO_EV_DENIED)
        pretty_add(m, "Reason", "%s", ps_sudo_reason_str(cmd->reason));
    if (kind == PS_SUDO_EV_SECRET) {
        char rules[PS_SECRET_RULES_MAX];
        ps_secret_rules_str(cmd->secret_rules, rules, sizeof(rules));
        pretty_add(m, "Rules", "%s", rules);
    }
    pretty_add(m, "PID", "%d", (int)cmd->pid);
    pretty_add_common(m, cfg, cmd->timestamp_usec);
}

// Bounded string builder. Once an append does not fit, overflow latches and
// the buffer stays a valid (shorter) string; the caller checks overflow and
// discards the result.
typedef struct {
    char *buf;
    size_t size;
    size_t len;
    int overflow;
} ps_strbuf_t;

static void sb_put(ps_strbuf_t *sb, const char *s) {
    size_t n = strlen(s);
    if (sb->overflow || n >= sb->size - sb->len) {
        sb->overflow = 1;
        return;
    }
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
}

// Copy text into sb with &, < and > as HTML entities. Used for values in the
// markups where those characters are syntax (Telegram HTML, Slack) and for
// whole compact messages sent to Slack.
static void sb_put_entity_escaped(ps_strbuf_t *sb, const char *s) {
    for (; *s; s++) {
        switch (*s) {
        case '&':
            sb_put(sb, "&amp;");
            break;
        case '<':
            sb_put(sb, "&lt;");
            break;
        case '>':
            sb_put(sb, "&gt;");
            break;
        default: {
            char one[2] = {*s, '\0'};
            sb_put(sb, one);
            break;
        }
        }
    }
}

// Code points that must never reach a chat client from an untrusted field,
// because they change how the surrounding text is laid out rather than what
// it says: control characters, line and paragraph separators (which would
// start a forged row), bidirectional overrides and isolates (which reorder
// the visible text), zero-width and other invisible format characters, and
// the tag block.
static int is_unsafe_display_codepoint(uint32_t cp) {
    return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) || cp == 0x061C ||
           cp == 0x180E || (cp >= 0x200B && cp <= 0x200F) ||
           (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x206F) ||
           cp == 0xFEFF || (cp >= 0xFFF9 && cp <= 0xFFFB) ||
           (cp >= 0xE0000 && cp <= 0xE007F);
}

// Emit untrusted text as the content of a code span. Everything a chat
// client could act on is neutralised here, in one place:
//   - malformed UTF-8 and unsafe code points become '?'
//   - a backtick, the only character that can close a code span, becomes '
//   - &, < and > become entities where the platform treats them as syntax
// What is left is inert text: inside a code span no platform parses markup,
// resolves mentions, or turns URLs and [text](url) into links.
static void sb_put_value(ps_strbuf_t *sb, ps_markup_t markup,
                         const char *value) {
    if (value[0] == '\0') {
        sb_put(sb, "-");
        return;
    }
    int entities = markup == PS_MARKUP_TELEGRAM || markup == PS_MARKUP_SLACK;
    const unsigned char *p = (const unsigned char *)value;
    while (*p) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        if (n == 0) {
            sb_put(sb, "?");
            p++;
            continue;
        }
        if (is_unsafe_display_codepoint(cp)) {
            sb_put(sb, "?");
        } else if (n == 1) {
            // n == 1 means cp is plain ASCII (0x20..0x7E here).
            char ch = (char)*p;
            if (ch == '`')
                ch = '\'';
            char one[2] = {ch, '\0'};
            if (entities)
                sb_put_entity_escaped(sb, one);
            else
                sb_put(sb, one);
        } else {
            char seq[5] = {0};
            memcpy(seq, p, (size_t)n);
            sb_put(sb, seq);
        }
        p += n;
    }
}

// Render the one-line compact text for one platform: the whole line as a
// single code span. The line embeds usernames and hostnames, so sending it
// as ordinary message text would let a crafted name become a clickable link
// ([text](url) on Discord, a bare URL anywhere), a mention, or a
// bot command. Returns 0 on success, -1 if it does not fit.
static int render_compact(const char *compact, ps_markup_t markup, char *buf,
                          size_t size) {
    if (size == 0)
        return -1;
    buf[0] = '\0';
    ps_strbuf_t sb = {.buf = buf, .size = size, .len = 0, .overflow = 0};
    sb_put(&sb, markup == PS_MARKUP_TELEGRAM ? "<code>" : "`");
    sb_put_value(&sb, markup, compact);
    sb_put(&sb, markup == PS_MARKUP_TELEGRAM ? "</code>" : "`");
    return sb.overflow ? -1 : 0;
}

// Render m for one platform. Returns 0 on success, -1 if the message does
// not fit in buf (the caller then falls back to render_compact).
static int render_pretty(const ps_pretty_msg_t *m, ps_markup_t markup,
                         char *buf, size_t size) {
    const char *bold_on = "**";
    const char *bold_off = "**";
    const char *code_on = "`";
    const char *code_off = "`";
    const char *newline = "\n";

    switch (markup) {
    case PS_MARKUP_TELEGRAM:
        bold_on = "<b>";
        bold_off = "</b>";
        code_on = "<code>";
        code_off = "</code>";
        break;
    case PS_MARKUP_SLACK:
    case PS_MARKUP_WHATSAPP:
        bold_on = "*";
        bold_off = "*";
        break;
    case PS_MARKUP_DISCORD:
        break;
    }

    if (size == 0)
        return -1;
    buf[0] = '\0';
    ps_strbuf_t sb = {.buf = buf, .size = size, .len = 0, .overflow = 0};

    sb_put(&sb, m->emoji);
    sb_put(&sb, " ");
    sb_put(&sb, bold_on);
    sb_put(&sb, m->title);
    sb_put(&sb, bold_off);
    if (m->note) {
        sb_put(&sb, newline);
        sb_put(&sb, m->note);
    }
    for (int i = 0; i < m->row_count; i++) {
        sb_put(&sb, newline);
        sb_put(&sb, bold_on);
        sb_put(&sb, m->rows[i].label);
        sb_put(&sb, ":");
        sb_put(&sb, bold_off);
        sb_put(&sb, " ");
        sb_put(&sb, code_on);
        sb_put_value(&sb, markup, m->rows[i].value);
        sb_put(&sb, code_off);
    }
    return sb.overflow ? -1 : 0;
}

// --- Microsoft Teams: Adaptive Card for a Workflows webhook ---
//
// Teams retired the Office 365 connector webhooks in May 2026. Their
// replacement, a Workflows "Send webhook alerts to a channel" flow, posts the
// Adaptive Card it finds in "attachments"; a bare {"text": ...} body is not
// what that template reads. So Teams gets its own body instead of markdown
// text.
//
// Adaptive Card markdown has no code spans, so the code-span defence used for
// the other platforms does not exist here: "[x](https://evil)" in a TextBlock
// would become a link. Every piece of text therefore goes into a TextRun
// inside a RichTextBlock, which the Adaptive Card schema never parses as
// markdown. Untrusted values still lose control characters and other unsafe
// code points, and everything is JSON-escaped.

// Copy untrusted text with unsafe code points and malformed UTF-8 replaced by
// '?' (an empty value becomes "-"), then JSON-escape it into sb.
static void sb_put_card_text(ps_strbuf_t *sb, const char *value) {
    char plain[1200];
    ps_strbuf_t p = {
        .buf = plain, .size = sizeof(plain), .len = 0, .overflow = 0};
    plain[0] = '\0';
    if (value[0] == '\0')
        sb_put(&p, "-");
    for (const unsigned char *s = (const unsigned char *)value; *s;) {
        uint32_t cp;
        int n = utf8_decode(s, &cp);
        if (n == 0 || is_unsafe_display_codepoint(cp)) {
            sb_put(&p, "?");
            s += n == 0 ? 1 : n;
            continue;
        }
        char seq[5] = {0};
        memcpy(seq, s, (size_t)n);
        sb_put(&p, seq);
        s += n;
    }
    if (p.overflow) {
        sb->overflow = 1;
        return;
    }

    char esc[2600];
    int truncated;
    json_escape_ex(plain, esc, sizeof(esc), &truncated);
    if (truncated) {
        sb->overflow = 1;
        return;
    }
    sb_put(sb, esc);
}

// One TextRun. style is a literal of extra members such as
// ",\"weight\":\"Bolder\"" or "".
static void sb_put_text_run(ps_strbuf_t *sb, const char *text,
                            const char *style) {
    sb_put(sb, "{\"type\":\"TextRun\",\"text\":\"");
    sb_put_card_text(sb, text);
    sb_put(sb, "\"");
    sb_put(sb, style);
    sb_put(sb, "}");
}

#define PS_TEAMS_BOLD ",\"weight\":\"Bolder\""
#define PS_TEAMS_MONO ",\"fontType\":\"Monospace\""

// Render the full Teams request body: the pretty message m when given,
// otherwise the one-line compact text in monospace. Returns 0 on success,
// -1 if it does not fit in buf.
static int render_teams_card(const ps_pretty_msg_t *m, const char *compact,
                             char *buf, size_t size) {
    if (size == 0)
        return -1;
    buf[0] = '\0';
    ps_strbuf_t sb = {.buf = buf, .size = size, .len = 0, .overflow = 0};

    sb_put(&sb, "{\"type\":\"message\",\"attachments\":[{"
                "\"contentType\":\"application/vnd.microsoft.card.adaptive\","
                "\"contentUrl\":null,\"content\":{"
                "\"$schema\":\"http://adaptivecards.io/schemas/"
                "adaptive-card.json\","
                "\"type\":\"AdaptiveCard\",\"version\":\"1.2\",\"body\":[");

    if (m) {
        char headline[128];
        snprintf(headline, sizeof(headline), "%s %s", m->emoji, m->title);
        sb_put(&sb, "{\"type\":\"RichTextBlock\",\"inlines\":[");
        sb_put_text_run(&sb, headline, PS_TEAMS_BOLD);
        sb_put(&sb, "]}");
        if (m->note) {
            sb_put(&sb, ",{\"type\":\"RichTextBlock\",\"inlines\":[");
            sb_put_text_run(&sb, m->note, "");
            sb_put(&sb, "]}");
        }
        for (int i = 0; i < m->row_count; i++) {
            char label[64];
            snprintf(label, sizeof(label), "%s: ", m->rows[i].label);
            sb_put(&sb, ",{\"type\":\"RichTextBlock\",\"spacing\":\"None\","
                        "\"inlines\":[");
            sb_put_text_run(&sb, label, PS_TEAMS_BOLD);
            sb_put(&sb, ",");
            sb_put_text_run(&sb, m->rows[i].value, PS_TEAMS_MONO);
            sb_put(&sb, "]}");
        }
    } else {
        sb_put(&sb, "{\"type\":\"RichTextBlock\",\"inlines\":[");
        sb_put_text_run(&sb, compact, PS_TEAMS_MONO);
        sb_put(&sb, "]}");
    }

    sb_put(&sb, "]}}]}");
    return sb.overflow ? -1 : 0;
}

// --- Per-channel senders ---

// text is always HTML produced by render_pretty / render_compact, so every
// Telegram message is sent with parse_mode=HTML.
static void send_telegram(const ps_config_t *cfg, const char *text) {
    if (!cfg->telegram_bot_token[0] || !cfg->telegram_chat_id[0])
        return;

    char url[768];
    if (!PS_FMT_OK(url, "https://api.telegram.org/bot%s/sendMessage",
                   cfg->telegram_bot_token)) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: telegram URL truncated, dropping alert");
        return;
    }

    char esc_text[4096];
    int truncated;
    json_escape_ex(text, esc_text, sizeof(esc_text), &truncated);

    char body[4608];
    if (truncated || !PS_FMT_OK(body,
                                "{\"chat_id\":\"%s\",\"text\":\"%s\","
                                "\"parse_mode\":\"HTML\"}",
                                cfg->telegram_chat_id, esc_text)) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: telegram body truncated, dropping alert");
        return;
    }

    post_alert(&(curl_config_t){.url = url}, body);
}

// extra_json is an optional literal of further members for the payload
// object, starting with a comma (e.g. Discord's allowed_mentions).
static void send_simple_webhook(const char *url, const char *text_key,
                                const char *text, const char *extra_json) {
    char esc_text[4096];
    int truncated;
    json_escape_ex(text, esc_text, sizeof(esc_text), &truncated);

    char body[4608];
    if (truncated || !PS_FMT_OK(body, "{\"%s\":\"%s\"%s}", text_key, esc_text,
                                extra_json ? extra_json : "")) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: webhook body truncated, dropping alert");
        return;
    }

    post_alert(&(curl_config_t){.url = url}, body);
}

// Teams posts an Adaptive Card (see render_teams_card): the pretty card when
// message_style = pretty and it fits, otherwise the compact line.
static void send_teams(const ps_config_t *cfg, const char *compact,
                       const ps_pretty_msg_t *pretty) {
    if (!cfg->teams_webhook_url[0])
        return;

    char body[8192];
    if (!pretty || render_teams_card(pretty, NULL, body, sizeof(body)) != 0) {
        if (render_teams_card(NULL, compact, body, sizeof(body)) != 0) {
            sd_journal_print(LOG_WARNING,
                             "pamsignal: teams card truncated, dropping alert");
            return;
        }
    }

    post_alert(&(curl_config_t){.url = cfg->teams_webhook_url}, body);
}

static void send_whatsapp(const ps_config_t *cfg, const char *text) {
    if (!cfg->whatsapp_access_token[0] || !cfg->whatsapp_phone_number_id[0] ||
        !cfg->whatsapp_recipient[0])
        return;

    char url[256];
    if (!PS_FMT_OK(url, "https://graph.facebook.com/v21.0/%s/messages",
                   cfg->whatsapp_phone_number_id)) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: whatsapp URL truncated, dropping alert");
        return;
    }

    char auth[576];
    if (!PS_FMT_OK(auth, "Authorization: Bearer %s",
                   cfg->whatsapp_access_token)) {
        sd_journal_print(LOG_WARNING, "pamsignal: whatsapp auth header "
                                      "truncated, dropping alert");
        return;
    }

    char esc_text[4096];
    int truncated;
    json_escape_ex(text, esc_text, sizeof(esc_text), &truncated);

    char body[4608];
    if (truncated ||
        !PS_FMT_OK(body,
                   "{\"messaging_product\":\"whatsapp\",\"to\":\"%s\","
                   "\"type\":\"text\",\"text\":{\"body\":\"%s\"}}",
                   cfg->whatsapp_recipient, esc_text)) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: whatsapp body truncated, dropping alert");
        return;
    }

    post_alert(&(curl_config_t){.url = url, .auth_header = auth}, body);
}

// --- Chat dispatch ---

typedef enum {
    PS_CHANNEL_TELEGRAM,
    PS_CHANNEL_SLACK,
    PS_CHANNEL_TEAMS,
    PS_CHANNEL_WHATSAPP,
    PS_CHANNEL_DISCORD,
    PS_CHANNEL_COUNT
} ps_channel_t;

static const char *channel_name(ps_channel_t ch) {
    switch (ch) {
    case PS_CHANNEL_TELEGRAM:
        return "telegram";
    case PS_CHANNEL_SLACK:
        return "slack";
    case PS_CHANNEL_TEAMS:
        return "teams";
    case PS_CHANNEL_WHATSAPP:
        return "whatsapp";
    case PS_CHANNEL_DISCORD:
        return "discord";
    case PS_CHANNEL_COUNT:
        break;
    }
    return "unknown";
}

static int channel_configured(const ps_config_t *cfg, ps_channel_t ch) {
    switch (ch) {
    case PS_CHANNEL_TELEGRAM:
        return cfg->telegram_bot_token[0] != '\0';
    case PS_CHANNEL_SLACK:
        return cfg->slack_webhook_url[0] != '\0';
    case PS_CHANNEL_TEAMS:
        return cfg->teams_webhook_url[0] != '\0';
    case PS_CHANNEL_WHATSAPP:
        return cfg->whatsapp_access_token[0] != '\0';
    case PS_CHANNEL_DISCORD:
        return cfg->discord_webhook_url[0] != '\0';
    case PS_CHANNEL_COUNT:
        break;
    }
    return 0;
}

// Longest chat message we will send. Inside every platform's limit, and
// small enough that its JSON-escaped form (at most two bytes per byte, since
// control characters never survive rendering) always fits the senders'
// 4096-byte buffers.
#define PS_CHAT_TEXT_MAX 2000

// Discord resolves @everyone / @here / role and user mentions found in
// message content. Usernames are attacker-chosen, so mentions are disabled
// for every alert, in both styles.
#define PS_DISCORD_NO_MENTIONS ",\"allowed_mentions\":{\"parse\":[]}"

static ps_markup_t channel_markup(ps_channel_t ch) {
    switch (ch) {
    case PS_CHANNEL_TELEGRAM:
        return PS_MARKUP_TELEGRAM;
    case PS_CHANNEL_SLACK:
        return PS_MARKUP_SLACK;
    case PS_CHANNEL_WHATSAPP:
        return PS_MARKUP_WHATSAPP;
    case PS_CHANNEL_TEAMS: // posts an Adaptive Card, never markup text
    case PS_CHANNEL_DISCORD:
    case PS_CHANNEL_COUNT:
        break;
    }
    return PS_MARKUP_DISCORD;
}

// Send one alert to one chat channel. compact is the one-line text; pretty is
// NULL unless message_style = pretty. Nothing reaches a sender except the
// output of render_pretty or render_compact, so no untrusted byte is ever
// sent outside a code span; Teams instead gets render_teams_card, where every
// untrusted byte sits in a TextRun, which is never parsed as markdown.
static void dispatch_channel(const ps_config_t *cfg, ps_channel_t ch,
                             const char *compact,
                             const ps_pretty_msg_t *pretty) {
    // Teams takes an Adaptive Card rather than markup text.
    if (ch == PS_CHANNEL_TEAMS) {
        send_teams(cfg, compact, pretty);
        return;
    }

    char text[PS_CHAT_TEXT_MAX];
    ps_markup_t markup = channel_markup(ch);

    if (!pretty || render_pretty(pretty, markup, text, sizeof(text)) != 0) {
        if (render_compact(compact, markup, text, sizeof(text)) != 0) {
            sd_journal_print(LOG_WARNING,
                             "pamsignal: %s text truncated, dropping alert",
                             channel_name(ch));
            return;
        }
    }

    switch (ch) {
    case PS_CHANNEL_TELEGRAM:
        send_telegram(cfg, text);
        break;
    case PS_CHANNEL_SLACK:
        send_simple_webhook(cfg->slack_webhook_url, "text", text, NULL);
        break;
    case PS_CHANNEL_TEAMS: // handled above
        break;
    case PS_CHANNEL_WHATSAPP:
        send_whatsapp(cfg, text);
        break;
    case PS_CHANNEL_DISCORD:
        send_simple_webhook(cfg->discord_webhook_url, "content", text,
                            PS_DISCORD_NO_MENTIONS);
        break;
    case PS_CHANNEL_COUNT:
        break;
    }
}

static void dispatch_chat(const ps_config_t *cfg, const char *compact,
                          const ps_pretty_msg_t *pretty) {
    for (int ch = 0; ch < PS_CHANNEL_COUNT; ch++) {
        if (channel_configured(cfg, (ps_channel_t)ch))
            dispatch_channel(cfg, (ps_channel_t)ch, compact, pretty);
    }
}

static int use_pretty(const ps_config_t *cfg) {
    return cfg->message_style == PS_MESSAGE_STYLE_PRETTY;
}

// --- Cooldown ---
//
// Per-event chat alerts (login success/failure, session open/close) are
// rate-limited per (event type, user, source IP): the same person logging in
// again and again from the same place is collapsed, but one alert never
// silences another. A single shared timer used to do exactly that: after an
// admin's login alert, an attacker's successful login in the next
// alert_cooldown_sec seconds reached the journal only. Brute-force and
// login-after-failures alerts have their own per-source cooldown in
// journal_watch.c.
//
// The table is fixed-size; when it is full the least recently alerted key is
// replaced, which can only let an alert through early, never hold one back.
// The clock is CLOCK_MONOTONIC so a wall-clock change cannot stretch or skip
// a cooldown.

#define PS_EVENT_COOLDOWN_SLOTS 128

typedef struct {
    int used;
    ps_event_type_t type;
    char user[sizeof(((ps_pam_event_t *)0)->username)];
    char source[sizeof(((ps_pam_event_t *)0)->source_ip)];
    long last_sent;
} ps_cooldown_slot_t;

static ps_cooldown_slot_t cooldown_slots[PS_EVENT_COOLDOWN_SLOTS];

static int cooldown_key_matches(const ps_cooldown_slot_t *s,
                                const ps_pam_event_t *event) {
    return s->used && s->type == event->type &&
           strcmp(s->user, event->username) == 0 &&
           strcmp(s->source, event->source_ip) == 0;
}

// Returns 1 if the alert may be sent at time now (seconds) and records it,
// 0 if the same key alerted less than alert_cooldown_sec ago.
static int event_cooled_down_at(const ps_config_t *cfg,
                                const ps_pam_event_t *event, long now) {
    if (cfg->alert_cooldown_sec <= 0)
        return 1;

    ps_cooldown_slot_t *slot = NULL;
    ps_cooldown_slot_t *oldest = &cooldown_slots[0];
    for (size_t i = 0; i < PS_EVENT_COOLDOWN_SLOTS; i++) {
        ps_cooldown_slot_t *s = &cooldown_slots[i];
        if (cooldown_key_matches(s, event)) {
            slot = s;
            break;
        }
        if (!s->used) {
            if (oldest->used)
                oldest = s;
        } else if (oldest->used && s->last_sent < oldest->last_sent) {
            oldest = s;
        }
    }

    if (slot) {
        if (now - slot->last_sent < cfg->alert_cooldown_sec)
            return 0;
        slot->last_sent = now;
        return 1;
    }

    oldest->used = 1;
    oldest->type = event->type;
    snprintf(oldest->user, sizeof(oldest->user), "%s", event->username);
    snprintf(oldest->source, sizeof(oldest->source), "%s", event->source_ip);
    oldest->last_sent = now;
    return 1;
}

static int event_cooled_down(const ps_config_t *cfg,
                             const ps_pam_event_t *event) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 1; // no clock: send rather than drop
    return event_cooled_down_at(cfg, event, (long)ts.tv_sec);
}

// --- Public API ---

// Map a PAM event type onto its PS_NOTIFY_* category bit. Returns 0 for
// events we don't classify (e.g. PS_EVENT_UNKNOWN), which keeps unknown
// kinds from ever firing a chat alert.
static unsigned int event_notify_bit(ps_event_type_t type) {
    switch (type) {
    case PS_EVENT_LOGIN_SUCCESS:
        return PS_NOTIFY_LOGIN_SUCCESS;
    case PS_EVENT_LOGIN_FAILED:
        return PS_NOTIFY_LOGIN_FAILED;
    case PS_EVENT_SESSION_OPEN:
        return PS_NOTIFY_SESSION_OPEN;
    case PS_EVENT_SESSION_CLOSE:
        return PS_NOTIFY_SESSION_CLOSE;
    case PS_EVENT_UNKNOWN:
        break;
    }
    return 0;
}

void ps_notify_event(const ps_config_t *cfg, const ps_pam_event_t *event) {
    unsigned int bit = event_notify_bit(event->type);
    if ((cfg->enable_notification_type & bit) == 0)
        return;
    if (!event_cooled_down(cfg, event))
        return;

    char text[1024];
    format_event_text(cfg, event, text, sizeof(text));

    ps_pretty_msg_t pretty;
    const ps_pretty_msg_t *pretty_ptr = NULL;
    if (use_pretty(cfg)) {
        build_pretty_event(cfg, event, &pretty);
        pretty_ptr = &pretty;
    }
    dispatch_chat(cfg, text, pretty_ptr);

    if (webhook_direct(cfg)) {
        char json[2048];
        format_event_json(cfg, event, json, sizeof(json));
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

void ps_notify_brute_force(const ps_config_t *cfg, const char *event_id,
                           const char *source_ip, int attempts, int window_sec,
                           const char *last_username, const char *hostname,
                           uint64_t timestamp_usec, pid_t last_pid) {
    if ((cfg->enable_notification_type & PS_NOTIFY_BRUTE_FORCE) == 0)
        return;
    // Caller (journal_watch.c) applies the per-source-IP cooldown using
    // fail_entry state, so we don't gate brute-force alerts here. Suppressing
    // them globally would let a chatty login flood mute brute-force signals.
    char text[1024];
    format_brute_text(cfg, source_ip, attempts, window_sec, last_username,
                      hostname, timestamp_usec, last_pid, text, sizeof(text));

    ps_pretty_msg_t pretty;
    const ps_pretty_msg_t *pretty_ptr = NULL;
    if (use_pretty(cfg)) {
        build_pretty_brute(cfg, source_ip, attempts, window_sec, last_username,
                           hostname, timestamp_usec, &pretty);
        pretty_ptr = &pretty;
    }
    dispatch_chat(cfg, text, pretty_ptr);

    if (webhook_direct(cfg)) {
        char json[2048];
        format_brute_json(cfg, event_id, source_ip, attempts, window_sec,
                          last_username, hostname, timestamp_usec, last_pid,
                          json, sizeof(json));
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

void ps_notify_local_brute_force(const ps_config_t *cfg, const char *event_id,
                                 ps_service_t service,
                                 const char *actor_username,
                                 const char *target_username, int attempts,
                                 int window_sec, const char *hostname,
                                 uint64_t timestamp_usec, pid_t last_pid) {
    if ((cfg->enable_notification_type & PS_NOTIFY_BRUTE_FORCE) == 0)
        return;
    // Caller (journal_watch.c) applies the per-actor cooldown using
    // fail_entry state, mirroring the IP-based path above.
    char text[1024];
    format_local_brute_text(cfg, service, actor_username, target_username,
                            attempts, window_sec, hostname, timestamp_usec,
                            last_pid, text, sizeof(text));

    ps_pretty_msg_t pretty;
    const ps_pretty_msg_t *pretty_ptr = NULL;
    if (use_pretty(cfg)) {
        build_pretty_local_brute(cfg, service, actor_username, target_username,
                                 attempts, window_sec, hostname, timestamp_usec,
                                 &pretty);
        pretty_ptr = &pretty;
    }
    dispatch_chat(cfg, text, pretty_ptr);

    if (webhook_direct(cfg)) {
        char json[2048];
        format_local_brute_json(cfg, event_id, service, actor_username,
                                target_username, attempts, window_sec, hostname,
                                timestamp_usec, last_pid, json, sizeof(json));
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

void ps_notify_login_after_failures(const ps_config_t *cfg,
                                    const char *event_id,
                                    const ps_pam_event_t *event, int failures,
                                    int window_sec) {
    if ((cfg->enable_notification_type & PS_NOTIFY_LOGIN_AFTER_FAILURES) == 0)
        return;
    // Caller (journal_watch.c) applies the per-source-IP cooldown using
    // fail_entry state, mirroring the brute-force paths above.
    char text[1024];
    format_login_after_failures_text(cfg, event, failures, window_sec, text,
                                     sizeof(text));

    ps_pretty_msg_t pretty;
    const ps_pretty_msg_t *pretty_ptr = NULL;
    if (use_pretty(cfg)) {
        build_pretty_login_after_failures(cfg, event, failures, window_sec,
                                          &pretty);
        pretty_ptr = &pretty;
    }
    dispatch_chat(cfg, text, pretty_ptr);

    if (webhook_direct(cfg)) {
        char json[2048];
        format_login_after_failures_json(cfg, event_id, event, failures,
                                         window_sec, json, sizeof(json));
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

void ps_notify_heartbeat(const ps_config_t *cfg, const ps_heartbeat_t *hb) {
    if (!cfg || !hb || !cfg->webhook_heartbeat_post || !webhook_direct(cfg))
        return;
    char json[2048];
    format_heartbeat_json(cfg, hb, json, sizeof(json));
    curl_config_t cc = webhook_curl_config(cfg);
    post_alert(&cc, json);
}

void ps_notify_fail2ban(const ps_config_t *cfg, const ps_f2b_event_t *ev,
                        const char *event_id, const char *hostname,
                        uint64_t timestamp_usec) {
    if (!cfg || !ev || !webhook_direct(cfg))
        return;
    char json[2048];
    format_f2b_json(cfg, ev, event_id, hostname, timestamp_usec, json,
                    sizeof(json));
    if (json[0] == '\0')
        return;
    curl_config_t cc = webhook_curl_config(cfg);
    post_alert(&cc, json);
}

void ps_notify_banned_ip_login(const ps_config_t *cfg, const char *event_id,
                               const ps_pam_event_t *event,
                               const ps_f2b_ban_info_t *ban, int window_sec,
                               int chat_allowed) {
    if (!cfg || !event || !ban ||
        (cfg->enable_notification_type & PS_NOTIFY_BANNED_IP_LOGIN) == 0)
        return;
    if (chat_allowed) {
        char text[1024];
        format_banned_login_text(cfg, event, ban, text, sizeof(text));
        ps_pretty_msg_t pretty;
        const ps_pretty_msg_t *pretty_ptr = NULL;
        if (use_pretty(cfg)) {
            build_pretty_banned_login(cfg, event, ban, &pretty);
            pretty_ptr = &pretty;
        }
        dispatch_chat(cfg, text, pretty_ptr);
    }
    if (webhook_direct(cfg)) {
        // Larger than the other login alerts: the ban object and the SSH
        // key both ride along.
        char json[4096];
        format_banned_login_json(cfg, event_id, event, ban, window_sec, json,
                                 sizeof(json));
        if (json[0] == '\0')
            return;
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

static unsigned int sudo_notify_bit(ps_sudo_event_t kind) {
    switch (kind) {
    case PS_SUDO_EV_DENIED:
        return PS_NOTIFY_SUDO_DENIED;
    case PS_SUDO_EV_SECRET:
        return PS_NOTIFY_SECRET;
    case PS_SUDO_EV_FORGED:
        return PS_NOTIFY_SUDO_FORGED;
    case PS_SUDO_EV_COMMAND:
    case PS_SUDO_EV_COUNT:
        break;
    }
    return 0;
}

void ps_notify_sudo(const ps_config_t *cfg, ps_sudo_event_t kind,
                    const ps_sudo_cmd_t *cmd, const char *event_id,
                    int chat_allowed) {
    if (!cfg || !cmd || !ps_sudo_event_info(kind))
        return;
    // sudo_command goes to the webhook only; the others to chat as well,
    // when their notification type is on and the caller's cooldown allows.
    unsigned int bit = sudo_notify_bit(kind);
    if (bit != 0 && (cfg->enable_notification_type & bit) == 0)
        return;
    if (bit != 0 && chat_allowed) {
        char text[2048];
        format_sudo_text(cfg, kind, cmd, text, sizeof(text));
        ps_pretty_msg_t pretty;
        const ps_pretty_msg_t *pretty_ptr = NULL;
        if (use_pretty(cfg)) {
            build_pretty_sudo(cfg, kind, cmd, &pretty);
            pretty_ptr = &pretty;
        }
        dispatch_chat(cfg, text, pretty_ptr);
    }

    if (webhook_direct(cfg)) {
        char json[PS_SUDO_JSON_MAX];
        format_sudo_json(cfg, kind, cmd, event_id, json, sizeof(json));
        if (json[0] == '\0')
            return;
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
    }
}

// --- Forwarder (webhook_delivery = journal) ---

// Response headers kept from one POST; the rest is read and dropped.
#define PS_HTTP_HEADERS_MAX 16384

static int ascii_lower(int c) {
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

// Whether line (of length n) starts with name, compared without case.
static int header_is(const char *line, size_t n, const char *name) {
    size_t k = strlen(name);
    if (n < k)
        return 0;
    for (size_t i = 0; i < k; i++) {
        if (ascii_lower((unsigned char)line[i]) != name[i])
            return 0;
    }
    return 1;
}

// Parses up to 9 decimal digits starting at p (bounded by end). Returns the
// value, or -1 when there is no digit or the number is too long.
static int parse_small_uint(const char *p, const char *end) {
    int v = 0, digits = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        if (++digits > 9)
            return -1;
        v = v * 10 + (*p - '0');
        p++;
    }
    return digits ? v : -1;
}

void ps_parse_http_headers(const char *buf, size_t len, ps_http_result_t *res) {
    res->http_status = 0;
    res->retry_after_sec = -1;
    const char *p = buf;
    const char *end = buf + len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        const char *line_end = eol ? eol : end;
        size_t n = (size_t)(line_end - p);
        if (n > 0 && p[n - 1] == '\r')
            n--;

        if (header_is(p, n, "http/")) {
            // "HTTP/1.1 200 OK" or "HTTP/2 200": a new response starts, so
            // headers seen so far belonged to an earlier one.
            const char *sp = memchr(p, ' ', n);
            int status = -1;
            if (sp) {
                status = parse_small_uint(sp + 1, p + n);
                // Exactly three digits, then a space or the end of the line.
                // A valid status means sp + 4 is within the line.
                bool out_of_range = status < 100 || status > 599;
                if (out_of_range || (sp + 4 < p + n && sp[4] != ' '))
                    status = -1;
            }
            res->http_status = status > 0 ? status : 0;
            res->retry_after_sec = -1;
        } else if (header_is(p, n, "retry-after:")) {
            const char *v = p + strlen("retry-after:");
            while (v < p + n && (*v == ' ' || *v == '\t'))
                v++;
            const char *vend = p + n;
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t'))
                vend--;
            int secs = parse_small_uint(v, vend);
            // Only a plain number of seconds; an HTTP date is ignored.
            const char *q = v;
            while (q < vend && *q >= '0' && *q <= '9')
                q++;
            res->retry_after_sec = (secs >= 0 && q == vend) ? secs : -1;
        }
        if (!eol)
            break;
        p = eol + 1;
    }
}

ps_delivery_t ps_classify_delivery(const ps_http_result_t *res) {
    if (res->curl_exit != 0)
        return PS_DELIVERY_RETRY;
    int st = res->http_status;
    if (st >= 200 && st <= 299)
        return PS_DELIVERY_OK;
    if (st == 400 || st == 413 || st == 415 || st == 422)
        return PS_DELIVERY_REJECTED;
    return PS_DELIVERY_RETRY;
}

int ps_webhook_post_wait(const ps_config_t *cfg, char *body,
                         ps_http_result_t *res) {
    res->curl_exit = -1;
    res->http_status = 0;
    res->retry_after_sec = -1;

    curl_config_t cc = webhook_curl_config(cfg);
    _cleanup_close_ int memfd = build_secrets_memfd(&cc);
    if (memfd < 0)
        return -1;

    int fds[2];
    if (pipe2(fds, O_CLOEXEC) < 0) {
        sd_journal_print(LOG_WARNING, "pamsignal: pipe failed: %m");
        return -1;
    }
    _cleanup_close_ int rd = fds[0];

    // The write end belongs to the child only: close it here at once, so
    // read() sees EOF when curl exits.
    pid_t pid = spawn_curl(memfd, body, PS_CURL_FORWARD, fds[1]);
    close(fds[1]);
    if (pid < 0)
        return -1;

    // Keep the first PS_HTTP_HEADERS_MAX bytes and drain the rest, so curl
    // never blocks on a full pipe.
    static char hdr[PS_HTTP_HEADERS_MAX];
    size_t used = 0;
    for (;;) {
        char chunk[4096];
        ssize_t n = read(rd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        size_t take = (size_t)n;
        if (take > sizeof(hdr) - used)
            take = sizeof(hdr) - used;
        memcpy(hdr + used, chunk, take);
        used += take;
    }

    res->curl_exit = wait_curl(pid);
    ps_parse_http_headers(hdr, used, res);
    return 0;
}

// Inserts frag right after the first occurrence of marker in buf. Returns 0,
// or -1 when the marker is missing or the result would not fit.
static int json_insert_after(char *buf, size_t cap, const char *marker,
                             const char *frag) {
    char *at = strstr(buf, marker);
    if (!at)
        return -1;
    at += strlen(marker);
    size_t len = strlen(buf);
    size_t flen = strlen(frag);
    if (len + flen + 1 > cap)
        return -1;
    // Shift the tail (with its NUL) right, then fill the opening.
    memmove(at + flen, at, len - (size_t)(at - buf) + 1);
    for (size_t i = 0; i < flen; i++)
        at[i] = frag[i];
    return 0;
}

// Whether s is exactly 32 lowercase hex digits (a stream ID).
static int is_stream_id(const char *s) {
    size_t n = 0;
    for (; s[n]; n++) {
        if (!((s[n] >= '0' && s[n] <= '9') || (s[n] >= 'a' && s[n] <= 'f')))
            return 0;
    }
    return n == 32;
}

static void format_gap_json(const ps_config_t *cfg, const ps_fwd_entry_t *e,
                            char *buf, size_t len) {
    char timebuf[32], after[48] = "", until[48] = "";
    char esc_host[512];
    char labels_json[320];
    char id_json[PS_EVENT_ID_MAX + 8];
    char reason[64];
    ps_format_timestamp(e->ev.timestamp_usec, timebuf, sizeof(timebuf));
    json_escape(e->ev.hostname, esc_host, sizeof(esc_host));
    json_escape(e->gap_reason ? e->gap_reason : "unknown", reason,
                sizeof(reason));
    format_labels_json(cfg, labels_json, sizeof(labels_json));
    format_event_id_json(e->ev.event_id, id_json, sizeof(id_json));
    if (e->gap_after_usec) {
        char t[32];
        ps_format_timestamp(e->gap_after_usec, t, sizeof(t));
        snprintf(after, sizeof(after), ",\"after\":\"%s\"", t);
    }
    if (e->gap_until_usec) {
        char t[32];
        ps_format_timestamp(e->gap_until_usec, t, sizeof(t));
        snprintf(until, sizeof(until), ",\"until\":\"%s\"", t);
    }

    snprintf(buf, len,
             "{\"@timestamp\":\"%s\","
             "\"event\":{%s\"action\":\"delivery_gap\","
             "\"category\":[\"process\"],\"kind\":\"state\","
             "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"%s\"},"
             "\"pamsignal\":{\"event_type\":\"DELIVERY_GAP\","
             "\"reason\":\"%s\"%s%s}%s}",
             timebuf, id_json, esc_host, reason, after, until, labels_json);
}

int ps_format_forward_json(const ps_config_t *cfg, const ps_fwd_entry_t *e,
                           char *buf, size_t len) {
    if (!buf || len == 0)
        return -1;
    buf[0] = '\0';
    // Every body must carry its event.id: receivers dedupe on it.
    char id_json[PS_EVENT_ID_MAX + 8];
    format_event_id_json(e->ev.event_id, id_json, sizeof(id_json));
    if (id_json[0] == '\0')
        return -1;

    const ps_pam_event_t *ev = &e->ev;
    switch (e->kind) {
    case PS_FWD_EVENT:
        format_event_json(cfg, ev, buf, len);
        break;
    case PS_FWD_BRUTE_IP:
        format_brute_json(cfg, ev->event_id, ev->source_ip, e->attempts,
                          e->window_sec, ev->username, ev->hostname,
                          ev->timestamp_usec, ev->pid, buf, len);
        break;
    case PS_FWD_BRUTE_LOCAL:
        format_local_brute_json(cfg, ev->event_id, ev->service, ev->username,
                                ev->target_username, e->attempts, e->window_sec,
                                ev->hostname, ev->timestamp_usec, ev->pid, buf,
                                len);
        break;
    case PS_FWD_AFTER_FAILURES:
        format_login_after_failures_json(cfg, ev->event_id, ev, e->failures,
                                         e->window_sec, buf, len);
        break;
    case PS_FWD_HEARTBEAT: {
        ps_heartbeat_t hb = {.event_id = ev->event_id,
                             .stream = e->stream,
                             .hostname = ev->hostname,
                             .last_sequence = e->last_sequence,
                             .interval_sec = e->heartbeat_sec,
                             .timestamp_usec = ev->timestamp_usec,
                             .version = e->version[0] ? e->version : NULL};
        format_heartbeat_json(cfg, &hb, buf, len);
        break;
    }
    case PS_FWD_GAP:
        format_gap_json(cfg, e, buf, len);
        break;
    case PS_FWD_SUDO: {
        // The entry was written under the config of its time; send no more
        // than the current one allows.
        ps_sudo_cmd_t sudo = e->sudo;
        ps_sudo_cmd_reduce(&sudo, cfg->sudo_command_detail);
        format_sudo_json(cfg, e->sudo_kind, &sudo, ev->event_id, buf, len);
        break;
    }
    case PS_FWD_FAIL2BAN:
        format_f2b_json(cfg, &e->f2b, ev->event_id, ev->hostname,
                        ev->timestamp_usec, buf, len);
        break;
    case PS_FWD_BANNED_LOGIN:
        format_banned_login_json(cfg, ev->event_id, ev, &e->ban, e->window_sec,
                                 buf, len);
        break;
    case PS_FWD_SKIP:
    default:
        return -1;
    }

    // snprintf truncation leaves an unterminated object: refuse it rather
    // than post broken JSON.
    size_t n = strlen(buf);
    if (n == 0 || n + 1 >= len || buf[n - 1] != '}')
        return -1;

    char frag[96];
    if (e->kind == PS_FWD_HEARTBEAT) {
        if (e->have_backlog) {
            snprintf(frag, sizeof(frag),
                     "\"forwarder\":{\"backlog\":%" PRIu64
                     ",\"oldest_age_sec\":%" PRIu64 "},",
                     e->backlog, e->oldest_age_sec);
            if (json_insert_after(buf, len, "\"pamsignal\":{", frag) < 0)
                return -1;
        }
        return 0;
    }
    if (e->kind == PS_FWD_GAP)
        return 0;

    if (!is_stream_id(e->stream))
        return -1;
    snprintf(frag, sizeof(frag), "\"stream\":\"%s\",", e->stream);
    if (json_insert_after(buf, len, "\"pamsignal\":{", frag) < 0)
        return -1;
    if (e->have_sequence) {
        snprintf(frag, sizeof(frag), "\"sequence\":%" PRIu64 ",", e->sequence);
        if (json_insert_after(buf, len, "\"event\":{", frag) < 0)
            return -1;
    }
    return 0;
}

// --- Test alert (--test-alert) ---

// Print the verdict for the channel that was just dispatched in sync mode.
// Returns 1 if it failed, 0 if curl reported success.
static int report_test_result(const char *channel) {
    int failed = 1;
    if (sync_result == 0) {
        printf("%-9s ok\n", channel);
        failed = 0;
    } else if (sync_result == PS_SYNC_NOT_RUN) {
        printf("%-9s FAILED (alert could not be built or curl could not be "
               "started)\n",
               channel);
    } else if (sync_result == 127) {
        printf("%-9s FAILED (cannot execute /usr/bin/curl; is curl "
               "installed?)\n",
               channel);
    } else {
        printf("%-9s FAILED (curl exit code %d; see the curl message above)\n",
               channel, sync_result);
    }
    fflush(stdout);
    sync_result = PS_SYNC_NOT_RUN;
    return failed;
}

int ps_notify_test(const ps_config_t *cfg, const char *hostname,
                   uint64_t timestamp_usec) {
    char text[1024];
    format_test_text(cfg, hostname, timestamp_usec, text, sizeof(text));

    // The test message uses the configured style, so it also shows the
    // operator what real alerts will look like.
    ps_pretty_msg_t pretty;
    const ps_pretty_msg_t *pretty_ptr = NULL;
    if (use_pretty(cfg)) {
        build_pretty_test(cfg, hostname, timestamp_usec, &pretty);
        pretty_ptr = &pretty;
    }

    int configured = 0;
    int failed = 0;
    sync_dispatch = 1;
    sync_result = PS_SYNC_NOT_RUN;

    for (int ch = 0; ch < PS_CHANNEL_COUNT; ch++) {
        if (!channel_configured(cfg, (ps_channel_t)ch))
            continue;
        configured++;
        dispatch_channel(cfg, (ps_channel_t)ch, text, pretty_ptr);
        failed += report_test_result(channel_name((ps_channel_t)ch));
    }
    if (cfg->webhook_url[0]) {
        configured++;
        char json[2048];
        format_test_json(cfg, hostname, timestamp_usec, json, sizeof(json));
        curl_config_t cc = webhook_curl_config(cfg);
        post_alert(&cc, json);
        failed += report_test_result("webhook");
    }

    sync_dispatch = 0;
    return configured ? failed : -1;
}

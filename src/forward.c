// The journal forwarder: `pamsignal --forward`, run by
// pamsignal-forward.service when webhook_delivery = journal. See
// docs/adr/0001-reliable-webhook-delivery.md.
//
// The daemon writes a structured journal entry for every event, detection
// and heartbeat. This process reads those entries back (only the ones
// journald attributes to pamsignal.service and the pamsignal uid), rebuilds
// the webhook JSON from their fields, posts each one and waits for the
// answer. The journal is the queue: the only state kept here is the cursor
// of the last delivered entry.

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-id128.h>
#include <systemd/sd-journal.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "forward.h"
#include "init.h"
#include "notify.h"
#include "paths.h"
#include "ps_cleanup.h"
#include "utils.h"

// Longest cursor accepted from the cursor file. A journal cursor is about
// 170 bytes.
#define PS_CURSOR_MAX 512

// Event IDs remembered to drop an entry seen twice in one run (a journal
// file and its flushed copy both open, for example).
#define PS_FWD_SEEN_RING 256

// The cursor is saved at most this often while entries keep coming, and
// always when the forwarder catches up or stops.
#define PS_FWD_SAVE_INTERVAL_USEC 1000000ULL

// Where journald keeps a persistent journal. libsystemd watches only the
// journal directories that existed when the journal was opened.
#define PS_PERSISTENT_JOURNAL_DIR "/var/log/journal"

// --- Parsing ---

static int parse_u64_field(ps_field_get_t get, void *ctx, const char *field,
                           uint64_t *out) {
    char buf[32];
    if (get(ctx, field, buf, sizeof(buf)) < 0 || buf[0] < '0' || buf[0] > '9')
        return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(buf, &end, 10);
    if (errno == ERANGE || *end != '\0')
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static int parse_int_field(ps_field_get_t get, void *ctx, const char *field,
                           long min, long max, long *out) {
    char buf[32];
    if (get(ctx, field, buf, sizeof(buf)) < 0 || buf[0] == '\0')
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(buf, &end, 10);
    if (errno == ERANGE || *end != '\0' || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

// Copies an optional text field; an absent field leaves buf empty.
static void text_field(ps_field_get_t get, void *ctx, const char *field,
                       char *buf, size_t size) {
    if (get(ctx, field, buf, size) < 0)
        buf[0] = '\0';
}

static int is_hex32(const char *s) {
    size_t n = 0;
    for (; s[n]; n++) {
        if (!((s[n] >= '0' && s[n] <= '9') || (s[n] >= 'a' && s[n] <= 'f')))
            return 0;
    }
    return n == 32;
}

// The same character set and length format_event_id_json accepts.
static int is_event_id(const char *s) {
    size_t n = 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-'))
            return 0;
    }
    return n > 0 && n < PS_EVENT_ID_MAX;
}

static int is_ip(const char *s) {
    unsigned char addr[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, s, addr) == 1 ||
           inet_pton(AF_INET6, s, addr) == 1;
}

static ps_service_t service_from_str(const char *s) {
    static const ps_service_t all[] = {PS_SERVICE_SSHD, PS_SERVICE_SUDO,
                                       PS_SERVICE_SU, PS_SERVICE_LOGIN};
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (strcmp(s, ps_service_str(all[i])) == 0)
            return all[i];
    }
    return PS_SERVICE_OTHER;
}

static ps_auth_method_t auth_method_from_str(const char *s) {
    static const ps_auth_method_t all[] = {PS_AUTH_PASSWORD, PS_AUTH_PUBLICKEY,
                                           PS_AUTH_KEYBOARD_INTERACTIVE};
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (strcmp(s, ps_auth_method_str(all[i])) == 0)
            return all[i];
    }
    return PS_AUTH_UNKNOWN;
}

static int event_type_from_action(const char *action, ps_event_type_t *out) {
    static const ps_event_type_t all[] = {
        PS_EVENT_SESSION_OPEN, PS_EVENT_SESSION_CLOSE, PS_EVENT_LOGIN_SUCCESS,
        PS_EVENT_LOGIN_FAILED};
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (strcmp(action, ps_event_action_str(all[i])) == 0) {
            *out = all[i];
            return 0;
        }
    }
    return -1;
}

// PROCESS_PID, SOURCE_IP (validated) and SOURCE_PORT, shared by several
// kinds. An absent or malformed IP leaves source_ip empty.
static void common_fields(ps_field_get_t get, void *ctx, ps_pam_event_t *ev) {
    long v;
    if (parse_int_field(get, ctx, "PROCESS_PID", 0, INT32_MAX, &v) == 0)
        ev->pid = (pid_t)v;
    if (parse_int_field(get, ctx, "SOURCE_PORT", 0, 65535, &v) == 0)
        ev->port = (int)v;
    text_field(get, ctx, "SOURCE_IP", ev->source_ip, sizeof(ev->source_ip));
    if (ev->source_ip[0] && !is_ip(ev->source_ip))
        ev->source_ip[0] = '\0';
}

// A sudo event. The daemon wrote only what sudo_command_detail allowed; a
// field the stated detail level does not carry is dropped anyway, so an
// entry can never send more than its level.
static ps_fwd_kind_t parse_sudo_entry(ps_field_get_t get, void *ctx,
                                      ps_sudo_event_t kind,
                                      ps_fwd_entry_t *out) {
    ps_sudo_cmd_t *c = &out->sudo;
    const ps_pam_event_t *ev = &out->ev;
    out->sudo_kind = kind;
    if (get(ctx, "USER_NAME", c->actor, sizeof(c->actor)) < 0 ||
        c->actor[0] == '\0')
        return PS_FWD_SKIP;
    text_field(get, ctx, "USER_TARGET_NAME", c->target, sizeof(c->target));
    text_field(get, ctx, "PROCESS_EXECUTABLE", c->program, sizeof(c->program));
    text_field(get, ctx, "PAMSIGNAL_SUDO_TTY", c->tty, sizeof(c->tty));

    char buf[PS_SECRET_RULES_MAX];
    text_field(get, ctx, "PAMSIGNAL_SUDO_DETAIL", buf, sizeof(buf));
    if (ps_sudo_detail_parse(buf, &c->detail) < 0 ||
        c->detail == PS_SUDO_DETAIL_OFF)
        c->detail = PS_SUDO_DETAIL_PROGRAM;
    if (c->detail == PS_SUDO_DETAIL_REDACTED ||
        c->detail == PS_SUDO_DETAIL_FULL) {
        text_field(get, ctx, "PAMSIGNAL_SUDO_ARGS", c->args, sizeof(c->args));
        text_field(get, ctx, "PAMSIGNAL_SUDO_CWD", c->cwd, sizeof(c->cwd));
        text_field(get, ctx, "PAMSIGNAL_SUDO_ENV", c->env, sizeof(c->env));
    }
    text_field(get, ctx, "PAMSIGNAL_SUDO_TRUNCATED", buf, sizeof(buf));
    c->truncated = strcmp(buf, "1") == 0;
    text_field(get, ctx, "PAMSIGNAL_SUDO_REASON", buf, sizeof(buf));
    c->reason = ps_sudo_reason_parse(buf);
    text_field(get, ctx, "PAMSIGNAL_SECRET_RULES", buf, sizeof(buf));
    c->secret_rules = ps_secret_rules_parse(buf) & PS_SECRET_ALL;
    if (kind == PS_SUDO_EV_SECRET && c->secret_rules == 0)
        return PS_FWD_SKIP;

    long v;
    if (parse_int_field(get, ctx, "PROCESS_USER_ID", 0, INT32_MAX, &v) == 0)
        c->uid = (uid_t)v;
    if (parse_int_field(get, ctx, "PROCESS_PID", 0, INT32_MAX, &v) == 0)
        c->pid = (pid_t)v;
    c->timestamp_usec = ev->timestamp_usec;
    memcpy(c->hostname, ev->hostname, sizeof(c->hostname));
    memcpy(c->event_id, ev->event_id, sizeof(c->event_id));
    out->kind = PS_FWD_SUDO;
    return out->kind;
}

// ip_banned / ip_unbanned. The IP and jail must pass the daemon's checks
// again; failures and bantime are optional.
static ps_fwd_kind_t parse_fail2ban_entry(ps_field_get_t get, void *ctx,
                                          const char *action,
                                          ps_fwd_entry_t *out) {
    ps_f2b_event_t *f = &out->f2b;
    memset(f, 0, sizeof(*f));
    f->action = strcmp(action, "ip_banned") == 0 ? PS_F2B_BAN : PS_F2B_UNBAN;
    f->failures = -1;
    f->bantime_sec = PS_F2B_BANTIME_UNKNOWN;
    if (!out->ev.source_ip[0] ||
        ps_ip_normalize(out->ev.source_ip, f->ip, sizeof(f->ip)) < 0)
        return PS_FWD_SKIP;
    if (get(ctx, "PAMSIGNAL_FAIL2BAN_JAIL", f->jail, sizeof(f->jail)) < 0 ||
        !ps_f2b_jail_valid(f->jail))
        return PS_FWD_SKIP;
    if (f->action == PS_F2B_BAN) {
        long v;
        if (parse_int_field(get, ctx, "PAMSIGNAL_FAIL2BAN_FAILURES", 0,
                            INT32_MAX, &v) == 0)
            f->failures = (int)v;
        char buf[32];
        if (get(ctx, "PAMSIGNAL_FAIL2BAN_BANTIME_SEC", buf, sizeof(buf)) == 0 &&
            buf[0]) {
            char *end = NULL;
            errno = 0;
            long long b = strtoll(buf, &end, 10);
            if (errno != ERANGE && *end == '\0' && b >= -1 && b <= 3153600000LL)
                f->bantime_sec = b;
        }
        if (parse_int_field(get, ctx, "PAMSIGNAL_FAIL2BAN_RESTORED", 0, 1,
                            &v) == 0)
            f->restored = (int)v;
    }
    out->kind = PS_FWD_FAIL2BAN;
    return out->kind;
}

ps_fwd_kind_t ps_forward_parse_entry(ps_field_get_t get, void *ctx,
                                     ps_fwd_entry_t *out) {
    memset(out, 0, sizeof(*out));
    out->kind = PS_FWD_SKIP;
    ps_pam_event_t *ev = &out->ev;

    char action[40];
    if (get(ctx, "EVENT_ACTION", action, sizeof(action)) < 0)
        return PS_FWD_SKIP;
    if (get(ctx, "EVENT_ID", ev->event_id, sizeof(ev->event_id)) < 0 ||
        !is_event_id(ev->event_id))
        return PS_FWD_SKIP;
    if (get(ctx, "PAMSIGNAL_STREAM", out->stream, sizeof(out->stream)) < 0 ||
        !is_hex32(out->stream))
        return PS_FWD_SKIP;
    if (parse_u64_field(get, ctx, "PAMSIGNAL_TIMESTAMP_USEC",
                        &ev->timestamp_usec) < 0)
        return PS_FWD_SKIP;
    text_field(get, ctx, "HOST_HOSTNAME", ev->hostname, sizeof(ev->hostname));

    long v;
    if (strcmp(action, "heartbeat") == 0) {
        if (parse_u64_field(get, ctx, "PAMSIGNAL_LAST_SEQUENCE",
                            &out->last_sequence) < 0 ||
            parse_int_field(get, ctx, "PAMSIGNAL_HEARTBEAT_SEC", 0, 86400, &v) <
                0)
            return PS_FWD_SKIP;
        out->heartbeat_sec = (int)v;
        text_field(get, ctx, "PAMSIGNAL_VERSION", out->version,
                   sizeof(out->version));
        out->kind = PS_FWD_HEARTBEAT;
        return out->kind;
    }

    // Everything else is numbered.
    if (parse_u64_field(get, ctx, "EVENT_SEQUENCE", &out->sequence) < 0)
        return PS_FWD_SKIP;
    out->have_sequence = 1;

    ps_sudo_event_t sudo_kind;
    if (ps_sudo_event_from_action(action, &sudo_kind) == 0)
        return parse_sudo_entry(get, ctx, sudo_kind, out);

    char buf[64];
    text_field(get, ctx, "USER_NAME", ev->username, sizeof(ev->username));
    text_field(get, ctx, "SERVICE_NAME", buf, sizeof(buf));
    ev->service = service_from_str(buf);
    text_field(get, ctx, "PAMSIGNAL_AUTH_METHOD", buf, sizeof(buf));
    ev->auth_method = auth_method_from_str(buf);
    common_fields(get, ctx, ev);

    ps_event_type_t type;
    if (event_type_from_action(action, &type) == 0) {
        ev->type = type;
        text_field(get, ctx, "PAMSIGNAL_ACTOR", ev->actor, sizeof(ev->actor));
        // The key is sent only as a pair with the shape the daemon's parser
        // keeps: a fingerprint without its type, the reverse, or any other
        // value is dropped.
        text_field(get, ctx, "PAMSIGNAL_SSH_KEY_TYPE", ev->ssh_key_type,
                   sizeof(ev->ssh_key_type));
        text_field(get, ctx, "PAMSIGNAL_SSH_KEY_FINGERPRINT",
                   ev->ssh_key_fingerprint, sizeof(ev->ssh_key_fingerprint));
        if (!ps_ssh_key_valid(ev->ssh_key_type, ev->ssh_key_fingerprint)) {
            ev->ssh_key_type[0] = '\0';
            ev->ssh_key_fingerprint[0] = '\0';
        }
        if (parse_int_field(get, ctx, "PROCESS_USER_ID", 0, INT32_MAX, &v) == 0)
            ev->uid = (uid_t)v;
        out->kind = PS_FWD_EVENT;
        return out->kind;
    }

    if (strcmp(action, "brute_force_detected") == 0) {
        if (parse_int_field(get, ctx, "PAMSIGNAL_ATTEMPTS", 0, INT32_MAX, &v) <
            0)
            return PS_FWD_SKIP;
        out->attempts = (int)v;
        if (parse_int_field(get, ctx, "PAMSIGNAL_WINDOW_SEC", 0, INT32_MAX,
                            &v) < 0)
            return PS_FWD_SKIP;
        out->window_sec = (int)v;
        if (ev->source_ip[0]) {
            out->kind = PS_FWD_BRUTE_IP;
            return out->kind;
        }
        if (get(ctx, "USER_TARGET_NAME", ev->target_username,
                sizeof(ev->target_username)) < 0)
            return PS_FWD_SKIP;
        out->kind = PS_FWD_BRUTE_LOCAL;
        return out->kind;
    }

    if (strcmp(action, "ip_banned") == 0 || strcmp(action, "ip_unbanned") == 0)
        return parse_fail2ban_entry(get, ctx, action, out);

    if (strcmp(action, "login_from_banned_ip") == 0) {
        if (!ev->source_ip[0])
            return PS_FWD_SKIP;
        if (get(ctx, "PAMSIGNAL_FAIL2BAN_JAIL", out->ban.jail,
                sizeof(out->ban.jail)) < 0 ||
            !ps_f2b_jail_valid(out->ban.jail))
            return PS_FWD_SKIP;
        if (parse_int_field(get, ctx, "PAMSIGNAL_FAIL2BAN_STILL_BANNED", 0, 1,
                            &v) < 0)
            return PS_FWD_SKIP;
        out->ban.still_banned = (int)v;
        // Times are optional: 0 or absent is unknown.
        if (parse_u64_field(get, ctx, "PAMSIGNAL_FAIL2BAN_BANNED_USEC",
                            &out->ban.banned_usec) < 0)
            out->ban.banned_usec = 0;
        if (out->ban.still_banned ||
            parse_u64_field(get, ctx, "PAMSIGNAL_FAIL2BAN_ENDED_USEC",
                            &out->ban.ended_usec) < 0)
            out->ban.ended_usec = 0;
        if (parse_int_field(get, ctx, "PAMSIGNAL_BANNED_IP_WINDOW_SEC", 0,
                            INT32_MAX, &v) < 0)
            return PS_FWD_SKIP;
        out->window_sec = (int)v;
        text_field(get, ctx, "PAMSIGNAL_SSH_KEY_TYPE", ev->ssh_key_type,
                   sizeof(ev->ssh_key_type));
        text_field(get, ctx, "PAMSIGNAL_SSH_KEY_FINGERPRINT",
                   ev->ssh_key_fingerprint, sizeof(ev->ssh_key_fingerprint));
        if (!ps_ssh_key_valid(ev->ssh_key_type, ev->ssh_key_fingerprint)) {
            ev->ssh_key_type[0] = '\0';
            ev->ssh_key_fingerprint[0] = '\0';
        }
        ev->type = PS_EVENT_LOGIN_SUCCESS;
        out->kind = PS_FWD_BANNED_LOGIN;
        return out->kind;
    }

    if (strcmp(action, "login_after_failures") == 0) {
        if (!ev->source_ip[0])
            return PS_FWD_SKIP;
        if (parse_int_field(get, ctx, "PAMSIGNAL_FAILURES", 0, INT32_MAX, &v) <
            0)
            return PS_FWD_SKIP;
        out->failures = (int)v;
        if (parse_int_field(get, ctx, "PAMSIGNAL_WINDOW_SEC", 0, INT32_MAX,
                            &v) < 0)
            return PS_FWD_SKIP;
        out->window_sec = (int)v;
        ev->type = PS_EVENT_LOGIN_SUCCESS;
        out->kind = PS_FWD_AFTER_FAILURES;
        return out->kind;
    }

    return PS_FWD_SKIP;
}

// --- Retry and resume rules ---

unsigned ps_forward_backoff_sec(unsigned attempt, int retry_after_sec,
                                uint32_t jitter) {
    unsigned base = PS_FORWARD_BACKOFF_CAP_SEC;
    if (attempt < 9)
        base = 1U << attempt;
    if (base > PS_FORWARD_BACKOFF_CAP_SEC)
        base = PS_FORWARD_BACKOFF_CAP_SEC;
    // Up to a quarter more, so many hosts that lost the same receiver do
    // not all come back in the same second.
    unsigned delay = base + jitter % (base / 4 + 1);
    if (delay > PS_FORWARD_BACKOFF_CAP_SEC)
        delay = PS_FORWARD_BACKOFF_CAP_SEC;
    if (retry_after_sec >= 0) {
        unsigned ra = (unsigned)retry_after_sec;
        if (ra > PS_FORWARD_RETRY_AFTER_CAP_SEC)
            ra = PS_FORWARD_RETRY_AFTER_CAP_SEC;
        if (ra > delay)
            delay = ra;
    }
    return delay;
}

int ps_forward_already_sent(const ps_cursor_info_t *saved, sd_id128_t boot_id,
                            uint64_t monotonic_usec, uint64_t realtime_usec) {
    if (sd_id128_equal(boot_id, saved->boot_id))
        return monotonic_usec <= saved->monotonic;
    return realtime_usec <= saved->realtime;
}

// --- Cursor file ---

int ps_forward_cursor_load(int dirfd, char *buf, size_t size) {
    if (size == 0)
        return -EINVAL;
    buf[0] = '\0';
    _cleanup_close_ int fd = openat(dirfd, PS_FORWARD_CURSOR_FILE,
                                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat st;
    if (fstat(fd, &st) < 0)
        return -errno;
    if (!S_ISREG(st.st_mode))
        return -EINVAL;
    if (st.st_size <= 0 || (uint64_t)st.st_size >= size)
        return -EINVAL;

    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -errno;
        if (n == 0)
            break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    if (got > 0 && buf[got - 1] == '\n')
        buf[--got] = '\0';

    // A cursor is printable ASCII without spaces.
    for (size_t i = 0; i < got; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c <= ' ' || c > '~') {
            buf[0] = '\0';
            return -EINVAL;
        }
    }
    if (got == 0)
        return -EINVAL;
    return 0;
}

static int write_all(int fd, const char *p, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -errno;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int ps_forward_cursor_save(int dirfd, const char *cursor) {
    static const char tmp[] = PS_FORWARD_CURSOR_FILE ".tmp";
    size_t len = strlen(cursor);
    if (len == 0 || len >= PS_CURSOR_MAX)
        return -EINVAL;

    int fd =
        openat(dirfd, tmp,
               O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -errno;
    int r = write_all(fd, cursor, len);
    if (r == 0)
        r = write_all(fd, "\n", 1);
    if (r == 0 && fsync(fd) < 0)
        r = -errno;
    if (close(fd) < 0 && r == 0)
        r = -errno;
    if (r == 0 && renameat(dirfd, tmp, dirfd, PS_FORWARD_CURSOR_FILE) < 0)
        r = -errno;
    if (r < 0) {
        unlinkat(dirfd, tmp, 0);
        return r;
    }
    // Make the rename itself durable; failing here loses nothing but the
    // newest position.
    (void)fsync(dirfd);
    return 0;
}

int ps_forward_dir_appeared(const char *dir, int *present) {
    struct stat st;
    int now = stat(dir, &st) == 0 && S_ISDIR(st.st_mode);
    int appeared = now && !*present;
    *present = now;
    return appeared;
}

// --- Runtime ---

typedef struct {
    sd_journal *j;
    int state_fd;
    char cursor[PS_CURSOR_MAX]; // last delivered entry
    int cursor_dirty;
    uint64_t last_save_usec;
    char seen[PS_FWD_SEEN_RING][PS_EVENT_ID_MAX];
    unsigned seen_next;
    uint64_t delivered;
    uint64_t rejected;
    // Boot ID given on the command line (--diagnose-forward --boot-id).
    int have_boot;
    sd_id128_t boot;
    // Set by --diagnose-forward: report on stdout, write nothing to the
    // journal.
    int quiet;
    // Whether PS_PERSISTENT_JOURNAL_DIR existed at the last check.
    int persistent;
} ps_forwarder_t;

// Where position_journal() left the journal.
typedef enum {
    PS_FWD_START_BOOT,   // no usable cursor: from the start of this boot
    PS_FWD_START_TAIL,   // no cursor and no boot ID: new entries only
    PS_FWD_START_CURSOR, // right after the saved cursor
    PS_FWD_START_WALK,   // cursor entry gone: walked from the oldest entry
} ps_fwd_start_t;

// What position_journal() found in the cursor file.
typedef enum {
    PS_FWD_CURSOR_NONE,
    PS_FWD_CURSOR_UNREADABLE,
    PS_FWD_CURSOR_OK,
} ps_fwd_cursor_state_t;

__attribute__((format(printf, 3, 4))) static void
fwd_log(const ps_forwarder_t *f, int priority, const char *fmt, ...) {
    if (f->quiet)
        return;
    va_list ap;
    va_start(ap, fmt);
    sd_journal_printv(priority, fmt, ap);
    va_end(ap);
}

static uint64_t now_usec(clockid_t clk) {
    struct timespec ts = {0};
    clock_gettime(clk, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static uint32_t jitter_value(void) {
    uint32_t r = 0;
    sd_id128_t id;
    if (sd_id128_randomize(&id) >= 0)
        memcpy(&r, id.bytes, sizeof(r));
    return r;
}

static int journal_get(void *ctx, const char *field, char *buf, size_t size) {
    sd_journal *j = ctx;
    const void *data = NULL;
    size_t len = 0;
    if (sd_journal_get_data(j, field, &data, &len) < 0)
        return -1;
    size_t flen = strlen(field);
    // data is "FIELD=value", not NUL-terminated.
    if (len < flen + 1)
        return -1;
    const char *val = (const char *)data + flen + 1;
    size_t vlen = len - flen - 1;
    if (vlen >= size || memchr(val, '\0', vlen))
        return -1;
    memcpy(buf, val, vlen);
    buf[vlen] = '\0';
    return 0;
}

static int seen_before(const ps_forwarder_t *f, const char *id) {
    for (unsigned i = 0; i < PS_FWD_SEEN_RING; i++) {
        if (f->seen[i][0] && strcmp(f->seen[i], id) == 0)
            return 1;
    }
    return 0;
}

static void remember(ps_forwarder_t *f, const char *id) {
    snprintf(f->seen[f->seen_next], PS_EVENT_ID_MAX, "%s", id);
    f->seen_next = (f->seen_next + 1) % PS_FWD_SEEN_RING;
}

static void save_cursor(ps_forwarder_t *f) {
    if (!f->cursor_dirty)
        return;
    int r = ps_forward_cursor_save(f->state_fd, f->cursor);
    if (r < 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal-forward: cannot save the cursor: %s",
                         strerror(-r));
        return;
    }
    f->cursor_dirty = 0;
    f->last_save_usec = now_usec(CLOCK_MONOTONIC);
}

// Records the current journal entry as handled (delivered, rejected or
// skipped).
static void mark_current(ps_forwarder_t *f) {
    char *c = NULL;
    if (sd_journal_get_cursor(f->j, &c) < 0 || !c)
        return;
    if (strlen(c) < sizeof(f->cursor)) {
        memcpy(f->cursor, c, strlen(c) + 1);
        f->cursor_dirty = 1;
    }
    free(c);
    if (now_usec(CLOCK_MONOTONIC) - f->last_save_usec >=
        PS_FWD_SAVE_INTERVAL_USEC)
        save_cursor(f);
}

// Waits sec seconds in one-second slices, pinging the watchdog. Returns 0,
// or -1 when asked to stop.
static int pause_sec(unsigned sec) {
    for (unsigned i = 0; i < sec && running; i++) {
        sd_notify(0, "WATCHDOG=1");
        struct timespec one = {.tv_sec = 1, .tv_nsec = 0};
        nanosleep(&one, NULL);
    }
    return running ? 0 : -1;
}

// Counts entries behind the current one (capped) and steps back to it.
static uint64_t count_backlog(sd_journal *j) {
    int n = sd_journal_next_skip(j, PS_FORWARD_BACKLOG_CAP);
    if (n <= 0)
        return 0;
    if (sd_journal_previous_skip(j, (uint64_t)n) != n)
        sd_journal_print(LOG_WARNING,
                         "pamsignal-forward: lost the journal position while "
                         "counting the backlog");
    return (uint64_t)n;
}

static const char *delivery_detail(const ps_http_result_t *res, char *buf,
                                   size_t size) {
    if (res->curl_exit < 0)
        snprintf(buf, size, "curl could not be started");
    else if (res->curl_exit != 0)
        snprintf(buf, size, "curl exit %d", res->curl_exit);
    else
        snprintf(buf, size, "HTTP %d", res->http_status);
    return buf;
}

static int reload_config(void) {
    sigset_t newmask, oldmask;
    sigemptyset(&newmask);
    sigaddset(&newmask, SIGHUP);
    sigaddset(&newmask, SIGINT);
    sigaddset(&newmask, SIGTERM);
    sigprocmask(SIG_BLOCK, &newmask, &oldmask);

    int keep_running = 1;
    ps_config_t tmp;
    if (ps_config_load(g_config_path, &tmp) != PS_OK) {
        sd_journal_print(LOG_WARNING, "pamsignal-forward: config reload "
                                      "failed, keeping current config");
    } else if (tmp.webhook_delivery != PS_WEBHOOK_JOURNAL ||
               !tmp.webhook_url[0]) {
        // The daemon now posts directly (or nothing): two senders would
        // deliver everything twice.
        sd_journal_print(LOG_NOTICE,
                         "pamsignal-forward: webhook_delivery is no longer "
                         "'journal' or webhook_url is empty; stopping");
        keep_running = 0;
    } else {
        g_config = tmp;
        sd_journal_print(LOG_INFO, "pamsignal-forward: config reloaded");
    }

    sigprocmask(SIG_SETMASK, &oldmask, NULL);
    return keep_running;
}

// Posts e until it is delivered or rejected. Returns 0 when done, -1 when
// asked to stop first. When heartbeat_backlog is set, the backlog is
// counted again before every attempt.
static int deliver(ps_forwarder_t *f, ps_fwd_entry_t *e, int heartbeat_backlog,
                   uint64_t entry_realtime) {
    unsigned attempt = 0;
    while (running) {
        if (reload_requested) {
            reload_requested = 0;
            if (!reload_config()) {
                running = 0;
                return -1;
            }
        }
        if (heartbeat_backlog) {
            uint64_t now = now_usec(CLOCK_REALTIME);
            e->have_backlog = 1;
            e->backlog = count_backlog(f->j);
            e->oldest_age_sec =
                now > entry_realtime ? (now - entry_realtime) / 1000000ULL : 0;
        }

        char json[PS_SUDO_JSON_MAX];
        if (ps_format_forward_json(&g_config, e, json, sizeof(json)) < 0) {
            sd_journal_print(LOG_WARNING,
                             "pamsignal-forward: cannot render event %s, "
                             "skipping it",
                             e->ev.event_id);
            f->rejected++;
            return 0;
        }

        ps_http_result_t res;
        ps_webhook_post_wait(&g_config, json, &res);
        ps_delivery_t d = ps_classify_delivery(&res);
        char detail[64];
        if (d == PS_DELIVERY_OK) {
            if (attempt > 0)
                sd_journal_print(LOG_NOTICE,
                                 "pamsignal-forward: webhook reachable again, "
                                 "event %s delivered after %u retries",
                                 e->ev.event_id, attempt);
            f->delivered++;
            return 0;
        }
        if (d == PS_DELIVERY_REJECTED) {
            sd_journal_print(LOG_WARNING,
                             "pamsignal-forward: webhook rejected event %s "
                             "(%s), skipping it",
                             e->ev.event_id,
                             delivery_detail(&res, detail, sizeof(detail)));
            f->rejected++;
            return 0;
        }

        unsigned wait = ps_forward_backoff_sec(attempt, res.retry_after_sec,
                                               jitter_value());
        sd_journal_print(LOG_WARNING,
                         "pamsignal-forward: webhook delivery failed (%s), "
                         "retrying event %s in %u s",
                         delivery_detail(&res, detail, sizeof(detail)),
                         e->ev.event_id, wait);
        if (attempt < 64)
            attempt++;
        if (pause_sec(wait) < 0)
            return -1;
    }
    return -1;
}

static void local_hostname(char *buf, size_t size) {
    if (gethostname(buf, size) != 0)
        snprintf(buf, size, "unknown");
    buf[size - 1] = '\0';
    for (char *p = buf; *p; p++) {
        if ((unsigned char)*p < 0x20 || *p == 0x7f)
            *p = '?';
    }
}

// Builds a delivery_gap event. The ID derives from the lost cursor, so a
// restart that finds the same gap sends the same ID.
static void make_gap(ps_fwd_entry_t *gap, const char *reason,
                     const ps_cursor_info_t *saved, uint64_t until_usec) {
    memset(gap, 0, sizeof(*gap));
    gap->kind = PS_FWD_GAP;
    gap->gap_reason = reason;
    gap->gap_until_usec = until_usec;
    gap->ev.timestamp_usec = now_usec(CLOCK_REALTIME);
    local_hostname(gap->ev.hostname, sizeof(gap->ev.hostname));
    if (saved) {
        char sid[SD_ID128_STRING_MAX];
        sd_id128_to_string(saved->seqnum_id, sid);
        gap->gap_after_usec = saved->realtime;
        snprintf(gap->ev.event_id, sizeof(gap->ev.event_id),
                 "gap-%s-%016" PRIx64, sid, saved->seqnum);
    } else {
        sd_id128_t id;
        char rid[SD_ID128_STRING_MAX] = "00000000000000000000000000000000";
        if (sd_id128_randomize(&id) >= 0)
            sd_id128_to_string(id, rid);
        snprintf(gap->ev.event_id, sizeof(gap->ev.event_id), "gap-%s", rid);
    }
}

// The current boot ID. The unit's ProcSubset=pid hides
// /proc/sys/kernel/random/boot_id, so the unit also passes it in
// PAMSIGNAL_BOOT_ID (the %b specifier), as for the daemon.
static int current_boot(const ps_forwarder_t *f, sd_id128_t *out) {
    if (f->have_boot) {
        *out = f->boot;
        return 0;
    }
    if (sd_id128_get_boot(out) >= 0)
        return 0;
    const char *env = getenv("PAMSIGNAL_BOOT_ID");
    if (env && sd_id128_from_string(env, out) >= 0)
        return 0;
    return -1;
}

// Places the journal so the next sd_journal_next() returns the first entry
// not yet delivered. *pending is set when the journal already sits on that
// entry. Fills *gap (kind PS_FWD_GAP) when entries may have been lost, and
// *cursor_state with what the cursor file held. Returns where it started.
static ps_fwd_start_t position_journal(ps_forwarder_t *f, int *pending,
                                       ps_fwd_entry_t *gap,
                                       ps_fwd_cursor_state_t *cursor_state) {
    *pending = 0;
    *cursor_state = PS_FWD_CURSOR_NONE;
    gap->kind = PS_FWD_SKIP;
    sd_journal *j = f->j;

    char saved_str[PS_CURSOR_MAX];
    int r = ps_forward_cursor_load(f->state_fd, saved_str, sizeof(saved_str));
    ps_cursor_info_t saved = {0};
    if (r == 0 && ps_cursor_parse(saved_str, &saved) < 0)
        r = -EINVAL;

    if (r < 0) {
        if (r != -ENOENT) {
            *cursor_state = PS_FWD_CURSOR_UNREADABLE;
            fwd_log(f, LOG_WARNING,
                    "pamsignal-forward: the saved cursor cannot be read "
                    "(%s); starting at the current boot",
                    strerror(-r));
            make_gap(gap, "cursor_unreadable", NULL, 0);
        } else {
            fwd_log(f, LOG_INFO,
                    "pamsignal-forward: no saved cursor; "
                    "starting at the current boot");
        }
        sd_id128_t boot;
        if (current_boot(f, &boot) < 0 ||
            sd_journal_seek_monotonic_usec(j, boot, 0) < 0) {
            // Cannot tell where this boot starts: only new entries. Sit on
            // the last entry so the next call moves past it.
            fwd_log(f, LOG_WARNING,
                    "pamsignal-forward: boot ID unknown; "
                    "sending new entries only");
            sd_journal_seek_tail(j);
            sd_journal_previous(j);
            return PS_FWD_START_TAIL;
        }
        // After this seek libsystemd still returns the entries of earlier
        // boots kept in other journal files (the journal lab shows it), so
        // step over them to the first entry of this boot. With no entry of
        // this boot yet, the journal is left at its end and the next entry
        // written is the first one sent.
        while (sd_journal_next(j) > 0) {
            sd_id128_t entry_boot;
            uint64_t mono = 0;
            if (sd_journal_get_monotonic_usec(j, &mono, &entry_boot) >= 0 &&
                sd_id128_equal(entry_boot, boot)) {
                *pending = 1;
                break;
            }
        }
        return PS_FWD_START_BOOT;
    }

    *cursor_state = PS_FWD_CURSOR_OK;
    memcpy(f->cursor, saved_str, strlen(saved_str) + 1);
    if (sd_journal_seek_cursor(j, saved_str) >= 0 && sd_journal_next(j) > 0 &&
        sd_journal_test_cursor(j, saved_str) > 0) {
        // On the last delivered entry: the next call moves past it.
        return PS_FWD_START_CURSOR;
    }

    // The entry is gone: vacuumed, or copied by a flush under a new cursor.
    // Walk from the oldest entry and skip what was already delivered.
    sd_journal_seek_head(j);
    int first = 1;
    while (sd_journal_next(j) > 0) {
        sd_id128_t boot;
        uint64_t mono = 0, rt = 0;
        if (sd_journal_get_monotonic_usec(j, &mono, &boot) < 0 ||
            sd_journal_get_realtime_usec(j, &rt) < 0)
            continue;
        if (first) {
            first = 0;
            if (rt > saved.realtime) {
                // Even the oldest entry is newer than the last one sent.
                fwd_log(f, LOG_WARNING,
                        "pamsignal-forward: the journal no longer holds the "
                        "last delivered entry; events in between may be "
                        "lost");
                make_gap(gap, "cursor_vacuumed", &saved, rt);
            }
        }
        if (!ps_forward_already_sent(&saved, boot, mono, rt)) {
            *pending = 1;
            return PS_FWD_START_WALK;
        }
    }
    // Everything still in the journal was delivered; wait for new entries.
    return PS_FWD_START_WALK;
}

// The state directory: dir when given, else $STATE_DIRECTORY (set by
// systemd from StateDirectory=), else the compiled-in default. path
// receives the name used.
static int open_state_dir(const char *dir, char *path, size_t size) {
    const char *env = getenv("STATE_DIRECTORY");
    if (dir) {
        // Refuse rather than truncate to another directory's name.
        if (strlen(dir) >= size) {
            snprintf(path, size, "%s", "(path too long)");
            return -ENAMETOOLONG;
        }
        memcpy(path, dir, strlen(dir) + 1);
    } else if (env && env[0] == '/') {
        // systemd passes a colon-separated list; ours names one directory.
        size_t n = strcspn(env, ":");
        if (n >= size)
            return -ENAMETOOLONG;
        memcpy(path, env, n);
        path[n] = '\0';
    } else {
        snprintf(path, size, "%s", PS_DEFAULT_STATE_DIR);
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

// Opens the journal (the system journal, or the files in dir) and keeps
// only entries journald attributes to the daemon's unit and to this uid.
// Both are set by journald from the sender's credentials; SYSLOG_IDENTIFIER
// is not, any local user can write "pamsignal". Returns 0 or a negative
// errno.
static int open_forward_journal(ps_forwarder_t *f, const char *dir) {
    int r =
        dir ? sd_journal_open_directory(&f->j, dir, 0)
            : sd_journal_open(&f->j, SD_JOURNAL_LOCAL_ONLY | SD_JOURNAL_SYSTEM);
    if (r < 0) {
        f->j = NULL;
        return r;
    }
    char uid_match[32];
    snprintf(uid_match, sizeof(uid_match), "_UID=%u", (unsigned)getuid());
    if ((r = sd_journal_add_match(f->j, "_SYSTEMD_UNIT=pamsignal.service", 0)) <
            0 ||
        (r = sd_journal_add_match(f->j, uid_match, 0)) < 0) {
        sd_journal_close(f->j);
        f->j = NULL;
        return r;
    }
    return 0;
}

// Called when /var/log/journal appeared after the journal was opened: an
// operator made a volatile journal persistent (mkdir /var/log/journal,
// journalctl --flush). The open journal does not watch that directory, and
// the flush deletes the /run files it was reading, so it would never
// return another entry. Open it again and resume from the saved cursor,
// as a restart does: entries the flush copied under new cursors are
// recognised by boot ID and timestamps. Returns 0 or a negative errno.
static int reopen_journal(ps_forwarder_t *f, int *pending) {
    fwd_log(f, LOG_INFO,
            "pamsignal-forward: %s appeared (persistent journal); "
            "reopening the journal",
            PS_PERSISTENT_JOURNAL_DIR);
    save_cursor(f);
    sd_journal_close(f->j);
    f->j = NULL;
    int r = open_forward_journal(f, NULL);
    if (r < 0) {
        sd_journal_print(LOG_ERR,
                         "pamsignal-forward: cannot reopen the journal: %s",
                         strerror(-r));
        return r;
    }
    ps_fwd_entry_t gap;
    ps_fwd_cursor_state_t cursor_state;
    (void)position_journal(f, pending, &gap, &cursor_state);
    if (gap.kind == PS_FWD_GAP && deliver(f, &gap, 0, 0) == 0)
        remember(f, gap.ev.event_id);
    return 0;
}

int ps_forward_run(void) {
    if (g_config.webhook_delivery != PS_WEBHOOK_JOURNAL ||
        !g_config.webhook_url[0]) {
        sd_journal_print(LOG_ERR,
                         "pamsignal-forward: needs webhook_delivery = journal "
                         "and a webhook_url in %s",
                         g_config_path);
        fprintf(stderr,
                "pamsignal: --forward needs webhook_delivery = journal and a "
                "webhook_url in %s\n",
                g_config_path);
        return 1;
    }

    // The forwarder waits for each curl child, so it must be able to reap
    // them itself.
    struct sigaction sa_chld = {0};
    sa_chld.sa_handler = SIG_DFL;
    sigaction(SIGCHLD, &sa_chld, NULL);

    static ps_forwarder_t f;
    memset(&f, 0, sizeof(f));
    char state_path[512];
    f.state_fd = open_state_dir(NULL, state_path, sizeof(state_path));
    if (f.state_fd < 0) {
        sd_journal_print(LOG_ERR,
                         "pamsignal-forward: cannot open state directory "
                         "%s: %s",
                         state_path, strerror(-f.state_fd));
        return 1;
    }

    int r = open_forward_journal(&f, NULL);
    if (r < 0) {
        sd_journal_print(LOG_ERR,
                         "pamsignal-forward: cannot open the "
                         "journal: %s",
                         strerror(-r));
        close(f.state_fd);
        return 1;
    }

    (void)ps_forward_dir_appeared(PS_PERSISTENT_JOURNAL_DIR, &f.persistent);
    int pending = 0;
    int status = 0;
    ps_fwd_entry_t gap;
    ps_fwd_cursor_state_t cursor_state;
    (void)position_journal(&f, &pending, &gap, &cursor_state);

    sd_notify(0, "READY=1");
    sd_journal_print(LOG_INFO, "pamsignal-forward: started, posting journal "
                               "entries to the webhook");

    if (gap.kind == PS_FWD_GAP && deliver(&f, &gap, 0, 0) == 0)
        remember(&f, gap.ev.event_id);

    while (running) {
        sd_notify(0, "WATCHDOG=1");
        if (reload_requested) {
            reload_requested = 0;
            if (!reload_config())
                break;
        }

        if (!pending) {
            r = sd_journal_next(f.j);
            if (r < 0) {
                sd_journal_print(LOG_WARNING,
                                 "pamsignal-forward: journal read failed: %s",
                                 strerror(-r));
                pause_sec(1);
                continue;
            }
            if (r == 0) {
                // Caught up: make the position durable, then wait.
                save_cursor(&f);
                sd_journal_wait(f.j, 1000000);
                if (ps_forward_dir_appeared(PS_PERSISTENT_JOURNAL_DIR,
                                            &f.persistent) &&
                    reopen_journal(&f, &pending) < 0) {
                    // Exit with a failure so systemd restarts the unit.
                    status = 1;
                    break;
                }
                continue;
            }
        }
        pending = 0;

        ps_fwd_entry_t e;
        if (ps_forward_parse_entry(journal_get, f.j, &e) == PS_FWD_SKIP ||
            seen_before(&f, e.ev.event_id)) {
            mark_current(&f);
            continue;
        }

        uint64_t rt = 0;
        if (sd_journal_get_realtime_usec(f.j, &rt) < 0)
            rt = e.ev.timestamp_usec;
        if (deliver(&f, &e, e.kind == PS_FWD_HEARTBEAT, rt) < 0)
            break; // stopping: this entry stays undelivered
        remember(&f, e.ev.event_id);
        mark_current(&f);
    }

    save_cursor(&f);
    sd_journal_print(LOG_INFO,
                     "pamsignal-forward: stopping (%" PRIu64
                     " delivered, %" PRIu64 " rejected)",
                     f.delivered, f.rejected);
    if (f.j)
        sd_journal_close(f.j);
    close(f.state_fd);
    return status;
}

// --- Rehearsal (--diagnose-forward) ---

static const char *kind_name(ps_fwd_kind_t kind) {
    switch (kind) {
    case PS_FWD_EVENT:
        return "event";
    case PS_FWD_BRUTE_IP:
    case PS_FWD_BRUTE_LOCAL:
        return "brute_force_detected";
    case PS_FWD_AFTER_FAILURES:
        return "login_after_failures";
    case PS_FWD_HEARTBEAT:
        return "heartbeat";
    case PS_FWD_GAP:
        return "delivery_gap";
    case PS_FWD_SUDO:
        return "sudo";
    case PS_FWD_FAIL2BAN:
        return "fail2ban";
    case PS_FWD_BANNED_LOGIN:
        return "login_from_banned_ip";
    case PS_FWD_SKIP:
    default:
        return "skip";
    }
}

static const char *start_name(ps_fwd_start_t start) {
    switch (start) {
    case PS_FWD_START_BOOT:
        return "current_boot";
    case PS_FWD_START_TAIL:
        return "new_entries_only";
    case PS_FWD_START_CURSOR:
        return "after_cursor";
    case PS_FWD_START_WALK:
    default:
        return "walk_from_oldest";
    }
}

int ps_forward_diagnose(const ps_forward_diag_opts_t *opts, FILE *out) {
    static ps_forwarder_t f;
    memset(&f, 0, sizeof(f));
    f.quiet = 1;
    if (opts->boot_id) {
        if (sd_id128_from_string(opts->boot_id, &f.boot) < 0) {
            fprintf(stderr, "pamsignal: --boot-id needs 32 hex digits\n");
            return 1;
        }
        f.have_boot = 1;
    }

    char state_path[512];
    f.state_fd =
        open_state_dir(opts->state_dir, state_path, sizeof(state_path));
    if (f.state_fd < 0) {
        fprintf(stderr, "pamsignal: cannot open state directory %s: %s\n",
                state_path, strerror(-f.state_fd));
        return 1;
    }
    int r = open_forward_journal(&f, opts->journal_dir);
    if (r < 0) {
        fprintf(stderr, "pamsignal: cannot open the journal: %s\n",
                strerror(-r));
        close(f.state_fd);
        return 1;
    }

    int pending = 0;
    ps_fwd_entry_t gap;
    ps_fwd_cursor_state_t cursor_state;
    ps_fwd_start_t start = position_journal(&f, &pending, &gap, &cursor_state);

    fprintf(out, "pamsignal --diagnose-forward (read-only: nothing is sent "
                 "and the cursor is not changed)\n");
    fprintf(out, "journal: %s\n",
            opts->journal_dir ? opts->journal_dir : "system");
    fprintf(out, "state_dir: %s\n", state_path);
    fprintf(out, "cursor: %s\n",
            cursor_state == PS_FWD_CURSOR_OK
                ? "ok"
                : (cursor_state == PS_FWD_CURSOR_UNREADABLE ? "unreadable"
                                                            : "none"));
    if (cursor_state == PS_FWD_CURSOR_OK)
        fprintf(out, "cursor.saved: %s\n", f.cursor);
    fprintf(out, "start: %s\n", start_name(start));
    if (gap.kind == PS_FWD_GAP)
        fprintf(out, "gap: %s after=%" PRIu64 " until=%" PRIu64 " id=%s\n",
                gap.gap_reason, gap.gap_after_usec, gap.gap_until_usec,
                gap.ev.event_id);
    else
        fprintf(out, "gap: none\n");

    uint64_t total = 0, heartbeats = 0;
    char first[PS_EVENT_ID_MAX + 32] = "";
    char last[PS_EVENT_ID_MAX + 32] = "";
    while (pending || sd_journal_next(f.j) > 0) {
        pending = 0;
        ps_fwd_entry_t e;
        if (ps_forward_parse_entry(journal_get, f.j, &e) == PS_FWD_SKIP ||
            seen_before(&f, e.ev.event_id))
            continue;
        remember(&f, e.ev.event_id);
        total++;
        if (e.kind == PS_FWD_HEARTBEAT)
            heartbeats++;
        snprintf(last, sizeof(last), "%s %s", e.ev.event_id, kind_name(e.kind));
        if (!first[0])
            memcpy(first, last, sizeof(first));
    }
    fprintf(out, "would_send: %" PRIu64 " (heartbeats: %" PRIu64 ")\n", total,
            heartbeats);
    if (first[0]) {
        fprintf(out, "send.first: %s\n", first);
        fprintf(out, "send.last: %s\n", last);
    }
    fprintf(out, "verdict: %s\n",
            gap.kind == PS_FWD_GAP
                ? "GAP (a delivery_gap event would be sent first)"
                : "CLEAN");

    sd_journal_close(f.j);
    close(f.state_fd);
    return gap.kind == PS_FWD_GAP ? 3 : 0;
}

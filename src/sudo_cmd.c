#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>

#include "sudo_cmd.h"

// --- Events ---

static const ps_sudo_event_info_t ps_sudo_events[PS_SUDO_EV_COUNT] = {
    [PS_SUDO_EV_COMMAND] = {"sudo_command", "SUDO_COMMAND", "process",
                            "[\"process\"]", "event", "success", 3, LOG_INFO,
                            ""},
    [PS_SUDO_EV_DENIED] = {"sudo_denied", "SUDO_DENIED",
                           "authentication,intrusion_detection",
                           "[\"authentication\",\"intrusion_detection\"]",
                           "alert", "failure", 8, LOG_WARNING, ""},
    [PS_SUDO_EV_SECRET] = {"secret_on_command_line", "SECRET_ON_COMMAND_LINE",
                           "process", "[\"process\"]", "alert", "unknown", 5,
                           LOG_WARNING, "-sec"},
    [PS_SUDO_EV_FORGED] = {"sudo_log_forged", "SUDO_LOG_FORGED",
                           "process,intrusion_detection",
                           "[\"process\",\"intrusion_detection\"]", "alert",
                           "unknown", 8, LOG_WARNING, ""},
};

const ps_sudo_event_info_t *ps_sudo_event_info(ps_sudo_event_t ev) {
    if ((unsigned)ev >= PS_SUDO_EV_COUNT)
        return NULL;
    return &ps_sudo_events[ev];
}

int ps_sudo_event_from_action(const char *action, ps_sudo_event_t *out) {
    if (!action)
        return -1;
    for (int i = 0; i < PS_SUDO_EV_COUNT; i++) {
        if (strcmp(action, ps_sudo_events[i].action) == 0) {
            *out = (ps_sudo_event_t)i;
            return 0;
        }
    }
    return -1;
}

// Replace control characters with '?'. sudo already writes them as "#012",
// so this only matters for a line that did not come from sudo's escaping.
static void sudo_sanitize(char *s) {
    for (; *s; s++) {
        if (iscntrl((unsigned char)*s))
            *s = '?';
    }
}

static int count_str(const char *hay, const char *needle) {
    int n = 0;
    size_t len = strlen(needle);
    for (const char *p = strstr(hay, needle); p; p = strstr(p + len, needle))
        n++;
    return n;
}

// Copies src[0..n) into dst. When it does not fit, cuts at the last space
// that fits (or anywhere when there is none) and returns 1.
static int copy_cut(char *dst, size_t len, const char *src, size_t n) {
    if (len == 0)
        return 1;
    if (n < len) {
        memcpy(dst, src, n);
        dst[n] = '\0';
        return 0;
    }
    size_t k = len - 1;
    size_t sp = k;
    while (sp > 0 && src[sp] != ' ')
        sp--;
    if (sp > 0)
        k = sp;
    memcpy(dst, src, k);
    dst[k] = '\0';
    return 1;
}

// --- Secret rules ---

typedef struct {
    char *buf;
    size_t len;
    size_t pos;
    int cut;
} ps_out_t;

// Appends s[0..n) unless it does not fit; then stops for good, so the text
// is cut between two pieces (a word, a space, a replacement), never inside
// one.
static void out_put(ps_out_t *o, const char *s, size_t n) {
    if (!o->buf || o->cut)
        return;
    if (o->pos + n >= o->len) {
        o->cut = 1;
        return;
    }
    memcpy(o->buf + o->pos, s, n);
    o->pos += n;
    o->buf[o->pos] = '\0';
}

static void out_redacted(ps_out_t *o) {
    out_put(o, PS_SUDO_REDACTED, sizeof(PS_SUDO_REDACTED) - 1);
}

// Case-insensitive search for needle in s[0..n).
static int contains_ci(const char *s, size_t n, const char *needle) {
    size_t m = strlen(needle);
    for (size_t i = 0; i + m <= n; i++) {
        if (strncasecmp(s + i, needle, m) == 0)
            return 1;
    }
    return 0;
}

static int ends_with_ci(const char *s, size_t n, const char *suffix) {
    size_t m = strlen(suffix);
    return n >= m && strncasecmp(s + n - m, suffix, m) == 0;
}

static int equals_ci(const char *s, size_t n, const char *word) {
    return strlen(word) == n && strncasecmp(s, word, n) == 0;
}

// An option or variable name that names a secret. Names of a file or path
// holding one ("--token-file", "--password-path") are not secrets.
static int secret_name(const char *s, size_t n) {
    static const char *const words[] = {
        "password",   "passwd",      "secret",      "token",
        "apikey",     "api-key",     "api_key",     "access-key",
        "access_key", "private-key", "private_key", "credential"};
    if (ends_with_ci(s, n, "file") || ends_with_ci(s, n, "path") ||
        ends_with_ci(s, n, "-env") || ends_with_ci(s, n, "_env"))
        return 0;
    if (equals_ci(s, n, "pass") || equals_ci(s, n, "pwd"))
        return 1;
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        if (contains_ci(s, n, words[i]))
            return 1;
    }
    return 0;
}

static int is_mysql_family(const char *base) {
    static const char *const names[] = {
        "mysql",        "mysqldump",     "mysqladmin",     "mysqlimport",
        "mysqlcheck",   "mysqlshow",     "mysqlpump",      "mariadb",
        "mariadb-dump", "mariadb-admin", "mariadb-import", "mariadb-check",
        "mariadb-show"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(base, names[i]) == 0)
            return 1;
    }
    return 0;
}

// Options whose value is the next word.
static int secret_option_takes_next(const char *s, size_t n, const char *base) {
    static const char *const opts[] = {
        "--token",        "--secret",     "--api-key",       "--apikey",
        "--access-token", "--auth-token", "--client-secret", "--private-key"};
    for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
        if (equals_ci(s, n, opts[i]))
            return 1;
    }
    // mysql's bare --password prompts instead of taking the next word.
    if ((equals_ci(s, n, "--password") || equals_ci(s, n, "--passwd")) &&
        !is_mysql_family(base))
        return 1;
    if (n == 2 && s[0] == '-' && s[1] == 'p' &&
        (strcmp(base, "sshpass") == 0 || strcmp(base, "useradd") == 0 ||
         strcmp(base, "usermod") == 0))
        return 1;
    return 0;
}

// A header name whose value is a credential: "Authorization:",
// "Proxy-Authorization:", "X-API-Key:", "X-Auth-Token:", "Private-Token:".
// The word may carry an option in front ("-HAuthorization:").
static int secret_header(const char *s, size_t n) {
    return ends_with_ci(s, n, "authorization:") ||
           ends_with_ci(s, n, "-key:") || ends_with_ci(s, n, "_key:") ||
           ends_with_ci(s, n, "apikey:") || ends_with_ci(s, n, "-token:") ||
           ends_with_ci(s, n, "_token:");
}

static int is_scheme_word(const char *s, size_t n) {
    return equals_ci(s, n, "bearer") || equals_ci(s, n, "basic") ||
           equals_ci(s, n, "token") || equals_ci(s, n, "digest") ||
           equals_ci(s, n, "negotiate");
}

static int token_char(int c) {
    return isalnum(c) || c == '_' || c == '-';
}

// Length of a well-known credential starting at s (0 when none). Each
// prefix needs enough characters after it to be the real thing.
static size_t known_token_len(const char *s, size_t n) {
    static const struct {
        const char *prefix;
        size_t min_rest;
    } prefixes[] = {{"ghp_", 30},     {"gho_", 30},    {"ghu_", 30},
                    {"ghs_", 30},     {"ghr_", 30},    {"github_pat_", 20},
                    {"glpat-", 20},   {"xoxb-", 10},   {"xoxp-", 10},
                    {"xoxa-", 10},    {"xoxr-", 10},   {"xoxs-", 10},
                    {"sk_live_", 16}, {"rk_live_", 16}};
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t m = strlen(prefixes[i].prefix);
        if (n < m || strncmp(s, prefixes[i].prefix, m) != 0)
            continue;
        size_t k = m;
        while (k < n && token_char((unsigned char)s[k]))
            k++;
        if (k - m >= prefixes[i].min_rest)
            return k;
    }
    // AWS access key ID: AKIA or ASIA and 16 upper-case letters or digits.
    if (n >= 20 && (strncmp(s, "AKIA", 4) == 0 || strncmp(s, "ASIA", 4) == 0)) {
        size_t k = 4;
        while (k < 20 &&
               (isupper((unsigned char)s[k]) || isdigit((unsigned char)s[k])))
            k++;
        if (k == 20 && (n == 20 || !isalnum((unsigned char)s[20])))
            return 20;
    }
    return 0;
}

// Writes the word with each well-known credential in it replaced; returns
// 1 when there was one.
static int put_known_tokens(ps_out_t *o, const char *s, size_t n) {
    int found = 0;
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        if (i > 0 && isalnum((unsigned char)s[i - 1]))
            continue;
        size_t k = known_token_len(s + i, n - i);
        if (k == 0)
            continue;
        out_put(o, s + start, i - start);
        out_redacted(o);
        found = 1;
        i += k - 1;
        start = i + 1;
    }
    out_put(o, s + start, n - start);
    return found;
}

// "scheme://user:pass@host": the span of pass, or 0. The password ends at
// the last '@' of the authority, as curl reads it, so an '@' inside it
// does not leave the rest in the clear.
static int url_password(const char *s, size_t n, size_t *from, size_t *to) {
    for (size_t i = 0; i + 3 <= n; i++) {
        if (strncmp(s + i, "://", 3) != 0)
            continue;
        size_t a = i + 3;
        size_t end = a;
        while (end < n && s[end] != '/' && s[end] != '?' && s[end] != '#')
            end++;
        size_t at = end;
        while (at > a && s[at - 1] != '@')
            at--;
        if (at == a)
            return 0; // no '@'
        at--;
        const char *colon = memchr(s + a, ':', at - a);
        if (!colon || (size_t)(colon - s) + 1 >= at)
            return 0;
        *from = (size_t)(colon - s) + 1;
        *to = at;
        return 1;
    }
    return 0;
}

// A NAME=VALUE word whose name names a secret: the offset of VALUE, or 0.
static size_t secret_variable(const char *s, size_t n) {
    const char *eq = memchr(s, '=', n);
    if (!eq || eq == s || (size_t)(eq - s) + 1 >= n)
        return 0;
    size_t name_len = (size_t)(eq - s);
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_'))
        return 0;
    for (size_t i = 0; i < name_len; i++) {
        if (!(isalnum((unsigned char)s[i]) || s[i] == '_'))
            return 0;
    }
    // The working directory is not a secret.
    if (equals_ci(s, name_len, "PWD") || equals_ci(s, name_len, "OLDPWD"))
        return 0;
    // MYSQL_PWD, REDIS_PASS; a bare "pass" inside a word (BYPASS,
    // PASSENGER_ENV) is not one.
    if (!(secret_name(s, name_len) || ends_with_ci(s, name_len, "_pwd") ||
          ends_with_ci(s, name_len, "_pass")))
        return 0;
    return name_len + 1;
}

typedef enum {
    PS_PENDING_NONE,
    PS_PENDING_VALUE,   // redact the next word (rule in pending_rule)
    PS_PENDING_HEADER,  // after a credential header: scheme or value
    PS_PENDING_USERPASS // curl -u: "user:pass"
} ps_pending_t;

unsigned ps_secret_scan(const char *program, const char *text, char *redacted,
                        size_t len, int *cut) {
    ps_out_t o = {redacted, len, 0, 0};
    if (redacted && len)
        redacted[0] = '\0';
    if (cut)
        *cut = 0;
    if (!text)
        return 0;

    const char *base = "";
    if (program) {
        const char *slash = strrchr(program, '/');
        base = slash ? slash + 1 : program;
    }
    int is_curl = strcmp(base, "curl") == 0;
    int is_mysql = is_mysql_family(base);

    unsigned rules = 0;
    ps_pending_t pending = PS_PENDING_NONE;
    unsigned pending_rule = 0;
    const char *p = text;
    while (*p) {
        if (*p == ' ') {
            out_put(&o, p, 1);
            p++;
            continue;
        }
        size_t n = strcspn(p, " ");
        const char *w = p;
        p += n;

        if (pending == PS_PENDING_HEADER && is_scheme_word(w, n)) {
            out_put(&o, w, n);
            pending = PS_PENDING_VALUE;
            continue;
        }
        if (pending == PS_PENDING_VALUE || pending == PS_PENDING_HEADER) {
            rules |= pending_rule;
            out_redacted(&o);
            pending = PS_PENDING_NONE;
            continue;
        }
        if (pending == PS_PENDING_USERPASS) {
            pending = PS_PENDING_NONE;
            const char *colon = memchr(w, ':', n);
            if (colon && (size_t)(colon - w) + 1 < n) {
                rules |= PS_SECRET_USER_PASSWORD;
                out_put(&o, w, (size_t)(colon - w) + 1);
                out_redacted(&o);
                continue;
            }
            out_put(&o, w, n);
            continue;
        }

        // --name=value
        if (n > 2 && w[0] == '-') {
            const char *eq = memchr(w, '=', n);
            size_t dashes = w[1] == '-' ? 2 : 1;
            if (eq && (size_t)(eq - w) + 1 < n &&
                secret_name(w + dashes, (size_t)(eq - w) - dashes)) {
                rules |= PS_SECRET_OPTION;
                out_put(&o, w, (size_t)(eq - w) + 1);
                out_redacted(&o);
                continue;
            }
        }
        if (secret_option_takes_next(w, n, base)) {
            out_put(&o, w, n);
            pending = PS_PENDING_VALUE;
            pending_rule = PS_SECRET_OPTION;
            continue;
        }
        // mysql -pSECRET (a bare -p prompts)
        if (is_mysql && n > 2 && w[0] == '-' && w[1] == 'p' && w[2] != '-') {
            rules |= PS_SECRET_OPTION;
            out_put(&o, w, 2);
            out_redacted(&o);
            continue;
        }
        if (is_curl) {
            if (equals_ci(w, n, "-u") || equals_ci(w, n, "--user") ||
                equals_ci(w, n, "-U") || equals_ci(w, n, "--proxy-user")) {
                out_put(&o, w, n);
                pending = PS_PENDING_USERPASS;
                continue;
            }
            // -uuser:pass, --user=user:pass
            size_t skip = 0;
            if (n > 2 && w[0] == '-' && (w[1] == 'u' || w[1] == 'U'))
                skip = 2;
            else if (n > 7 && strncasecmp(w, "--user=", 7) == 0)
                skip = 7;
            const char *colon = skip ? memchr(w + skip, ':', n - skip) : NULL;
            if (colon && (size_t)(colon - w) + 1 < n) {
                rules |= PS_SECRET_USER_PASSWORD;
                out_put(&o, w, (size_t)(colon - w) + 1);
                out_redacted(&o);
                continue;
            }
        }
        size_t value = w[0] == '-' ? 0 : secret_variable(w, n);
        if (value) {
            rules |= PS_SECRET_VARIABLE;
            out_put(&o, w, value);
            out_redacted(&o);
            continue;
        }
        if (secret_header(w, n)) {
            out_put(&o, w, n);
            pending = PS_PENDING_HEADER;
            pending_rule = PS_SECRET_AUTH_HEADER;
            continue;
        }
        size_t from, to;
        if (url_password(w, n, &from, &to)) {
            rules |= PS_SECRET_URL_CREDENTIAL;
            out_put(&o, w, from);
            out_redacted(&o);
            out_put(&o, w + to, n - to);
            continue;
        }
        if (put_known_tokens(&o, w, n))
            rules |= PS_SECRET_KNOWN_TOKEN;
    }
    if (cut)
        *cut = o.cut;
    return rules;
}

static const struct {
    unsigned bit;
    const char *name;
} ps_secret_names[] = {
    {PS_SECRET_OPTION, "secret_option"},
    {PS_SECRET_VARIABLE, "secret_variable"},
    {PS_SECRET_AUTH_HEADER, "auth_header"},
    {PS_SECRET_URL_CREDENTIAL, "url_credential"},
    {PS_SECRET_USER_PASSWORD, "user_password"},
    {PS_SECRET_KNOWN_TOKEN, "known_token"},
};

void ps_secret_rules_str(unsigned mask, char *buf, size_t len) {
    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(ps_secret_names) / sizeof(ps_secret_names[0]);
         i++) {
        if (!(mask & ps_secret_names[i].bit))
            continue;
        int n = snprintf(buf + pos, len - pos, "%s%s", pos ? "," : "",
                         ps_secret_names[i].name);
        if (n < 0 || (size_t)n >= len - pos) {
            buf[pos] = '\0';
            return;
        }
        pos += (size_t)n;
    }
}

unsigned ps_secret_rules_parse(const char *s) {
    unsigned mask = 0;
    if (!s)
        return 0;
    while (*s) {
        size_t n = strcspn(s, ",");
        for (size_t i = 0;
             i < sizeof(ps_secret_names) / sizeof(ps_secret_names[0]); i++) {
            if (strlen(ps_secret_names[i].name) == n &&
                strncmp(s, ps_secret_names[i].name, n) == 0)
                mask |= ps_secret_names[i].bit;
        }
        s += n;
        if (*s == ',')
            s++;
    }
    return mask;
}

// --- Reasons and detail levels ---

static const struct {
    ps_sudo_reason_t reason;
    const char *status; // as sudo logs it
    const char *name;   // as pamsignal reports it
} ps_sudo_reasons[] = {
    {PS_SUDO_REASON_NOT_IN_SUDOERS, "user NOT in sudoers", "not_in_sudoers"},
    {PS_SUDO_REASON_NOT_ALLOWED, "command not allowed", "command_not_allowed"},
    {PS_SUDO_REASON_NOT_ON_HOST, "user NOT authorized on host",
     "not_allowed_on_host"},
};

const char *ps_sudo_reason_str(ps_sudo_reason_t reason) {
    for (size_t i = 0; i < sizeof(ps_sudo_reasons) / sizeof(ps_sudo_reasons[0]);
         i++) {
        if (ps_sudo_reasons[i].reason == reason)
            return ps_sudo_reasons[i].name;
    }
    return "";
}

ps_sudo_reason_t ps_sudo_reason_parse(const char *s) {
    for (size_t i = 0;
         s && i < sizeof(ps_sudo_reasons) / sizeof(ps_sudo_reasons[0]); i++) {
        if (strcmp(s, ps_sudo_reasons[i].name) == 0)
            return ps_sudo_reasons[i].reason;
    }
    return PS_SUDO_REASON_NONE;
}

static const char *const ps_detail_names[] = {"off", "program", "redacted",
                                              "full"};

const char *ps_sudo_detail_str(ps_sudo_detail_t detail) {
    if ((unsigned)detail < sizeof(ps_detail_names) / sizeof(ps_detail_names[0]))
        return ps_detail_names[detail];
    return "program";
}

int ps_sudo_detail_parse(const char *s, ps_sudo_detail_t *out) {
    for (size_t i = 0;
         s && i < sizeof(ps_detail_names) / sizeof(ps_detail_names[0]); i++) {
        if (strcasecmp(s, ps_detail_names[i]) == 0) {
            *out = (ps_sudo_detail_t)i;
            return 0;
        }
    }
    return -1;
}

// --- The sudo line ---

// Copies a field, sanitized; returns 1 when it was cut.
static int set_field(char *dst, size_t len, const char *src, size_t n) {
    int cut = copy_cut(dst, len, src, n);
    sudo_sanitize(dst);
    return cut;
}

// Keeps one field at the detail level: the rules run over src[0..n) and
// either the redacted text or src itself is stored.
static unsigned keep_field(ps_sudo_cmd_t *out, char *dst, size_t len,
                           const char *program, const char *src, size_t n,
                           int redact) {
    char raw[PS_SUDO_LINE_MAX];
    char red[PS_SUDO_LINE_MAX];
    if (n >= sizeof(raw))
        n = sizeof(raw) - 1;
    memcpy(raw, src, n);
    raw[n] = '\0';
    int cut = 0;
    unsigned rules =
        ps_secret_scan(program, raw, redact ? red : NULL, sizeof(red), &cut);
    if (redact) {
        if (set_field(dst, len, red, strlen(red)) || cut)
            out->truncated = 1;
    } else if (dst) {
        if (set_field(dst, len, raw, n))
            out->truncated = 1;
    }
    return rules;
}

static ps_sudo_reason_t reason_from_status(const char *s, size_t n) {
    for (size_t i = 0; i < sizeof(ps_sudo_reasons) / sizeof(ps_sudo_reasons[0]);
         i++) {
        if (strlen(ps_sudo_reasons[i].status) == n &&
            strncmp(s, ps_sudo_reasons[i].status, n) == 0)
            return ps_sudo_reasons[i].reason;
    }
    return PS_SUDO_REASON_NONE;
}

static const char *first_of(const char *a, const char *b) {
    if (!a)
        return b;
    if (!b)
        return a;
    return a < b ? a : b;
}

// "   alice : " (sudo pads the name to 8 columns). Copies the name to actor
// and returns what follows " : ", or NULL.
static const char *parse_actor(const char *message, char *actor, size_t len) {
    const char *p = message;
    while (*p == ' ')
        p++;
    size_t n = 0;
    while (p[n] && p[n] != ' ' && p[n] != ':' && !iscntrl((unsigned char)p[n]))
        n++;
    if (n == 0 || n >= len || strncmp(p + n, " : ", 3) != 0)
        return NULL;
    memcpy(actor, p, n);
    actor[n] = '\0';
    return p + n + 3;
}

#define PS_CONTINUED "(command continued) "

int ps_parse_sudo_line(const char *message, ps_sudo_detail_t detail,
                       ps_sudo_cmd_t *out) {
    return ps_parse_sudo_line_cut(message, 0, detail, out);
}

// sudo writes TTY=, CHROOT= (with -R) and PWD= in that order, each one
// optional; anything else in front of them is a status.
static int field_start(const char *s) {
    return strncmp(s, "TTY=", 4) == 0 || strncmp(s, "CHROOT=", 7) == 0 ||
           strncmp(s, "PWD=", 4) == 0;
}

// A line that names one command but does not have sudo's shape.
static int forged(ps_sudo_cmd_t *out, const char *fields) {
    out->status = PS_SUDO_FORGED;
    out->reason = PS_SUDO_REASON_NONE;
    out->secret_rules = ps_secret_scan(NULL, fields, NULL, 0, NULL);
    out->tty[0] = '\0';
    out->target[0] = '\0';
    out->program[0] = '\0';
    return 0;
}

int ps_parse_sudo_line_cut(const char *message, int cut,
                           ps_sudo_detail_t detail, ps_sudo_cmd_t *out) {
    memset(out, 0, sizeof(*out));
    if (!message)
        return -1;
    out->detail =
        detail == PS_SUDO_DETAIL_OFF ? PS_SUDO_DETAIL_PROGRAM : detail;

    const char *fields = parse_actor(message, out->actor, sizeof(out->actor));
    if (!fields || strncmp(fields, PS_CONTINUED, sizeof(PS_CONTINUED) - 1) == 0)
        return -1;
    out->truncated = cut ? 1 : 0;

    // An optional status before the fields.
    if (!field_start(fields)) {
        const char *semi = strstr(fields, " ; ");
        if (!semi)
            return -1;
        out->reason = reason_from_status(fields, (size_t)(semi - fields));
        if (out->reason == PS_SUDO_REASON_NONE)
            return -1; // a failed password, or a message we do not report
        out->status = PS_SUDO_DENIED;
        fields = semi + 3;
    }

    int n_user = count_str(fields, " ; USER=");
    int n_cmd = count_str(fields, " ; COMMAND=");
    int n_env = count_str(fields, " ; ENV=");
    if (n_cmd == 0 && !cut)
        return -1;
    // A cut line cannot be checked when the command is past the cut, or
    // when a value with no length limit (ENV=, CHROOT=, CWD=) could hold a
    // fake USER= and COMMAND= with the real ones past the cut.
    int unbounded =
        n_env > 0 || strstr(fields, "CHROOT=") || strstr(fields, " ; CWD=");
    if (n_user != 1 || n_cmd != 1 || n_env > 1 || (cut && unbounded) ||
        !field_start(fields))
        return forged(out, fields);

    // From here on the line names one user and one command; any field out
    // of place means it was not written by sudo.
    const char *user = strstr(fields, " ; USER=");
    const char *cmd = strstr(fields, " ; COMMAND=");
    if (user > cmd)
        return forged(out, fields);

    const char *q = fields;
    if (strncmp(q, "TTY=", 4) == 0) {
        const char *e = strstr(q, " ; ");
        if (!e || e > user)
            return forged(out, fields);
        if (set_field(out->tty, sizeof(out->tty), q + 4, (size_t)(e - q - 4)))
            out->truncated = 1;
        q = e + 3;
    }
    if (strncmp(q, "CHROOT=", 7) == 0) {
        // The root is a path of the caller's choosing; it ends at PWD= or,
        // when there is none, at USER=.
        const char *e = first_of(strstr(q, " ; PWD="), user);
        if (e > user)
            e = user;
        q = e + 3;
    }
    // PWD ends at the next field sudo writes: CHROOT= (older releases put
    // it here), CWD= or USER=. A line without PWD= keeps no directory.
    const char *cwd = q;
    const char *cwd_end = q;
    if (strncmp(q, "PWD=", 4) == 0) {
        cwd = q + 4;
        cwd_end = user;
        cwd_end = first_of(cwd_end, strstr(cwd, " ; CHROOT="));
        cwd_end = first_of(cwd_end, strstr(cwd, " ; CWD="));
        if (cwd_end > user)
            cwd_end = user;
    } else if (q != user + 3) {
        return forged(out, fields);
    }

    const char *t = user + sizeof(" ; USER=") - 1;
    const char *te = strstr(t, " ; ");
    if (!te || te > cmd)
        return forged(out, fields);
    size_t tn = (size_t)(te - t);
    if (tn == 0 || tn >= sizeof(out->target) || memchr(t, ' ', tn))
        return forged(out, fields);
    memcpy(out->target, t, tn);
    out->target[tn] = '\0';

    const char *env = strstr(fields, " ; ENV=");
    if (env && (env < user || env > cmd))
        env = NULL;

    const char *c = cmd + sizeof(" ; COMMAND=") - 1;
    size_t cn = strlen(c);
    size_t pn = strcspn(c, " ");
    if (pn == 0)
        return forged(out, fields);
    if (set_field(out->program, sizeof(out->program), c, pn))
        out->truncated = 1;
    const char *args = c[pn] == ' ' ? c + pn + 1 : c + pn;
    size_t an = cn - (size_t)(args - c);

    int keep = out->detail == PS_SUDO_DETAIL_REDACTED ||
               out->detail == PS_SUDO_DETAIL_FULL;
    int redact = out->detail == PS_SUDO_DETAIL_REDACTED;
    out->secret_rules |=
        keep_field(out, keep ? out->cwd : NULL, sizeof(out->cwd), NULL, cwd,
                   (size_t)(cwd_end - cwd), keep && redact);
    if (env) {
        const char *ev = env + sizeof(" ; ENV=") - 1;
        out->secret_rules |=
            keep_field(out, keep ? out->env : NULL, sizeof(out->env), NULL, ev,
                       (size_t)(cmd - ev), keep && redact);
    }
    out->secret_rules |=
        keep_field(out, keep ? out->args : NULL, sizeof(out->args),
                   out->program, args, an, keep && redact);
    sudo_sanitize(out->actor);
    sudo_sanitize(out->target);
    return 0;
}

static void redact_in_place(ps_sudo_cmd_t *cmd, char *field, size_t len,
                            const char *program) {
    char red[PS_SUDO_ARGS_MAX];
    int cut = 0;
    if (len > sizeof(red))
        len = sizeof(red);
    ps_secret_scan(program, field, red, len, &cut);
    memcpy(field, red, strlen(red) + 1);
    if (cut)
        cmd->truncated = 1;
}

void ps_sudo_cmd_reduce(ps_sudo_cmd_t *cmd, ps_sudo_detail_t detail) {
    if (detail == PS_SUDO_DETAIL_OFF)
        detail = PS_SUDO_DETAIL_PROGRAM;
    if (cmd->detail <= detail)
        return;
    if (detail == PS_SUDO_DETAIL_PROGRAM) {
        cmd->args[0] = '\0';
        cmd->cwd[0] = '\0';
        cmd->env[0] = '\0';
    } else {
        redact_in_place(cmd, cmd->args, sizeof(cmd->args), cmd->program);
        redact_in_place(cmd, cmd->cwd, sizeof(cmd->cwd), NULL);
        redact_in_place(cmd, cmd->env, sizeof(cmd->env), NULL);
    }
    cmd->detail = detail;
}

// --- Lines split over several journal entries ---

int ps_sudo_continuation(const char *message, char *actor, size_t actor_len,
                         const char **rest) {
    char name[64];
    const char *after = parse_actor(message, name, sizeof(name));
    if (!after || strncmp(after, PS_CONTINUED, sizeof(PS_CONTINUED) - 1) != 0)
        return 0;
    if (strlen(name) >= actor_len)
        return 0;
    memcpy(actor, name, strlen(name) + 1);
    *rest = after + sizeof(PS_CONTINUED) - 1;
    return 1;
}

int ps_sudo_line_start(const char *message, char *actor, size_t actor_len) {
    char name[64];
    const char *after = parse_actor(message, name, sizeof(name));
    if (!after || strncmp(after, PS_CONTINUED, sizeof(PS_CONTINUED) - 1) == 0)
        return 0;
    if (strlen(name) >= actor_len)
        return 0;
    memcpy(actor, name, strlen(name) + 1);
    return 1;
}

ps_sudo_pending_t *ps_sudo_pending_find(ps_sudo_pending_set_t *set, pid_t pid) {
    if (pid <= 0)
        return NULL;
    for (int i = 0; i < PS_SUDO_PENDING_SLOTS; i++) {
        if (set->slot[i].pid == pid)
            return &set->slot[i];
    }
    return NULL;
}

ps_sudo_pending_t *ps_sudo_pending_free(ps_sudo_pending_set_t *set) {
    for (int i = 0; i < PS_SUDO_PENDING_SLOTS; i++) {
        if (set->slot[i].pid == 0)
            return &set->slot[i];
    }
    return NULL;
}

ps_sudo_pending_t *ps_sudo_pending_oldest(ps_sudo_pending_set_t *set) {
    ps_sudo_pending_t *oldest = NULL;
    for (int i = 0; i < PS_SUDO_PENDING_SLOTS; i++) {
        ps_sudo_pending_t *s = &set->slot[i];
        if (s->pid != 0 && (!oldest || s->last_usec < oldest->last_usec))
            oldest = s;
    }
    return oldest;
}

// Appends n bytes of src; sets cut and stops when they do not fit.
static void pending_put(ps_sudo_pending_t *s, const char *src, size_t n) {
    if (s->cut)
        return;
    size_t room = sizeof(s->line) - 1 - s->len;
    if (n > room) {
        n = room;
        s->cut = 1;
    }
    memcpy(s->line + s->len, src, n);
    s->len += n;
    s->line[s->len] = '\0';
}

void ps_sudo_pending_begin(ps_sudo_pending_t *s, const char *actor,
                           const char *message, int msg_cut,
                           const ps_sudo_cmd_t *meta, uint64_t now_usec) {
    s->pid = meta->pid;
    s->last_usec = now_usec;
    snprintf(s->actor, sizeof(s->actor), "%s", actor);
    s->cut = 0;
    s->len = 0;
    s->line[0] = '\0';
    s->meta = *meta;
    pending_put(s, message, strlen(message));
    if (msg_cut)
        s->cut = 1;
}

void ps_sudo_pending_append(ps_sudo_pending_t *s, const char *rest, int msg_cut,
                            uint64_t now_usec) {
    s->last_usec = now_usec;
    pending_put(s, " ", 1);
    pending_put(s, rest, strlen(rest));
    if (msg_cut)
        s->cut = 1;
}

int ps_sudo_pending_take(ps_sudo_pending_t *s, ps_sudo_detail_t detail,
                         ps_sudo_cmd_t *out) {
    int r = ps_parse_sudo_line_cut(s->line, s->cut, detail, out);
    out->pid = s->meta.pid;
    out->uid = s->meta.uid;
    out->timestamp_usec = s->meta.timestamp_usec;
    memcpy(out->hostname, s->meta.hostname, sizeof(out->hostname));
    memcpy(out->event_id, s->meta.event_id, sizeof(out->event_id));
    s->pid = 0;
    s->len = 0;
    s->line[0] = '\0';
    return r;
}

int ps_sudo_rest_has_fields(const char *rest) {
    // sudo dropped the space it split at, so the rest can also start with
    // a separator missing its first space ("; USER=") or both ("USER=").
    static const char *const seps[] = {" ; USER=", " ; COMMAND=", " ; ENV="};
    for (size_t i = 0; i < sizeof(seps) / sizeof(seps[0]); i++) {
        size_t n = strlen(seps[i]);
        if (strstr(rest, seps[i]) || strncmp(rest, seps[i] + 1, n - 1) == 0 ||
            strncmp(rest, seps[i] + 3, n - 3) == 0)
            return 1;
    }
    return 0;
}

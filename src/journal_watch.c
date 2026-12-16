#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <syslog.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-journal.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "fail2ban.h"
#include "init.h"
#include "journal_watch.h"
#include "notify.h"
#include "pam_event.h"
#include "utils.h"

// --- Trusted-source allowlist ----------------------------------------
//
// The journald-recorded _EXE field is the actual on-disk path of the
// process that wrote the entry, set by the kernel via /proc/<pid>/exe at
// write time. An unprivileged user can call logger(1) (which has
// _EXE=/usr/bin/logger) to inject arbitrary text into the journal, but
// they cannot forge a different _EXE; that requires being a different
// process. So we accept events only when _EXE belongs to one of the
// PAM-stack daemons whose auth-event format we know how to parse.
//
// The allowlist applies two filters:
//   1. Path prefix: must be under a standard system directory (/usr/,
//      /bin/, /sbin/, /lib/, /lib64/, /opt/) so an attacker cannot
//      drop a binary named "sshd" into /tmp or $HOME and have it
//      treated as trusted.
//   2. Basename: must match one of the known PAM stack daemons.
//
// Extracted into a function so the test suite can drive it directly
// without spinning up a journal subscription.

static int ps_is_trusted_exe(const char *exe_path) {
    if (!exe_path || exe_path[0] == '\0')
        return 0;

    if (strncmp(exe_path, "/usr/", 5) != 0 &&
        strncmp(exe_path, "/bin/", 5) != 0 &&
        strncmp(exe_path, "/sbin/", 6) != 0 &&
        strncmp(exe_path, "/lib/", 5) != 0 &&
        strncmp(exe_path, "/lib64/", 7) != 0 &&
        strncmp(exe_path, "/opt/", 5) != 0) {
        return 0;
    }

    const char *base = strrchr(exe_path, '/');
    if (!base)
        return 0;
    base++;

    // OpenSSH 9.8+ (Ubuntu 26.04, Fedora 41+, Debian Trixie) splits the
    // server into a privilege-separated listener (`sshd`) and a
    // per-connection auth process (`sshd-session`). PAM auth events on
    // those distributions come from sshd-session, not sshd, so both
    // basenames are trusted.
    return strcmp(base, "sshd") == 0 || strcmp(base, "sshd-session") == 0 ||
           strcmp(base, "sudo") == 0 || strcmp(base, "su") == 0 ||
           strcmp(base, "login") == 0 || strcmp(base, "systemd-logind") == 0;
}

// --- Failed login tracking ---

// Key kind for an entry. Sshd brute-force is keyed by source IP (and so is
// any sudo/su that inherits an rhost from a calling SSH session). Pure local
// sudo/su brute-force has no rhost, so we key by the local actor (ruser).
typedef enum {
    PS_FAIL_KEY_IP,
    PS_FAIL_KEY_LOCAL_USER,
} ps_fail_key_type_t;

typedef struct {
    // Key holds either an IPv4/IPv6 literal (key_type == PS_FAIL_KEY_IP) or a
    // local username (key_type == PS_FAIL_KEY_LOCAL_USER). 64 bytes fits both
    // INET6_ADDRSTRLEN (46) and the project's 64-byte username buffer.
    char key[64];
    ps_fail_key_type_t key_type;
    // For local-user entries, service distinguishes sudo from su in the alert
    // payload. For IP entries it's typically PS_SERVICE_SSHD but we record
    // whatever the latest event reported.
    ps_service_t service;
    // For local-user entries, the latest target user (the user the actor was
    // trying to elevate to). Empty for IP entries.
    char target_username[64];
    int count;
    // Failures in the current unbroken run: unlike count it is not zeroed
    // when the brute-force threshold fires, only when the key goes quiet for
    // a full window or a login from it succeeds. Feeds the
    // login-after-failures check.
    int recent_fails;
    uint64_t first_attempt_usec;
    uint64_t last_attempt_usec;
    uint64_t last_brute_alert_usec;
    uint64_t last_after_fail_alert_usec;
} ps_fail_entry_t;

static ps_fail_entry_t *fail_table = NULL;
static int fail_table_count = 0;
static int fail_table_capacity = 0;

int ps_fail_table_init(int capacity) {
    if (capacity <= 0)
        return PS_ERR_INIT;

    ps_fail_entry_t *t = calloc((size_t)capacity, sizeof(ps_fail_entry_t));
    if (!t)
        return PS_ERR_INIT;

    if (fail_table) {
        // copy_count is also the final fail_table_count. The lower clamp is
        // defensive: fail_table_count is monotonically non-negative by
        // construction, but the explicit floor lets clang-analyzer prove
        // the post-state is in [0, capacity] and rules out a negative-index
        // path on the next write to fail_table.
        int copy_count = fail_table_count;
        if (copy_count > capacity)
            copy_count = capacity;
        if (copy_count < 0)
            copy_count = 0;
        memcpy(t, fail_table, (size_t)copy_count * sizeof(ps_fail_entry_t));
        fail_table_count = copy_count;
    } else {
        fail_table_count = 0;
    }

    free(fail_table);
    fail_table = t;
    fail_table_capacity = capacity;
    return PS_OK;
}

void ps_fail_table_reset(void) {
    if (ps_fail_table_init(g_config.max_tracked_ips) != PS_OK) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: fail_table reset failed; "
                         "brute-force tracking continues with prior state");
    }
}

// Derive the (key, key_type) tuple from an event. Returns 0 if the event has
// no trackable identity (no source IP and not a sudo/su local-actor case).
static int derive_fail_key(const ps_pam_event_t *event, const char **out_key,
                           ps_fail_key_type_t *out_type) {
    if (event->source_ip[0] != '\0') {
        *out_key = event->source_ip;
        *out_type = PS_FAIL_KEY_IP;
        return 1;
    }
    if ((event->service == PS_SERVICE_SUDO ||
         event->service == PS_SERVICE_SU) &&
        event->username[0] != '\0') {
        *out_key = event->username;
        *out_type = PS_FAIL_KEY_LOCAL_USER;
        return 1;
    }
    return 0;
}

// Initialise a fail_table entry from the event that just exceeded threshold.
// Centralised so create-new-entry and evict-and-reuse paths stay in sync.
static void fail_entry_init(ps_fail_entry_t *e, const char *key,
                            ps_fail_key_type_t key_type,
                            const ps_pam_event_t *event) {
    snprintf(e->key, sizeof(e->key), "%s", key);
    e->key_type = key_type;
    e->service = event->service;
    snprintf(e->target_username, sizeof(e->target_username), "%s",
             event->target_username);
    e->count = 1;
    e->recent_fails = 1;
    e->first_attempt_usec = event->timestamp_usec;
    e->last_attempt_usec = event->timestamp_usec;
    e->last_brute_alert_usec = 0;
    e->last_after_fail_alert_usec = 0;
}

// --- Event identity (docs/adr/0001-reliable-webhook-delivery.md) ------
//
// Every structured entry the daemon writes carries three fields that let a
// receiver drop duplicates and notice losses:
//
//   EVENT_ID          ECS event.id. Derived from the source PAM entry's
//                     position in the journal (ps_event_id_from_cursor), so
//                     reading the same entry twice, as in a replay after a
//                     restart, yields the same ID. Detections append a
//                     suffix ("-bf", "-laf") to the ID of the entry that
//                     triggered them.
//   PAMSIGNAL_STREAM  Random per daemon start.
//   EVENT_SEQUENCE    ECS event.sequence: 1, 2, 3, ... within the stream.
//                     A missing number in one stream is a lost entry; a new
//                     stream is a restart. Kept across SIGHUP, never stored
//                     on disk.

static char stream_id[SD_ID128_STRING_MAX];
static uint64_t stream_seq = 0;

// Returns the stream ID, choosing it on first use. If the kernel cannot
// supply random bytes, systemd's ID for this start of the unit (also in
// every entry as _SYSTEMD_INVOCATION_ID) is used instead; only without
// both is the stream all zeros, which a receiver can still tell apart from
// any real stream, but not from another all-zero start.
static const char *ps_stream_id(void) {
    if (stream_id[0] == '\0') {
        sd_id128_t id = SD_ID128_NULL;
        if (sd_id128_randomize(&id) < 0 && sd_id128_get_invocation(&id) < 0) {
            id = SD_ID128_NULL;
            sd_journal_print(LOG_ERR, "pamsignal: no random or invocation "
                                      "stream ID, using zeros");
        }
        sd_id128_to_string(id, stream_id);
    }
    return stream_id;
}

// Per-entry identity and timing fields, formatted for sd_journal_send().
typedef struct {
    char seq[24];
    char ts[24];
} ps_entry_stamp_t;

// Takes the next sequence number and formats the event time (the source
// entry's realtime, which becomes @timestamp in the webhook JSON).
static void ps_entry_stamp(ps_entry_stamp_t *st, uint64_t timestamp_usec) {
    stream_seq++;
    snprintf(st->seq, sizeof(st->seq), "%" PRIu64, stream_seq);
    snprintf(st->ts, sizeof(st->ts), "%" PRIu64, timestamp_usec);
}

// Writes base + suffix into buf, or an empty string when base is empty or
// the result would not fit: a truncated ID could collide with another one.
static void ps_derived_event_id(const char *base, const char *suffix, char *buf,
                                size_t size) {
    if (!buf || size == 0)
        return;
    buf[0] = '\0';
    if (!base || base[0] == '\0' || !suffix)
        return;
    size_t base_len = strlen(base);
    size_t suffix_len = strlen(suffix);
    if (base_len >= size || suffix_len >= size - base_len)
        return;
    memcpy(buf, base, base_len);
    memcpy(buf + base_len, suffix, suffix_len + 1);
}

static void emit_brute_force_alert(const ps_fail_entry_t *entry,
                                   const ps_pam_event_t *event,
                                   int notify_allowed) {
    char attempts_str[16];
    char window_str[16];
    char pid_str[32];
    char event_id[PS_EVENT_ID_MAX];
    ps_entry_stamp_t st;
    snprintf(attempts_str, sizeof(attempts_str), "%d", entry->count);
    snprintf(window_str, sizeof(window_str), "%d", g_config.fail_window_sec);
    snprintf(pid_str, sizeof(pid_str), "%d", (int)event->pid);
    ps_derived_event_id(event->event_id, "-bf", event_id, sizeof(event_id));
    ps_entry_stamp(&st, event->timestamp_usec);

    if (entry->key_type == PS_FAIL_KEY_IP) {
        // ECS-aligned structured fields only. event.kind=alert because
        // brute-force detection is a security alert per ECS.
        sd_journal_send(
            "MESSAGE=pamsignal: BRUTE_FORCE_DETECTED ip=%s attempts=%s "
            "window=%ss user=%s",
            entry->key, attempts_str, window_str, event->username,
            "PRIORITY=%d", LOG_WARNING, "SYSLOG_IDENTIFIER=pamsignal",
            "EVENT_ACTION=brute_force_detected",
            "EVENT_CATEGORY=authentication,intrusion_detection",
            "EVENT_KIND=alert", "EVENT_OUTCOME=unknown", "EVENT_SEVERITY=8",
            "EVENT_MODULE=pamsignal", "USER_NAME=%s", event->username,
            "SOURCE_IP=%s", entry->key, "HOST_HOSTNAME=%s", event->hostname,
            "PROCESS_PID=%s", pid_str, "PAMSIGNAL_ATTEMPTS=%s", attempts_str,
            "PAMSIGNAL_WINDOW_SEC=%s", window_str, "EVENT_ID=%s", event_id,
            "EVENT_SEQUENCE=%s", st.seq, "PAMSIGNAL_STREAM=%s", ps_stream_id(),
            "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);

        if (notify_allowed) {
            ps_notify_brute_force(&g_config, event_id, entry->key, entry->count,
                                  g_config.fail_window_sec, event->username,
                                  event->hostname, event->timestamp_usec,
                                  event->pid);
        }
    } else {
        // Local sudo/su brute-force. user.name = actor (the one pressing
        // keys); user.target.name = the user being elevated to. No source.*
        // because there's no remote host for a pure-local sudo brute-force.
        sd_journal_send(
            "MESSAGE=pamsignal: BRUTE_FORCE_DETECTED actor=%s target=%s "
            "service=%s attempts=%s window=%ss",
            entry->key, entry->target_username, ps_service_str(entry->service),
            attempts_str, window_str, "PRIORITY=%d", LOG_WARNING,
            "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=brute_force_detected",
            "EVENT_CATEGORY=authentication,intrusion_detection",
            "EVENT_KIND=alert", "EVENT_OUTCOME=unknown", "EVENT_SEVERITY=8",
            "EVENT_MODULE=pamsignal", "USER_NAME=%s", entry->key,
            "USER_TARGET_NAME=%s", entry->target_username, "SERVICE_NAME=%s",
            ps_service_str(entry->service), "HOST_HOSTNAME=%s", event->hostname,
            "PROCESS_PID=%s", pid_str, "PAMSIGNAL_ATTEMPTS=%s", attempts_str,
            "PAMSIGNAL_WINDOW_SEC=%s", window_str, "EVENT_ID=%s", event_id,
            "EVENT_SEQUENCE=%s", st.seq, "PAMSIGNAL_STREAM=%s", ps_stream_id(),
            "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);

        if (notify_allowed) {
            ps_notify_local_brute_force(
                &g_config, event_id, entry->service, entry->key,
                entry->target_username, entry->count, g_config.fail_window_sec,
                event->hostname, event->timestamp_usec, event->pid);
        }
    }
}

static void ps_track_failed_login(const ps_pam_event_t *event) {
    const char *ev_key;
    ps_fail_key_type_t ev_key_type;
    if (!derive_fail_key(event, &ev_key, &ev_key_type) || !fail_table)
        return;

    uint64_t window_usec = (uint64_t)g_config.fail_window_sec * 1000000ULL;

    // Search for existing entry. (key_type, key) is the unique tuple: an IP
    // and a local username with the same string never collide.
    for (int i = 0; i < fail_table_count; i++) {
        if (fail_table[i].key_type != ev_key_type ||
            strcmp(fail_table[i].key, ev_key) != 0)
            continue;

        // Refresh service + target_username on each attempt so the alert
        // reflects the latest target if the actor is jumping between
        // multiple targets within the window.
        fail_table[i].service = event->service;
        snprintf(fail_table[i].target_username,
                 sizeof(fail_table[i].target_username), "%s",
                 event->target_username);

        // Reset if window expired
        if (event->timestamp_usec - fail_table[i].first_attempt_usec >
            window_usec) {
            fail_table[i].count = 1;
            fail_table[i].first_attempt_usec = event->timestamp_usec;
        } else {
            fail_table[i].count++;
        }

        // The run restarts once the key has been quiet for a full window.
        if (event->timestamp_usec - fail_table[i].last_attempt_usec >
            window_usec) {
            fail_table[i].recent_fails = 1;
        } else if (fail_table[i].recent_fails < INT_MAX) {
            fail_table[i].recent_fails++;
        }
        fail_table[i].last_attempt_usec = event->timestamp_usec;

        if (fail_table[i].count >= g_config.fail_threshold) {
            // Per-key cooldown: don't spam alerts for the same source. The
            // journal log entry is written every time so post-mortem
            // forensics still see every threshold breach; only the outbound
            // notification is rate-limited.
            //
            // last_brute_alert_usec == 0 means "never alerted for this key";
            // treat as cooldown-elapsed so the first breach always fires
            // regardless of how recently after epoch the event arrived.
            uint64_t cooldown_usec =
                (uint64_t)g_config.alert_cooldown_sec * 1000000ULL;
            int notify_allowed =
                (g_config.alert_cooldown_sec <= 0) ||
                (fail_table[i].last_brute_alert_usec == 0) ||
                (event->timestamp_usec - fail_table[i].last_brute_alert_usec >=
                 cooldown_usec);

            emit_brute_force_alert(&fail_table[i], event, notify_allowed);
            if (notify_allowed)
                fail_table[i].last_brute_alert_usec = event->timestamp_usec;

            fail_table[i].count = 0;
            fail_table[i].first_attempt_usec = event->timestamp_usec;
        }
        return;
    }

    // New entry
    if (fail_table_count < fail_table_capacity) {
        fail_entry_init(&fail_table[fail_table_count++], ev_key, ev_key_type,
                        event);
        return;
    }

    // Table full: evict oldest entry
    int oldest = 0;
    for (int i = 1; i < fail_table_capacity; i++) {
        if (fail_table[i].last_attempt_usec <
            fail_table[oldest].last_attempt_usec)
            oldest = i;
    }
    fail_entry_init(&fail_table[oldest], ev_key, ev_key_type, event);
}

// --- Login-after-failures detection ---
//
// A successful login from an IP that has just produced a run of failures is
// the strongest signal this daemon can give that a password was guessed. It
// is checked on every remote LOGIN_SUCCESS and deliberately ignores
// trusted_sources: it is the one alert an operator must never miss. It fires
// at most once per run (the run is cleared here), and repeat chat alerts for
// the same IP are spaced by alert_cooldown_sec like brute-force ones.
//
// Returns 1 if the login was flagged, 0 otherwise.
static int ps_check_login_after_failures(const ps_pam_event_t *event) {
    if (g_config.success_after_fail_threshold <= 0 || !fail_table ||
        event->source_ip[0] == '\0')
        return 0;

    uint64_t window_usec = (uint64_t)g_config.fail_window_sec * 1000000ULL;

    for (int i = 0; i < fail_table_count; i++) {
        if (fail_table[i].key_type != PS_FAIL_KEY_IP ||
            strcmp(fail_table[i].key, event->source_ip) != 0)
            continue;

        int fails = fail_table[i].recent_fails;
        uint64_t since_last_fail =
            event->timestamp_usec >= fail_table[i].last_attempt_usec
                ? event->timestamp_usec - fail_table[i].last_attempt_usec
                : 0;

        // A success ends the run whether or not it is flagged, so one
        // suspicious login produces exactly one alert.
        fail_table[i].recent_fails = 0;

        if (since_last_fail > window_usec ||
            fails < g_config.success_after_fail_threshold)
            return 0;

        char fails_str[16];
        char window_str[16];
        char port_str[16];
        char pid_str[32];
        char event_id[PS_EVENT_ID_MAX];
        ps_entry_stamp_t st;
        snprintf(fails_str, sizeof(fails_str), "%d", fails);
        snprintf(window_str, sizeof(window_str), "%d",
                 g_config.fail_window_sec);
        snprintf(port_str, sizeof(port_str), "%d", event->port);
        snprintf(pid_str, sizeof(pid_str), "%d", (int)event->pid);
        ps_derived_event_id(event->event_id, "-laf", event_id,
                            sizeof(event_id));
        ps_entry_stamp(&st, event->timestamp_usec);

        sd_journal_send(
            "MESSAGE=pamsignal: LOGIN_AFTER_FAILURES ip=%s user=%s "
            "failures=%s window=%ss auth=%s",
            event->source_ip, event->username, fails_str, window_str,
            ps_auth_method_str(event->auth_method), "PRIORITY=%d", LOG_CRIT,
            "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=login_after_failures",
            "EVENT_CATEGORY=authentication,intrusion_detection",
            "EVENT_KIND=alert", "EVENT_OUTCOME=success", "EVENT_SEVERITY=9",
            "EVENT_MODULE=pamsignal", "USER_NAME=%s", event->username,
            "SOURCE_IP=%s", event->source_ip, "SOURCE_PORT=%s", port_str,
            "SERVICE_NAME=%s", ps_service_str(event->service),
            "HOST_HOSTNAME=%s", event->hostname, "PROCESS_PID=%s", pid_str,
            "PAMSIGNAL_AUTH_METHOD=%s", ps_auth_method_str(event->auth_method),
            "PAMSIGNAL_FAILURES=%s", fails_str, "PAMSIGNAL_WINDOW_SEC=%s",
            window_str, "EVENT_ID=%s", event_id, "EVENT_SEQUENCE=%s", st.seq,
            "PAMSIGNAL_STREAM=%s", ps_stream_id(),
            "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);

        // Same per-key cooldown as brute-force: the journal entry above is
        // written every time, but someone holding valid credentials must not
        // be able to flood the chat channel (and the curl child budget) by
        // looping fail,fail,fail,succeed.
        uint64_t cooldown_usec =
            (uint64_t)g_config.alert_cooldown_sec * 1000000ULL;
        int notify_allowed =
            (g_config.alert_cooldown_sec <= 0) ||
            (fail_table[i].last_after_fail_alert_usec == 0) ||
            (event->timestamp_usec - fail_table[i].last_after_fail_alert_usec >=
             cooldown_usec);
        if (notify_allowed) {
            ps_notify_login_after_failures(&g_config, event_id, event, fails,
                                           g_config.fail_window_sec);
            fail_table[i].last_after_fail_alert_usec = event->timestamp_usec;
        }
        return 1;
    }
    return 0;
}

// --- Login from an IP Fail2Ban banned ---
//
// The Fail2Ban action pamsignal ships reports each ban and unban (see
// ps_f2b_entry below and include/fail2ban.h); f2b_table remembers them. A
// successful login from an IP that is still banned, or whose ban ended at
// most banned_ip_window_sec ago, means the ban did not keep it out or the
// attacker came back after it with a working password. Like
// login_after_failures it ignores trusted_sources.

static ps_f2b_table_t f2b_table;

// Returns 1 if the login was flagged, 0 otherwise.
static int ps_check_login_from_banned_ip(const ps_pam_event_t *event) {
    if (g_config.banned_ip_window_sec <= 0 || event->source_ip[0] == '\0')
        return 0;
    uint64_t window_usec = (uint64_t)g_config.banned_ip_window_sec * 1000000ULL;
    ps_f2b_slot_t *s = ps_f2b_table_hit(&f2b_table, event->source_ip,
                                        event->timestamp_usec, window_usec);
    if (!s)
        return 0;

    ps_f2b_ban_info_t ban;
    ps_f2b_ban_info(s, event->timestamp_usec, &ban);
    char port_str[16], pid_str[32], window_str[16];
    char banned_str[24], ended_str[24];
    char event_id[PS_EVENT_ID_MAX];
    ps_entry_stamp_t st;
    snprintf(port_str, sizeof(port_str), "%d", event->port);
    snprintf(pid_str, sizeof(pid_str), "%d", (int)event->pid);
    snprintf(window_str, sizeof(window_str), "%d",
             g_config.banned_ip_window_sec);
    snprintf(banned_str, sizeof(banned_str), "%" PRIu64, ban.banned_usec);
    snprintf(ended_str, sizeof(ended_str), "%" PRIu64, ban.ended_usec);
    ps_derived_event_id(event->event_id, "-ban", event_id, sizeof(event_id));
    ps_entry_stamp(&st, event->timestamp_usec);

    sd_journal_send(
        "MESSAGE=pamsignal: LOGIN_FROM_BANNED_IP ip=%s user=%s jail=%s "
        "still_banned=%d auth=%s",
        event->source_ip, event->username, ban.jail, ban.still_banned,
        ps_auth_method_str(event->auth_method), "PRIORITY=%d", LOG_CRIT,
        "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=login_from_banned_ip",
        "EVENT_CATEGORY=authentication,intrusion_detection", "EVENT_KIND=alert",
        "EVENT_OUTCOME=success", "EVENT_SEVERITY=9", "EVENT_MODULE=pamsignal",
        "USER_NAME=%s", event->username, "SOURCE_IP=%s", event->source_ip,
        "SOURCE_PORT=%s", port_str, "SERVICE_NAME=%s",
        ps_service_str(event->service), "HOST_HOSTNAME=%s", event->hostname,
        "PROCESS_PID=%s", pid_str, "PAMSIGNAL_AUTH_METHOD=%s",
        ps_auth_method_str(event->auth_method), "PAMSIGNAL_SSH_KEY_TYPE=%s",
        event->ssh_key_type, "PAMSIGNAL_SSH_KEY_FINGERPRINT=%s",
        event->ssh_key_fingerprint, "PAMSIGNAL_FAIL2BAN_JAIL=%s", ban.jail,
        "PAMSIGNAL_FAIL2BAN_BANNED_USEC=%s", banned_str,
        "PAMSIGNAL_FAIL2BAN_STILL_BANNED=%d", ban.still_banned,
        "PAMSIGNAL_FAIL2BAN_ENDED_USEC=%s", ended_str,
        "PAMSIGNAL_BANNED_IP_WINDOW_SEC=%s", window_str, "EVENT_ID=%s",
        event_id, "EVENT_SEQUENCE=%s", st.seq, "PAMSIGNAL_STREAM=%s",
        ps_stream_id(), "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);

    // Per-IP chat cooldown; the journal and the webhook get every one.
    uint64_t cooldown_usec = (uint64_t)g_config.alert_cooldown_sec * 1000000ULL;
    int chat_allowed = g_config.alert_cooldown_sec <= 0 || s->alert_usec == 0 ||
                       event->timestamp_usec < s->alert_usec ||
                       event->timestamp_usec - s->alert_usec >= cooldown_usec;
    if (chat_allowed)
        s->alert_usec = event->timestamp_usec;
    ps_notify_banned_ip_login(&g_config, event_id, event, &ban,
                              g_config.banned_ip_window_sec, chat_allowed);
    return 1;
}

// Fan a parsed, already-journaled event out to chat alerts and the trackers.
static void ps_dispatch_event(const ps_pam_event_t *event) {
    // For sudo/su LOGIN_FAILED, suppress the per-event chat alert: a single
    // mistyped password would otherwise produce one Telegram/Slack ping per
    // keypress, drowning out the actually-meaningful brute-force alert that
    // ps_track_failed_login emits when the threshold is crossed. The journal
    // entry from ps_log_event still records every individual failure, so the
    // forensic trail is intact.
    int suppress_event_alert =
        event->type == PS_EVENT_LOGIN_FAILED &&
        (event->service == PS_SERVICE_SUDO || event->service == PS_SERVICE_SU);

    // trusted_sources mutes only the routine per-event ping. The brute-force
    // and login-after-failures trackers below still see the event, so a
    // compromised machine inside a trusted network cannot attack silently.
    if (!suppress_event_alert &&
        !ps_config_ip_trusted(&g_config, event->source_ip))
        ps_notify_event(&g_config, event);

    if (event->type == PS_EVENT_LOGIN_FAILED)
        ps_track_failed_login(event);
    else if (event->type == PS_EVENT_LOGIN_SUCCESS) {
        ps_check_login_after_failures(event);
        ps_check_login_from_banned_ip(event);
    }
}

// --- Journal cursors ---
//
// Cursor parsing is shared by event IDs (see ps_event_id_from_cursor) and
// the --diagnose-journal report.

// ps_cursor_info_t, ps_cursor_parse() and ps_parse_hex_u64() live in
// utils.c: the forwarder parses saved cursors too.

// Builds an event ID "<seqnum id>-<seqnum>" (32 + 16 hex digits) from a
// journal cursor. The pair names one entry in one journal file chain, is
// kept when files rotate, and carries nothing about the event itself.
// Returns 0, or -EINVAL when the cursor is malformed or buf is too small.
static int ps_event_id_from_cursor(const char *cursor, char *buf, size_t size) {
    ps_cursor_info_t ci;
    char sid[SD_ID128_STRING_MAX];

    if (!buf || size == 0)
        return -EINVAL;
    buf[0] = '\0';
    if (ps_cursor_parse(cursor, &ci) != 0)
        return -EINVAL;

    int n = snprintf(buf, size, "%s-%016" PRIx64,
                     sd_id128_to_string(ci.seqnum_id, sid), ci.seqnum);
    if (n < 0 || (size_t)n >= size) {
        buf[0] = '\0';
        return -EINVAL;
    }
    return 0;
}

// Fills buf with the event ID for an entry at cursor (NULL when it could
// not be read). Without a usable cursor the ID is random, 32 hex digits
// with no dash, so it never equals a cursor ID: still unique, but a replay
// of the entry gets a new one. Empty when buf is too small for either.
static void ps_event_id_or_random(const char *cursor, char *buf, size_t size) {
    if (cursor && ps_event_id_from_cursor(cursor, buf, size) == 0)
        return;

    sd_id128_t id;
    if (size >= SD_ID128_STRING_MAX && sd_id128_randomize(&id) >= 0)
        sd_id128_to_string(id, buf);
    else if (buf && size > 0)
        buf[0] = '\0';
}

// Fills buf with the current entry's event ID.
static void ps_entry_event_id(sd_journal *j, char *buf, size_t size) {
    char *cursor = NULL;
    if (sd_journal_get_cursor(j, &cursor) < 0)
        cursor = NULL;
    ps_event_id_or_random(cursor, buf, size);
    free(cursor);
}

// --- Event processing ---

static void ps_log_event(const ps_pam_event_t *event) {
    char timebuf[32];
    ps_format_timestamp(event->timestamp_usec, timebuf, sizeof(timebuf));

    char msg[512];
    char port_str[16];
    char pid_str[32];
    char uid_str[32];
    char severity_str[16];

    snprintf(port_str, sizeof(port_str), "%d", event->port);
    snprintf(pid_str, sizeof(pid_str), "%d", (int)event->pid);
    snprintf(uid_str, sizeof(uid_str), "%d", (int)event->uid);
    snprintf(severity_str, sizeof(severity_str), "%d",
             ps_event_severity_num(event->type));
    ps_entry_stamp_t st;
    ps_entry_stamp(&st, event->timestamp_usec);

    if (event->type == PS_EVENT_SESSION_OPEN ||
        event->type == PS_EVENT_SESSION_CLOSE) {
        char actor[80] = "";
        if (event->actor[0])
            snprintf(actor, sizeof(actor), " actor=%s", event->actor);
        snprintf(msg, sizeof(msg), "pamsignal: %s user=%s%s service=%s at %s",
                 ps_event_type_str(event->type), event->username, actor,
                 ps_service_str(event->service), timebuf);

        sd_journal_send("MESSAGE=%s", msg, "PRIORITY=%d", LOG_NOTICE,
                        "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=%s",
                        ps_event_action_str(event->type), "EVENT_CATEGORY=%s",
                        ps_event_category_str(event->type), "EVENT_KIND=%s",
                        ps_event_kind_str(event->type), "EVENT_OUTCOME=%s",
                        ps_event_outcome_str(event->type), "EVENT_SEVERITY=%s",
                        severity_str, "EVENT_MODULE=pamsignal", "USER_NAME=%s",
                        event->username, "PAMSIGNAL_ACTOR=%s", event->actor,
                        "SERVICE_NAME=%s", ps_service_str(event->service),
                        "HOST_HOSTNAME=%s", event->hostname, "PROCESS_PID=%s",
                        pid_str, "PROCESS_USER_ID=%s", uid_str, "EVENT_ID=%s",
                        event->event_id, "EVENT_SEQUENCE=%s", st.seq,
                        "PAMSIGNAL_STREAM=%s", ps_stream_id(),
                        "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);
    } else {
        char key[PS_SSH_KEY_FP_MAX + 8] = "";
        if (event->ssh_key_fingerprint[0])
            snprintf(key, sizeof(key), " key=%s", event->ssh_key_fingerprint);
        snprintf(msg, sizeof(msg),
                 "pamsignal: %s user=%s from=%s port=%d service=%s auth=%s%s "
                 "at %s",
                 ps_event_type_str(event->type), event->username,
                 event->source_ip, event->port, ps_service_str(event->service),
                 ps_auth_method_str(event->auth_method), key, timebuf);

        sd_journal_send(
            "MESSAGE=%s", msg, "PRIORITY=%d", LOG_NOTICE,
            "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=%s",
            ps_event_action_str(event->type), "EVENT_CATEGORY=%s",
            ps_event_category_str(event->type), "EVENT_KIND=%s",
            ps_event_kind_str(event->type), "EVENT_OUTCOME=%s",
            ps_event_outcome_str(event->type), "EVENT_SEVERITY=%s",
            severity_str, "EVENT_MODULE=pamsignal", "USER_NAME=%s",
            event->username, "SOURCE_IP=%s", event->source_ip, "SOURCE_PORT=%s",
            port_str, "SERVICE_NAME=%s", ps_service_str(event->service),
            "HOST_HOSTNAME=%s", event->hostname, "PROCESS_PID=%s", pid_str,
            "PROCESS_USER_ID=%s", uid_str, "PAMSIGNAL_AUTH_METHOD=%s",
            ps_auth_method_str(event->auth_method), "PAMSIGNAL_SSH_KEY_TYPE=%s",
            event->ssh_key_type, "PAMSIGNAL_SSH_KEY_FINGERPRINT=%s",
            event->ssh_key_fingerprint, "EVENT_ID=%s", event->event_id,
            "EVENT_SEQUENCE=%s", st.seq, "PAMSIGNAL_STREAM=%s", ps_stream_id(),
            "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);
    }
}

// --- Startup gate ----------------------------------------------------
//
// The daemon only alerts on entries written after it started. Seeking to
// the journal tail in ps_journal_watch_init() is the primary mechanism;
// this gate is defense in depth for anything that would otherwise move the
// read position backwards (issue #52: a restart replayed old logins).
//
// The comparison uses the journal's per-boot monotonic clock instead of
// wall-clock time, so NTP steps, RTC-less hosts and VM resume cannot make a
// fresh event look old. A fresh entry from this boot always has a monotonic
// stamp at or after the start point, so it can never be dropped.
//
// The boot ID drops every entry from a previous boot, whatever its
// monotonic stamp, and also narrows the journal match to this boot (see
// ps_journal_watch_init()). It is read from /proc/sys/kernel/random/boot_id
// when possible. Under the shipped unit that file is hidden by
// ProcSubset=pid, so the unit passes the same ID in PAMSIGNAL_BOOT_ID via
// the %b specifier. Without either source the gate compares monotonic time
// alone, which only covers a restart within one boot: on systemd 252 with a
// large multi-boot journal the seek can land near the head, and entries from
// earlier boots with long uptimes then pass the gate (issue #52, second
// report). Any other read failure leaves the gate disarmed or the entry
// accepted: a duplicate alert is preferable to a silently dropped one.
//
// A boot ID does not always mean one run of the system. Some container
// platforms (OpenVZ, issue #52, third report) restart a container without
// changing the boot ID, while its monotonic clock starts again from zero.
// Entries from an earlier run then carry this boot ID and, if that run was
// up longer, monotonic stamps after the start point. The gate therefore
// also compares the run start of each entry, its wall-clock time minus its
// monotonic time: that value only changes when the wall clock is stepped,
// and every earlier run started at a different time. The current run start
// is read from the clocks at each check, not at startup, so a clock step
// only affects entries written before the step and read after it.

#define PS_BOOT_ID_ENV "PAMSIGNAL_BOOT_ID"

// How far an entry's run start may be from the current one and still count
// as the same run. journald stamps both clocks of an entry together, so a
// fresh entry differs by microseconds; an earlier run started at least the
// daemon's start uptime earlier.
#define PS_GATE_RUN_SLACK_USEC (5LL * 1000000LL)

// a - b as a signed value, saturating instead of overflowing: the stamps
// come from journal files, which --journal-dir lets the caller choose.
static int64_t ps_usec_diff(uint64_t a, uint64_t b) {
    if (a >= b) {
        uint64_t d = a - b;
        return d > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)d;
    }

    uint64_t d = b - a;
    return d > (uint64_t)INT64_MAX ? INT64_MIN : -(int64_t)d;
}

// Reads clock in microseconds, or 0 when it cannot be read.
static uint64_t ps_clock_usec(clockid_t clock) {
    struct timespec ts;
    if (clock_gettime(clock, &ts) != 0)
        return 0;
    return ((uint64_t)ts.tv_sec * 1000000ULL) +
           ((uint64_t)ts.tv_nsec / 1000ULL);
}

static sd_id128_t start_boot_id;
static int start_boot_known = 0;
static uint64_t start_mono_usec = 0;
static int start_gate_armed = 0;
static unsigned long stale_skipped = 0;
// Entries dropped because their run start does not match this run's: an
// earlier run of the same boot ID, or a wall-clock step between journald
// writing the entry and the daemon reading it. Counted apart so a clock
// step shows up in the log.
static unsigned long other_run_skipped = 0;
// --diagnose-journal only: a fixed current run start, for replaying a
// captured layout whose clocks are not this machine's.
static int gate_run_fixed = 0;
static int64_t gate_run_usec = 0;

// Wall-clock time (usec) at which a monotonic clock read zero, given a pair
// of stamps taken together.
static int64_t ps_run_start(uint64_t realtime, uint64_t monotonic) {
    return ps_usec_diff(realtime, monotonic);
}

// Returns 1 when an entry stamped (entry_rt, entry_mono) belongs to a run
// other than the one that started at run_now.
static int ps_entry_from_other_run(uint64_t entry_rt, uint64_t entry_mono,
                                   int64_t run_now) {
    int64_t delta = 0;
    if (__builtin_sub_overflow(ps_run_start(entry_rt, entry_mono), run_now,
                               &delta))
        return 1;
    return delta > PS_GATE_RUN_SLACK_USEC || delta < -PS_GATE_RUN_SLACK_USEC;
}

// The current run start: fixed by --diagnose-journal, otherwise read from
// the clocks. Returns 0, or -1 when a clock cannot be read.
static int ps_gate_run_now(int64_t *out) {
    if (gate_run_fixed) {
        *out = gate_run_usec;
        return 0;
    }

    uint64_t rt = ps_clock_usec(CLOCK_REALTIME);
    uint64_t mono = ps_clock_usec(CLOCK_MONOTONIC);
    if (rt == 0 || mono == 0)
        return -1;
    *out = ps_run_start(rt, mono);
    return 0;
}

// Returns 1 when an entry stamped (entry_boot, entry_mono) was recorded
// before the daemon start point (start_boot, start_mono). When the start
// boot ID is known, entries from any other boot are necessarily older than
// this process; when it is not, only the monotonic stamps are compared.
static int ps_entry_predates_start(sd_id128_t entry_boot, uint64_t entry_mono,
                                   sd_id128_t start_boot, int boot_known,
                                   uint64_t start_mono) {
    if (boot_known && !sd_id128_equal(entry_boot, start_boot))
        return 1;
    return entry_mono < start_mono;
}

// Parses a boot ID passed in the environment (32 hex digits or UUID form,
// as the unit's %b specifier produces). Returns 0 on success, a negative
// errno-style value when the value is missing, malformed or all zero.
static int ps_parse_boot_id(const char *value, sd_id128_t *out) {
    if (!value || !out || value[0] == '\0')
        return -ENOENT;

    sd_id128_t id = {{0}};
    int r = sd_id128_from_string(value, &id);
    if (r < 0)
        return r;
    if (sd_id128_is_null(id))
        return -EINVAL;

    *out = id;
    return 0;
}

// What ps_start_gate_resolve() could not read, for the caller to report.
typedef struct {
    int boot_err;    // 0, or the negative errno from the kernel boot ID read
    int env_err;     // 0, or the negative errno from parsing the env value
    int env_set;     // 1 when PAMSIGNAL_BOOT_ID is set and non-empty
    int clock_errno; // 0, or errno from clock_gettime(CLOCK_MONOTONIC)
} ps_gate_status_t;

// Records the start point (boot ID and monotonic time) in the gate state.
// Logs nothing: the daemon reports through ps_start_gate_arm(), the
// read-only diagnosis prints its own findings.
static void ps_start_gate_resolve(ps_gate_status_t *st) {
    memset(st, 0, sizeof(*st));
    start_gate_armed = 0;
    start_boot_known = 0;
    stale_skipped = 0;
    other_run_skipped = 0;
    gate_run_fixed = 0;

    // The kernel's own value wins when readable (foreground runs, units
    // without ProcSubset=pid); the environment is the fallback for the
    // shipped unit.
    int r = sd_id128_get_boot(&start_boot_id);
    if (r >= 0) {
        start_boot_known = 1;
    } else {
        const char *env = getenv(PS_BOOT_ID_ENV);
        st->boot_err = r;
        st->env_set = env && env[0] != '\0';
        st->env_err = ps_parse_boot_id(env, &start_boot_id);
        if (st->env_err == 0)
            start_boot_known = 1;
    }

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        st->clock_errno = errno;
        return;
    }

    start_mono_usec =
        ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
    start_gate_armed = 1;
}

static void ps_start_gate_arm(void) {
    ps_gate_status_t st;
    ps_start_gate_resolve(&st);

    if (!start_boot_known && st.env_set) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: ignoring malformed " PS_BOOT_ID_ENV
                         " (%s), startup gate compares monotonic time "
                         "only",
                         strerror(-st.env_err));
    } else if (!start_boot_known) {
        sd_journal_print(
            LOG_WARNING,
            "pamsignal: boot ID unavailable (%s) and " PS_BOOT_ID_ENV
            " unset, startup gate compares monotonic time "
            "only",
            strerror(-st.boot_err));
    }

    if (st.clock_errno != 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: cannot read monotonic clock, startup "
                         "gate disabled: %s",
                         strerror(st.clock_errno));
    }
}

#define PS_STALE_BEFORE_START 1
#define PS_STALE_OTHER_RUN    2

// Returns PS_STALE_BEFORE_START or PS_STALE_OTHER_RUN when the current
// journal entry predates daemon start and must be skipped, 0 when it is
// new. Fails open (returns 0) when the gate is disarmed or a stamp or clock
// cannot be read.
static int ps_entry_is_stale(sd_journal *j) {
    if (!start_gate_armed)
        return 0;

    uint64_t mono = 0;
    sd_id128_t boot;
    if (sd_journal_get_monotonic_usec(j, &mono, &boot) < 0)
        return 0;

    if (ps_entry_predates_start(boot, mono, start_boot_id, start_boot_known,
                                start_mono_usec))
        return PS_STALE_BEFORE_START;

    uint64_t rt = 0;
    int64_t run_now = 0;
    if (sd_journal_get_realtime_usec(j, &rt) < 0 ||
        ps_gate_run_now(&run_now) != 0)
        return 0;

    return ps_entry_from_other_run(rt, mono, run_now) ? PS_STALE_OTHER_RUN : 0;
}

// Copies the value of journal field `name` on the current entry into buf
// as a NUL-terminated string, truncating to fit. Returns 0 on success, -1
// when the field is absent or malformed.
static int ps_entry_field(sd_journal *j, const char *name, char *buf,
                          size_t size) {
    const void *data;
    size_t length;

    if (!buf || size == 0)
        return -1;
    buf[0] = '\0';

    if (sd_journal_get_data(j, name, &data, &length) != 0)
        return -1;

    const char *val = ps_field_value(data, length);
    if (!val)
        return -1;

    size_t vlen = length - (size_t)(val - (const char *)data);
    if (vlen >= size)
        vlen = size - 1;
    memcpy(buf, val, vlen);
    buf[vlen] = '\0';
    return 0;
}

// Prevents log spoofing by verifying the executable path. journald records
// the actual /proc/<pid>/exe at write time; logger(1) and other low-priv
// injection tools cannot forge it. A missing _EXE (likely spoofed through
// /dev/log) or a malformed one is untrusted. ps_is_trusted_exe applies
// path-prefix + basename filters; see its definition above.
static int ps_entry_exe_trusted(sd_journal *j) {
    char exe[256];

    if (ps_entry_field(j, "_EXE", exe, sizeof(exe)) != 0)
        return 0;
    return ps_is_trusted_exe(exe);
}

// Whether the current entry has no _EXE and a _COMM of sudo: what sudo
// writes when it exits before journald reads /proc/<pid>/exe. Such an
// entry is trusted only after the check in ps_sudo_entry.
static int ps_entry_sudo_without_exe(sd_journal *j) {
    char buf[32];
    if (ps_entry_field(j, "_EXE", buf, sizeof(buf)) == 0)
        return 0;
    return ps_entry_field(j, "_COMM", buf, sizeof(buf)) == 0 &&
           strcmp(buf, "sudo") == 0;
}

// Reads the auth event carried by the current journal entry. Returns 1 and
// fills *event when the entry parses as an auth event written by a trusted
// executable, 0 when it is not an auth event, and -1 when it parses but
// the source executable is missing or not on the allowlist.
static int ps_entry_read_event(sd_journal *j, ps_pam_event_t *event) {
    const void *data;
    size_t length;

    // Extract MESSAGE field
    int r = sd_journal_get_data(j, "MESSAGE", &data, &length);
    if (r < 0)
        return 0;

    const char *msg_val = ps_field_value(data, length);
    if (!msg_val)
        return 0;

    // Copy message to null-terminated buffer
    size_t msg_len = length - (size_t)(msg_val - (const char *)data);
    char message[2048];
    if (msg_len >= sizeof(message))
        msg_len = sizeof(message) - 1;
    memcpy(message, msg_val, msg_len);
    message[msg_len] = '\0';

    // Parse the message
    if (ps_parse_message(message, event) != PS_OK)
        return 0;

    if (!ps_entry_exe_trusted(j))
        return -1;

    // Extract additional metadata into null-terminated buffers
    char fieldbuf[256];

    if (ps_entry_field(j, "_PID", fieldbuf, sizeof(fieldbuf)) == 0) {
        char *end;
        errno = 0;
        long pid_val = strtol(fieldbuf, &end, 10);
        if (end != fieldbuf && errno != ERANGE && pid_val >= 0 &&
            pid_val <= INT_MAX)
            event->pid = (pid_t)pid_val;
    }

    if (ps_entry_field(j, "_UID", fieldbuf, sizeof(fieldbuf)) == 0) {
        char *end;
        errno = 0;
        long uid_val = strtol(fieldbuf, &end, 10);
        if (end != fieldbuf && errno != ERANGE && uid_val >= 0 &&
            uid_val <= INT_MAX)
            event->uid = (uid_t)uid_val;
    }

    if (ps_entry_field(j, "_HOSTNAME", event->hostname,
                       sizeof(event->hostname)) == 0) {
        // Sanitize control characters
        for (char *c = event->hostname; *c; c++) {
            if (*c < 0x20 || *c == 0x7f)
                *c = '?';
        }
    }

    sd_journal_get_realtime_usec(j, &event->timestamp_usec);
    return 1;
}

// --- sudo command lines ---
//
// sudo's own log line ("alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=...")
// is read here, from entries whose _EXE is a trusted sudo binary. Lines
// sudo split over several entries are joined first (ps_sudo_pending_t), so
// each line is reported once it is complete: when the same sudo process
// logs anything else (its pam_unix session line, normally), or when no
// piece has come for PS_SUDO_PENDING_USEC (ps_sudo_flush_idle).

static ps_sudo_pending_set_t sudo_pending;
// One message at a time; static to keep 16 KB off the stack.
static char sudo_msg[PS_SUDO_LINE_MAX];

// Chat cooldown per (event, actor, program), so one user repeating a
// denied command or a command with a secret does not flood the channel,
// while a different program still gets through. The journal and the
// webhook still get every event. A full table replaces the least recently
// alerted key, which can only let an alert through early.
#define PS_SUDO_COOLDOWN_SLOTS 32

typedef struct {
    int used;
    ps_sudo_event_t kind;
    char actor[64];
    uint64_t program;   // FNV-1a of the program; a collision only shares a slot
    uint64_t last_usec; // CLOCK_MONOTONIC
} ps_sudo_cooldown_t;

static ps_sudo_cooldown_t sudo_cooldown[PS_SUDO_COOLDOWN_SLOTS];

static uint64_t ps_fnv1a(const void *data, size_t len) {
    const unsigned char *p = data;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int ps_sudo_chat_allowed(ps_sudo_event_t kind, const char *actor,
                                const char *program, uint64_t now) {
    int cooldown = g_config.alert_cooldown_sec;
    if (cooldown <= 0)
        return 1;
    uint64_t span = (uint64_t)cooldown * 1000000ULL;
    uint64_t prog = ps_fnv1a(program, strlen(program));
    ps_sudo_cooldown_t *victim = &sudo_cooldown[0];
    for (int i = 0; i < PS_SUDO_COOLDOWN_SLOTS; i++) {
        ps_sudo_cooldown_t *c = &sudo_cooldown[i];
        if (c->used && c->kind == kind && c->program == prog &&
            strcmp(c->actor, actor) == 0) {
            if (now >= c->last_usec && now - c->last_usec < span)
                return 0;
            c->last_usec = now;
            return 1;
        }
        // Prefer a free slot, then the least recently alerted one.
        if (victim->used && (!c->used || c->last_usec < victim->last_usec))
            victim = c;
    }
    victim->used = 1;
    victim->kind = kind;
    victim->program = prog;
    snprintf(victim->actor, sizeof(victim->actor), "%s", actor);
    victim->last_usec = now;
    return 1;
}

// Writes one sudo event to the journal. The entry carries only what may
// leave the host: the parser already reduced the command to the detail
// level, and secrets are named by rule, never by value.
static void ps_log_sudo(ps_sudo_event_t kind, const ps_sudo_cmd_t *cmd,
                        const char *event_id) {
    const ps_sudo_event_info_t *info = ps_sudo_event_info(kind);
    if (!info)
        return;
    char timebuf[32];
    char pid_str[16], uid_str[16], sev_str[8];
    char rules[PS_SECRET_RULES_MAX];
    char extra[PS_SECRET_RULES_MAX + 32] = "";
    ps_format_timestamp(cmd->timestamp_usec, timebuf, sizeof(timebuf));
    snprintf(pid_str, sizeof(pid_str), "%d", (int)cmd->pid);
    snprintf(uid_str, sizeof(uid_str), "%d", (int)cmd->uid);
    snprintf(sev_str, sizeof(sev_str), "%d", info->severity);
    ps_secret_rules_str(cmd->secret_rules, rules, sizeof(rules));
    const char *reason =
        kind == PS_SUDO_EV_DENIED ? ps_sudo_reason_str(cmd->reason) : "";
    if (kind == PS_SUDO_EV_DENIED)
        snprintf(extra, sizeof(extra), " reason=%s", reason);
    else if (kind == PS_SUDO_EV_SECRET)
        snprintf(extra, sizeof(extra), " rules=%s", rules);

    char msg[1024];
    if (kind == PS_SUDO_EV_FORGED)
        snprintf(msg, sizeof(msg), "pamsignal: %s actor=%s at %s",
                 info->event_type, cmd->actor, timebuf);
    else
        snprintf(msg, sizeof(msg),
                 "pamsignal: %s actor=%s target=%s program=%s%s at %s",
                 info->event_type, cmd->actor, cmd->target, cmd->program, extra,
                 timebuf);

    ps_entry_stamp_t st;
    ps_entry_stamp(&st, cmd->timestamp_usec);
    sd_journal_send(
        "MESSAGE=%s", msg, "PRIORITY=%d", info->priority,
        "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=%s", info->action,
        "EVENT_CATEGORY=%s", info->category, "EVENT_KIND=%s", info->kind,
        "EVENT_OUTCOME=%s", info->outcome, "EVENT_SEVERITY=%s", sev_str,
        "EVENT_MODULE=pamsignal", "USER_NAME=%s", cmd->actor,
        "USER_TARGET_NAME=%s", cmd->target, "SERVICE_NAME=sudo",
        "HOST_HOSTNAME=%s", cmd->hostname, "PROCESS_PID=%s", pid_str,
        "PROCESS_USER_ID=%s", uid_str, "PROCESS_EXECUTABLE=%s", cmd->program,
        "PAMSIGNAL_SUDO_DETAIL=%s", ps_sudo_detail_str(cmd->detail),
        "PAMSIGNAL_SUDO_TTY=%s", cmd->tty, "PAMSIGNAL_SUDO_ARGS=%s", cmd->args,
        "PAMSIGNAL_SUDO_CWD=%s", cmd->cwd, "PAMSIGNAL_SUDO_ENV=%s", cmd->env,
        "PAMSIGNAL_SUDO_TRUNCATED=%d", cmd->truncated ? 1 : 0,
        "PAMSIGNAL_SUDO_REASON=%s", reason, "PAMSIGNAL_SECRET_RULES=%s", rules,
        "EVENT_ID=%s", event_id, "EVENT_SEQUENCE=%s", st.seq,
        "PAMSIGNAL_STREAM=%s", ps_stream_id(), "PAMSIGNAL_TIMESTAMP_USEC=%s",
        st.ts, NULL);
}

static void ps_emit_sudo(ps_sudo_event_t kind, const ps_sudo_cmd_t *cmd,
                         const char *event_id) {
    ps_log_sudo(kind, cmd, event_id);
    int chat = kind != PS_SUDO_EV_COMMAND &&
               ps_sudo_chat_allowed(kind, cmd->actor, cmd->program,
                                    ps_clock_usec(CLOCK_MONOTONIC));
    ps_notify_sudo(&g_config, kind, cmd, event_id, chat);
}

// The events one parsed sudo line produces.
static void ps_handle_sudo(const ps_sudo_cmd_t *cmd) {
    if (cmd->status == PS_SUDO_FORGED) {
        ps_emit_sudo(PS_SUDO_EV_FORGED, cmd, cmd->event_id);
        return;
    }
    if (cmd->status == PS_SUDO_DENIED)
        ps_emit_sudo(PS_SUDO_EV_DENIED, cmd, cmd->event_id);
    else if (g_config.sudo_command_detail != PS_SUDO_DETAIL_OFF)
        ps_emit_sudo(PS_SUDO_EV_COMMAND, cmd, cmd->event_id);
    if (cmd->secret_rules) {
        char id[PS_EVENT_ID_MAX];
        ps_derived_event_id(cmd->event_id,
                            ps_sudo_event_info(PS_SUDO_EV_SECRET)->suffix, id,
                            sizeof(id));
        ps_emit_sudo(PS_SUDO_EV_SECRET, cmd, id);
    }
}

static void ps_sudo_flush(ps_sudo_pending_t *s) {
    ps_sudo_cmd_t cmd;
    if (ps_sudo_pending_take(s, g_config.sudo_command_detail, &cmd) == 0)
        ps_handle_sudo(&cmd);
}

// Hands on pending lines no piece has come for in PS_SUDO_PENDING_USEC, or
// all of them.
static void ps_sudo_flush_idle(int all) {
    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    for (int i = 0; i < PS_SUDO_PENDING_SLOTS; i++) {
        ps_sudo_pending_t *s = &sudo_pending.slot[i];
        if (s->pid != 0 && (all || now < s->last_usec ||
                            now - s->last_usec >= PS_SUDO_PENDING_USEC))
            ps_sudo_flush(s);
    }
}

// Reads a non-negative integer field. Returns 0, or -1 when it is absent
// or malformed.
static int ps_entry_long(sd_journal *j, const char *name, long *out) {
    char buf[32];
    if (ps_entry_field(j, name, buf, sizeof(buf)) != 0)
        return -1;
    char *end;
    errno = 0;
    long v = strtol(buf, &end, 10);
    if (end == buf || *end != '\0' || errno == ERANGE || v < 0 || v > INT_MAX)
        return -1;
    *out = v;
    return 0;
}

// The current entry's pid, uid, hostname, time and event ID.
static void ps_sudo_meta(sd_journal *j, pid_t pid, ps_sudo_cmd_t *meta) {
    memset(meta, 0, sizeof(*meta));
    meta->pid = pid;
    long v;
    if (ps_entry_long(j, "_UID", &v) == 0)
        meta->uid = (uid_t)v;
    if (ps_entry_field(j, "_HOSTNAME", meta->hostname,
                       sizeof(meta->hostname)) == 0) {
        for (char *c = meta->hostname; *c; c++) {
            if (*c < 0x20 || *c == 0x7f)
                *c = '?';
        }
    }
    sd_journal_get_realtime_usec(j, &meta->timestamp_usec);
    ps_entry_event_id(j, meta->event_id, sizeof(meta->event_id));
}

// Whether a message sent by uid may name actor: root may name anyone,
// anyone else only the account sudo would log for their uid (sudo takes
// the name from getpwuid). Lookups are cached for a minute, so a stream of
// lines from one user costs one NSS query, and the name looked up is never
// one the sender chose.
#define PS_UID_CACHE_SLOTS 8
#define PS_UID_CACHE_USEC  60000000ULL

typedef struct {
    int used;
    uid_t uid;
    int found;
    char name[64];
    uint64_t at_usec; // CLOCK_MONOTONIC
} ps_uid_cache_t;

static ps_uid_cache_t uid_cache[PS_UID_CACHE_SLOTS];

static const ps_uid_cache_t *ps_uid_lookup(uid_t uid, uint64_t now) {
    ps_uid_cache_t *victim = &uid_cache[0];
    for (int i = 0; i < PS_UID_CACHE_SLOTS; i++) {
        ps_uid_cache_t *c = &uid_cache[i];
        if (c->used && c->uid == uid && now >= c->at_usec &&
            now - c->at_usec < PS_UID_CACHE_USEC)
            return c;
        if (victim->used && (!c->used || c->at_usec < victim->at_usec))
            victim = c;
    }
    struct passwd pw;
    struct passwd *res = NULL;
    char buf[4096];
    victim->used = 1;
    victim->uid = uid;
    victim->at_usec = now;
    victim->found = getpwuid_r(uid, &pw, buf, sizeof(buf), &res) == 0 && res &&
                    strlen(res->pw_name) < sizeof(victim->name);
    snprintf(victim->name, sizeof(victim->name), "%s",
             victim->found ? res->pw_name : "");
    return victim;
}

static int ps_uid_may_name(uid_t uid, const char *actor, uint64_t now) {
    if (uid == 0)
        return 1;
    const ps_uid_cache_t *c = ps_uid_lookup(uid, now);
    return c->found && strcmp(c->name, actor) == 0;
}

// Handles the current entry when it is a sudo line or a piece of one.
// Returns 1 when the entry was consumed, 0 when the auth event parser
// should look at it.
//
// The entry must come from a trusted sudo binary (_EXE). sudo often exits
// before journald reads /proc/<pid>/exe, and always does for a refused
// command, so _EXE is often missing; then _COMM must be sudo. _EXE and
// _COMM are read from /proc after the message arrives, so a process can
// send a line and then exec sudo to borrow them. _UID cannot be borrowed:
// the kernel attaches it to the message. So every line must also name the
// account of the uid that sent it (or come from root): whoever wrote it
// can at most report on themselves.
static int ps_sudo_entry(sd_journal *j) {
    char exe[256];
    if (ps_entry_field(j, "_EXE", exe, sizeof(exe)) == 0) {
        if (!ps_is_trusted_exe(exe))
            return 0;
        const char *base = strrchr(exe, '/');
        if (!base || strcmp(base + 1, "sudo") != 0)
            return 0;
    } else {
        char comm[32];
        if (ps_entry_field(j, "_COMM", comm, sizeof(comm)) != 0 ||
            strcmp(comm, "sudo") != 0)
            return 0;
    }
    long pid;
    long uid;
    if (ps_entry_long(j, "_PID", &pid) != 0 || pid <= 0 ||
        ps_entry_long(j, "_UID", &uid) != 0)
        return 0;

    const void *data;
    size_t length;
    if (sd_journal_get_data(j, "MESSAGE", &data, &length) < 0)
        return 0;
    const char *val = ps_field_value(data, length);
    if (!val)
        return 0;
    size_t n = length - (size_t)(val - (const char *)data);
    int msg_cut = 0;
    if (n >= sizeof(sudo_msg)) {
        n = sizeof(sudo_msg) - 1;
        msg_cut = 1;
    }
    memcpy(sudo_msg, val, n);
    sudo_msg[n] = '\0';
    if (strlen(sudo_msg) < n)
        msg_cut = 1; // an embedded NUL hides the rest

    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    char actor[64];
    const char *rest;
    ps_sudo_pending_t *s = ps_sudo_pending_find(&sudo_pending, (pid_t)pid);
    if (ps_sudo_continuation(sudo_msg, actor, sizeof(actor), &rest)) {
        if (!ps_uid_may_name((uid_t)uid, actor, now))
            return 0;
        if (s && strcmp(s->actor, actor) == 0) {
            ps_sudo_pending_append(s, rest, msg_cut, now);
            return 1;
        }
        // A piece of a line that was already handed on (or never seen).
        // If it carries fields, what was reported may have been a fake.
        if (ps_sudo_rest_has_fields(rest)) {
            ps_sudo_cmd_t cmd;
            ps_sudo_meta(j, (pid_t)pid, &cmd);
            cmd.status = PS_SUDO_FORGED;
            cmd.detail = g_config.sudo_command_detail == PS_SUDO_DETAIL_OFF
                             ? PS_SUDO_DETAIL_PROGRAM
                             : g_config.sudo_command_detail;
            snprintf(cmd.actor, sizeof(cmd.actor), "%s", actor);
            cmd.secret_rules = ps_secret_scan(NULL, rest, NULL, 0, NULL);
            ps_handle_sudo(&cmd);
        }
        return 1;
    }

    // Anything else from this process ends its pending line.
    if (s)
        ps_sudo_flush(s);
    if (!ps_sudo_line_start(sudo_msg, actor, sizeof(actor)))
        return 0;
    if (!ps_uid_may_name((uid_t)uid, actor, now))
        return 0;

    ps_sudo_cmd_t meta;
    ps_sudo_meta(j, (pid_t)pid, &meta);
    s = ps_sudo_pending_free(&sudo_pending);
    if (!s) {
        s = ps_sudo_pending_oldest(&sudo_pending);
        ps_sudo_flush(s);
    }
    ps_sudo_pending_begin(s, actor, sudo_msg, msg_cut, &meta, now);
    return 1;
}

// --- Fail2Ban bans ---
//
// The pamsignal action for Fail2Ban (include/fail2ban.h) writes one entry
// per ban and unban. Fail2Ban runs as root, so only an entry with _UID=0 is
// read; anyone else writing that identifier is ignored. A ban becomes an
// ip_banned entry (journal and webhook, never chat) and is remembered for
// ps_check_login_from_banned_ip.

// Like ps_entry_field, but fails instead of cutting a value that does not
// fit, or that holds a NUL.
static int ps_entry_field_exact(void *ctx, const char *name, char *buf,
                                size_t size) {
    sd_journal *j = ctx;
    const void *data;
    size_t length;
    if (!buf || size == 0)
        return -1;
    buf[0] = '\0';
    if (sd_journal_get_data(j, name, &data, &length) != 0)
        return -1;
    const char *val = ps_field_value(data, length);
    if (!val)
        return -1;
    size_t vlen = length - (size_t)(val - (const char *)data);
    if (vlen >= size || memchr(val, '\0', vlen))
        return -1;
    memcpy(buf, val, vlen);
    buf[vlen] = '\0';
    return 0;
}

// Whether the current entry carries the action's identifier, and whether
// root wrote it: 0 not the action's, 1 the action's from root, -1 the
// action's identifier from anyone else.
static int ps_entry_fail2ban(sd_journal *j) {
    char ident[32];
    if (ps_entry_field(j, "SYSLOG_IDENTIFIER", ident, sizeof(ident)) != 0 ||
        strcmp(ident, PS_F2B_IDENTIFIER) != 0)
        return 0;
    long uid;
    if (ps_entry_long(j, "_UID", &uid) != 0 || uid != 0)
        return -1;
    return 1;
}

static void ps_log_f2b(const ps_f2b_event_t *ev, const char *hostname,
                       uint64_t ts_usec, const char *event_id) {
    char failures[16] = "", bantime[24] = "";
    if (ev->failures >= 0)
        snprintf(failures, sizeof(failures), "%d", ev->failures);
    if (ev->bantime_sec != PS_F2B_BANTIME_UNKNOWN)
        snprintf(bantime, sizeof(bantime), "%lld", ev->bantime_sec);
    int ban = ev->action == PS_F2B_BAN;
    ps_entry_stamp_t st;
    ps_entry_stamp(&st, ts_usec);
    sd_journal_send(
        "MESSAGE=pamsignal: %s ip=%s jail=%s%s%s%s%s%s",
        ban ? "IP_BANNED" : "IP_UNBANNED", ev->ip, ev->jail,
        failures[0] ? " failures=" : "", failures,
        bantime[0] ? " bantime=" : "", bantime,
        ev->restored ? " restored=1" : "", "PRIORITY=%d", LOG_NOTICE,
        "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=%s",
        ban ? "ip_banned" : "ip_unbanned",
        "EVENT_CATEGORY=network,intrusion_detection", "EVENT_KIND=event",
        "EVENT_OUTCOME=unknown", "EVENT_SEVERITY=3", "EVENT_MODULE=pamsignal",
        "SOURCE_IP=%s", ev->ip, "HOST_HOSTNAME=%s", hostname,
        "PAMSIGNAL_FAIL2BAN_JAIL=%s", ev->jail,
        "PAMSIGNAL_FAIL2BAN_FAILURES=%s", failures,
        "PAMSIGNAL_FAIL2BAN_BANTIME_SEC=%s", bantime,
        "PAMSIGNAL_FAIL2BAN_RESTORED=%d", ev->restored, "EVENT_ID=%s", event_id,
        "EVENT_SEQUENCE=%s", st.seq, "PAMSIGNAL_STREAM=%s", ps_stream_id(),
        "PAMSIGNAL_TIMESTAMP_USEC=%s", st.ts, NULL);
}

// At most this many ip_banned / ip_unbanned webhooks a minute in direct
// mode. A Fail2Ban restart unbans and bans again every IP at once, and each
// webhook is a curl child; without a budget a few hundred bans would fill
// the RLIMIT_NPROC cap and drop the alerts that follow. The journal keeps
// every event, and webhook_delivery = journal sends every one in order.
#define PS_F2B_POSTS_PER_MIN 30
#define PS_F2B_MINUTE_USEC   (60ULL * 1000000ULL)

typedef struct {
    uint64_t start; // monotonic usec, 0 before the first post
    int count;
} ps_f2b_budget_t;

static ps_f2b_budget_t f2b_budget;

// Whether one more post fits in the current minute.
static int ps_f2b_post_allowed(ps_f2b_budget_t *b, uint64_t now) {
    if (b->start == 0 || now < b->start ||
        now - b->start >= PS_F2B_MINUTE_USEC) {
        b->start = now ? now : 1;
        b->count = 0;
    }
    if (b->count >= PS_F2B_POSTS_PER_MIN)
        return 0;
    b->count++;
    return 1;
}

// Once a minute per cause, so a stream of bad entries cannot flood the
// journal.
static int ps_f2b_may_warn(uint64_t *last, uint64_t now) {
    if (*last != 0 && now >= *last && now - *last < PS_F2B_MINUTE_USEC)
        return 0;
    *last = now ? now : 1;
    return 1;
}

static uint64_t f2b_warn_forged, f2b_warn_bad, f2b_warn_evict, f2b_warn_budget;

// Records an action entry in the table, and says so when a full table had
// to drop an IP whose ban still counts for login_from_banned_ip.
static void ps_f2b_note(const ps_f2b_event_t *ev, uint64_t ts) {
    uint64_t end = 0;
    if (ps_f2b_table_note(&f2b_table, ev, ts, &end) != PS_F2B_NOTE_EVICTED)
        return;
    uint64_t window = (uint64_t)g_config.banned_ip_window_sec * 1000000ULL;
    if (window == 0 || (end < ts && ts - end > window))
        return;
    if (ps_f2b_may_warn(&f2b_warn_evict, ps_clock_usec(CLOCK_MONOTONIC)))
        sd_journal_print(LOG_WARNING,
                         "pamsignal: more than %d IPs banned by Fail2Ban "
                         "within banned_ip_window_sec; the one whose ban "
                         "ended first is no longer checked",
                         PS_F2B_SLOTS);
}

// Handles the current entry when it comes from the Fail2Ban action.
// Returns 1 when the entry was consumed, 0 when it is not the action's.
static int ps_f2b_entry(sd_journal *j) {
    int who = ps_entry_fail2ban(j);
    if (who == 0)
        return 0;
    uint64_t mono = ps_clock_usec(CLOCK_MONOTONIC);
    if (who < 0) {
        long uid = -1;
        if (ps_entry_long(j, "_UID", &uid) != 0)
            uid = -1;
        if (ps_f2b_may_warn(&f2b_warn_forged, mono))
            sd_journal_print(LOG_WARNING,
                             "pamsignal: ignored an entry with identifier "
                             "%s from uid %ld; only root's are read",
                             PS_F2B_IDENTIFIER, uid);
        return 1;
    }
    ps_f2b_event_t ev;
    uint64_t ts;
    if (ps_f2b_parse(ps_entry_field_exact, j, &ev) < 0 ||
        sd_journal_get_realtime_usec(j, &ts) < 0) {
        if (ps_f2b_may_warn(&f2b_warn_bad, mono))
            sd_journal_print(LOG_WARNING,
                             "pamsignal: ignored a Fail2Ban action entry "
                             "with a missing or malformed action, jail or "
                             "IP (a jail name is 1 to 63 letters, digits, "
                             "'-', '_' or '.'; an IP range is not tracked)");
        return 1;
    }
    ps_f2b_note(&ev, ts);

    char hostname[256] = "";
    if (ps_entry_field(j, "_HOSTNAME", hostname, sizeof(hostname)) == 0) {
        for (char *c = hostname; *c; c++) {
            if (*c < 0x20 || *c == 0x7f)
                *c = '?';
        }
    }
    char event_id[PS_EVENT_ID_MAX];
    ps_entry_event_id(j, event_id, sizeof(event_id));
    ps_log_f2b(&ev, hostname, ts, event_id);

    if (g_config.webhook_url[0] == '\0' ||
        g_config.webhook_delivery != PS_WEBHOOK_DIRECT)
        return 1;
    if (ps_f2b_post_allowed(&f2b_budget, mono))
        ps_notify_fail2ban(&g_config, &ev, event_id, hostname, ts);
    else if (ps_f2b_may_warn(&f2b_warn_budget, mono))
        sd_journal_print(LOG_WARNING,
                         "pamsignal: more than %d Fail2Ban bans and unbans "
                         "in a minute; the rest of this minute's are in the "
                         "journal but not posted to the webhook "
                         "(webhook_delivery = journal sends every one)",
                         PS_F2B_POSTS_PER_MIN);
    return 1;
}

// How far back ps_f2b_seed reads, on top of banned_ip_window_sec: long
// enough for the bans Fail2Ban keeps by default (bantime 10 minutes, with
// bantime.increment up to a week) to still be active.
#define PS_F2B_SEED_USEC (30ULL * 86400ULL * 1000000ULL)

// Most entries ps_f2b_seed reads, so a host with a long ban history still
// starts quickly.
#define PS_F2B_SEED_MAX (4u * PS_F2B_SLOTS)

// Fills f2b_table from the action's entries already in the journal, so a
// restart of pamsignal does not forget the bans that came before it. It
// reads newest first and stops once the table is full, so the bans kept
// are the most recent ones; the table does not depend on the order
// entries are read in.
static void ps_f2b_seed(void) {
    sd_journal *j = NULL;
    if (sd_journal_open(&j, SD_JOURNAL_LOCAL_ONLY | SD_JOURNAL_SYSTEM) < 0)
        return;
    if (sd_journal_add_match(j, "SYSLOG_IDENTIFIER=" PS_F2B_IDENTIFIER, 0) <
            0 ||
        sd_journal_add_match(j, "_UID=0", 0) < 0 ||
        sd_journal_seek_tail(j) < 0) {
        sd_journal_close(j);
        return;
    }
    uint64_t now = ps_clock_usec(CLOCK_REALTIME);
    uint64_t back =
        PS_F2B_SEED_USEC + (uint64_t)g_config.banned_ip_window_sec * 1000000ULL;
    uint64_t cutoff = now > back ? now - back : 0;
    unsigned count = 0, seen = 0, ips = 0;
    while (seen < PS_F2B_SEED_MAX && ips < (unsigned)PS_F2B_SLOTS &&
           sd_journal_previous(j) > 0) {
        ps_f2b_event_t ev;
        uint64_t ts;
        if (sd_journal_get_realtime_usec(j, &ts) < 0)
            continue;
        if (ts < cutoff)
            break;
        seen++;
        if (ps_entry_fail2ban(j) != 1 ||
            ps_f2b_parse(ps_entry_field_exact, j, &ev) < 0)
            continue;
        if (ps_f2b_table_note(&f2b_table, &ev, ts, NULL) ==
            PS_F2B_NOTE_INSERTED)
            ips++;
        count++;
    }
    sd_journal_close(j);
    if (count > 0)
        sd_journal_print(LOG_INFO,
                         "pamsignal: read %u Fail2Ban ban entries (%u IPs) "
                         "from the journal",
                         count, ips);
}

static void ps_process_entry(sd_journal *j) {
    int stale = ps_entry_is_stale(j);
    if (stale == PS_STALE_OTHER_RUN) {
        other_run_skipped++;
        return;
    }
    if (stale) {
        stale_skipped++;
        return;
    }

    if (ps_f2b_entry(j) || ps_sudo_entry(j))
        return;

    ps_pam_event_t event;
    if (ps_entry_read_event(j, &event) != 1)
        return;

    ps_entry_event_id(j, event.event_id, sizeof(event.event_id));
    ps_log_event(&event);
    ps_dispatch_event(&event);
}

static void ps_daemon_entry(sd_journal *j, void *ctx) {
    (void)ctx;
    ps_process_entry(j);
}

// --- Journal sources --------------------------------------------------
//
// The daemon reads every active journal file through its own sd_journal
// handle instead of one handle over the whole journal (issue #52, third
// report). One handle merges files by comparing entries: by sequence number
// inside one file chain, otherwise by monotonic time when the boot ID
// matches. Where the boot ID outlives a restart (OpenVZ containers) the
// monotonic clocks of two runs cannot be compared, the merge order is
// inconsistent, and after the first read the position could rest on an old
// entry that every new entry in another file compares as older than: new
// events were then never read. A handle on one file only compares entries
// of that file, by sequence number, so this cannot happen.
//
// Only the files journald writes to are read: system.journal and
// user-<uid>.journal. Archived files (name@...journal) and corrupt ones
// (...journal~) never receive new entries, so they are not opened at all.
// A file present at startup is read from its end; a file that appears
// later (rotation, a user's first session) is read from its start, since
// all of it is new. A file that is renamed away (archived by rotation) or
// removed is drained one last time and closed. inotify on the journal
// directories wakes the loop on appends and new files; a rescan every
// PS_RESCAN_USEC covers lost events and a directory that appears later
// (persistent storage enabled after startup). journald creates a file
// before it writes the header, so a scan woken by the new name can find it
// empty and fail to open it; the appends that follow are not scan events,
// so for PS_RESCAN_USEC after such a failure the scan is retried every
// PS_RETRY_USEC instead of waiting for the next periodic one.
//
// The same entry can sit in two files: journald copies the runtime journal
// (/run) into the persistent one (/var) when it flushes, keeping the
// entry's boot ID and timestamps but not its cursor (the sequence number ID
// or the sequence number changes, depending on the systemd version). Within
// one boot journald never writes an entry to /var that is older than one it
// already wrote to /run, so an entry in /var from the same boot whose
// monotonic time is at or before the newest one read from /run is a copy.
// That rule covers a flush of any size. A small ring of recently read
// entries also drops copies of the few entries a flush can race with, and
// copies between two files of one directory (a layout given with
// --journal-dir).

#define PS_SOURCES_MAX 64
#define PS_DIRS_MAX    2
// With two directories: the persistent one first, then the runtime one.
#define PS_DIR_PERSISTENT 0
#define PS_DIR_RUNTIME    1
// User journals may fill all but these slots, so system.journal (sshd and
// login events) always gets one in each directory, even while a rotated
// one is still open.
#define PS_USER_SOURCES_MAX (PS_SOURCES_MAX - 2 * PS_DIRS_MAX)
#define PS_SYSTEM_JOURNAL   "system.journal"
#define PS_PATH_MAX         512
#define PS_RESCAN_USEC      (10ULL * 1000000ULL)
#define PS_RETRY_USEC       (200ULL * 1000ULL)
#define PS_WARN_USEC        (60ULL * 1000000ULL)
#define PS_RECENT_MAX       256
#define PS_INOTIFY_MASK                                                \
    (IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_MODIFY | \
     IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR)
// Events that change which files exist; anything else is an append.
#define PS_INOTIFY_RESCAN                                                   \
    (IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_DELETE_SELF | \
     IN_MOVE_SELF | IN_IGNORED | IN_Q_OVERFLOW)

// PS_F2B_IDENTIFIER: the pamsignal action for Fail2Ban (see ps_f2b_entry).
static const char *const ps_auth_identifiers[] = {
    "sshd", "sshd-session", "sudo", "su", "login", PS_F2B_IDENTIFIER};
// Both ssh.service (Debian/Ubuntu) and sshd.service (Fedora/RHEL).
static const char *const ps_auth_units[] = {"sshd.service", "ssh.service"};

typedef struct {
    sd_journal *j;
    dev_t dev;
    ino_t ino;
    char path[PS_PATH_MAX];
    int dir; // index into the watch's directories
    char name[NAME_MAX + 1];
    int seen;
} ps_source_t;

typedef struct {
    sd_id128_t boot;
    uint64_t mono;
    uint64_t rt;
    uint64_t msg_hash;
    dev_t dev; // the file the entry was read from
    ino_t ino;
} ps_entry_key_t;

struct ps_journal_watch {
    char dirs[PS_DIRS_MAX][PS_PATH_MAX];
    // For reports: the directory with the machine ID masked.
    char labels[PS_DIRS_MAX][PS_PATH_MAX];
    int wd[PS_DIRS_MAX]; // inotify watch per directory, -1 when none
    int dir_count;
    int inotify_fd; // -1 when inotify is unavailable: rescans only
    ps_source_t sources[PS_SOURCES_MAX];
    int source_count;
    int need_scan;
    int quiet; // --diagnose-journal: never log to the journal
    uint64_t last_scan_usec;
    int open_failed; // files the current scan could not open
    // Until then, retry a failed open every PS_RETRY_USEC; 0 when none.
    uint64_t retry_until_usec;
    uint64_t last_warn_usec;
    uint64_t last_limit_warn_usec;
    int refused; // files the last scan left unread for lack of a slot
    ps_entry_key_t recent[PS_RECENT_MAX];
    unsigned recent_next;
    unsigned recent_count;
    // Newest entry read from the runtime directory, for spotting the copies
    // a flush writes to the persistent one.
    int have_runtime_mark;
    sd_id128_t runtime_boot;
    uint64_t runtime_mono;
    unsigned long flush_copies; // entries dropped as flush copies
};

typedef void (*ps_entry_fn_t)(sd_journal *j, void *ctx);

// Returns 1 for the names journald writes to: system.journal and
// user-<uid>.journal.
static int ps_is_active_journal_name(const char *name) {
    if (!name)
        return 0;
    if (strcmp(name, "system.journal") == 0)
        return 1;

    // "user-" + 1 to 10 digits + ".journal"
    size_t len = strlen(name);
    if (len < 14 || len > 23 || strncmp(name, "user-", 5) != 0)
        return 0;

    const char *uid = name + 5;
    size_t digits = strspn(uid, "0123456789");
    return digits > 0 && digits <= 10 && strcmp(uid + digits, ".journal") == 0;
}

// Returns 1 when the current entry comes from one of the monitored PAM
// services: the filter the journal match chain used to apply.
static int ps_entry_is_auth_source(sd_journal *j) {
    char buf[64];

    if (ps_entry_field(j, "SYSLOG_IDENTIFIER", buf, sizeof(buf)) == 0) {
        for (size_t i = 0;
             i < sizeof(ps_auth_identifiers) / sizeof(ps_auth_identifiers[0]);
             i++) {
            if (strcmp(buf, ps_auth_identifiers[i]) == 0)
                return 1;
        }
    }

    if (ps_entry_field(j, "_SYSTEMD_UNIT", buf, sizeof(buf)) == 0) {
        for (size_t i = 0; i < sizeof(ps_auth_units) / sizeof(ps_auth_units[0]);
             i++) {
            if (strcmp(buf, ps_auth_units[i]) == 0)
                return 1;
        }
    }
    return 0;
}

// Identity of the current entry across files: journald keeps the boot ID
// and both timestamps when it copies an entry. Returns 0, or -1 when the
// timestamps cannot be read.
static int ps_entry_key(sd_journal *j, ps_entry_key_t *k) {
    const void *data;
    size_t length;

    memset(k, 0, sizeof(*k));
    if (sd_journal_get_monotonic_usec(j, &k->mono, &k->boot) < 0 ||
        sd_journal_get_realtime_usec(j, &k->rt) < 0)
        return -1;
    if (sd_journal_get_data(j, "MESSAGE", &data, &length) == 0)
        k->msg_hash = ps_fnv1a(data, length);
    return 0;
}

// Returns 1 when k was recently read from another file (a copy); otherwise
// records it and returns 0. Two equal entries in the same file are both
// real and are both read.
static int ps_recent_seen(ps_journal_watch_t *w, const ps_entry_key_t *k) {
    for (unsigned i = 0; i < w->recent_count; i++) {
        const ps_entry_key_t *r = &w->recent[i];
        if (r->mono == k->mono && r->rt == k->rt &&
            r->msg_hash == k->msg_hash && sd_id128_equal(r->boot, k->boot) &&
            (r->dev != k->dev || r->ino != k->ino))
            return 1;
    }

    w->recent[w->recent_next] = *k;
    w->recent_next = (w->recent_next + 1) % PS_RECENT_MAX;
    if (w->recent_count < PS_RECENT_MAX)
        w->recent_count++;
    return 0;
}

// Returns 1 when k, read from a file in directory dir, is a copy of an
// entry already read from the runtime directory (see "Journal sources").
static int ps_flush_copy(const ps_journal_watch_t *w, int dir,
                         const ps_entry_key_t *k) {
    return w->dir_count == PS_DIRS_MAX && dir == PS_DIR_PERSISTENT &&
           w->have_runtime_mark && sd_id128_equal(k->boot, w->runtime_boot) &&
           k->mono <= w->runtime_mono;
}

// Moves the runtime mark forward to k when k was read from the runtime
// directory. The runtime directory is emptied at every boot, so an entry
// from another boot than the mark's replaces it.
static void ps_runtime_mark(ps_journal_watch_t *w, int dir,
                            const ps_entry_key_t *k) {
    if (w->dir_count != PS_DIRS_MAX || dir != PS_DIR_RUNTIME)
        return;
    if (w->have_runtime_mark && sd_id128_equal(k->boot, w->runtime_boot) &&
        k->mono <= w->runtime_mono)
        return;
    w->have_runtime_mark = 1;
    w->runtime_boot = k->boot;
    w->runtime_mono = k->mono;
}

// Returns 1 when a warning limited by *last may be logged now (at most
// once per PS_WARN_USEC, never in diagnosis mode) and records the time.
static int ps_watch_may_warn(const ps_journal_watch_t *w, uint64_t *last) {
    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    if (w->quiet || (*last != 0 && now - *last < PS_WARN_USEC))
        return 0;
    *last = now;
    return 1;
}

static void ps_watch_warn(ps_journal_watch_t *w, const char *what,
                          const char *path, int err) {
    if (ps_watch_may_warn(w, &w->last_warn_usec))
        sd_journal_print(LOG_WARNING, "pamsignal: %s %s: %s", what, path,
                         strerror(err));
}

// Returns 1 when another source fits: system.journal may use every slot,
// a user journal all but the reserved ones.
static int ps_watch_has_slot(const ps_journal_watch_t *w, int system) {
    return w->source_count < (system ? PS_SOURCES_MAX : PS_USER_SOURCES_MAX);
}

// Opens the journal file behind fd as a source. A file seen at startup is
// positioned on its last entry, so the first next() returns the first entry
// written after startup; a file that appeared later is read from its start.
//
// The file is opened through its /proc/self/fd path, not with
// sd_journal_open_files_fd(): older libsystemd aborts there (seen with 245
// on Ubuntu 20.04 and 249 on Ubuntu 22.04; 252 is fine), because it looks
// the file up by path and a descriptor has none. The /proc path reopens the
// same inode, so the checks the caller made on fd still hold. fd stays the
// caller's to close. Once it is closed, the path libsystemd keeps for the
// file names nothing useful, so a source handle must never be refreshed by
// path (sd_journal_process(), sd_journal_get_fd(), sd_journal_wait()).
static int ps_source_open(ps_source_t *s, int fd, const struct stat *st,
                          const char *path, int from_end) {
    memset(s, 0, sizeof(*s));

    char proc_path[32];
    int n = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (n <= 0 || (size_t)n >= sizeof(proc_path))
        return -ENAMETOOLONG;

    const char *paths[] = {proc_path, NULL};
    int r = sd_journal_open_files(&s->j, paths, 0);
    if (r < 0) {
        s->j = NULL;
        return r;
    }

    if (from_end) {
        r = sd_journal_seek_tail(s->j);
        if (r >= 0) {
            // seek_tail leaves the position after the last entry: step back
            // onto it. An empty file has none, and everything written to it
            // later is new.
            r = sd_journal_previous(s->j);
            if (r == 0)
                r = sd_journal_seek_head(s->j);
        }
    } else {
        r = sd_journal_seek_head(s->j);
    }

    if (r < 0) {
        sd_journal_close(s->j);
        s->j = NULL;
        return r;
    }

    s->dev = st->st_dev;
    s->ino = st->st_ino;
    snprintf(s->path, sizeof(s->path), "%s", path);
    return 0;
}

// Reads every entry appended to s since the last call and hands the ones
// from monitored services to fn, once each.
static void ps_source_drain(ps_journal_watch_t *w, ps_source_t *s,
                            ps_entry_fn_t fn, void *ctx) {
    int r;

    if (!s->j)
        return;

    while ((r = sd_journal_next(s->j)) > 0) {
        if (!ps_entry_is_auth_source(s->j))
            continue;

        // Only entries from a trusted executable enter the ring, so forged
        // entries cannot push real ones out of it. fn rejects them anyway.
        // A sudo entry without _EXE (a refused command, see ps_sudo_entry)
        // and an entry from the Fail2Ban action (written by root through
        // logger, which exits before journald reads its _EXE) are still
        // checked against and move the flush mark: that only compares
        // journal timestamps, which no writer chooses.
        ps_entry_key_t key;
        int trusted = ps_entry_exe_trusted(s->j);
        if ((trusted || ps_entry_sudo_without_exe(s->j) ||
             ps_entry_fail2ban(s->j) == 1) &&
            ps_entry_key(s->j, &key) == 0) {
            key.dev = s->dev;
            key.ino = s->ino;
            if (ps_flush_copy(w, s->dir, &key)) {
                w->flush_copies++;
                continue;
            }
            if (trusted && ps_recent_seen(w, &key))
                continue;
            ps_runtime_mark(w, s->dir, &key);
        }
        fn(s->j, ctx);
    }

    if (r < 0)
        ps_watch_warn(w, "cannot read journal file", s->path, -r);
}

static void ps_source_close(ps_source_t *s) {
    if (s->j)
        sd_journal_close(s->j);
    s->j = NULL;
}

static void ps_watch_drain_all(ps_journal_watch_t *w, ps_entry_fn_t fn,
                               void *ctx) {
    for (int i = 0; i < w->source_count; i++)
        ps_source_drain(w, &w->sources[i], fn, ctx);
}

static ps_source_t *ps_watch_find(ps_journal_watch_t *w, dev_t dev, ino_t ino) {
    for (int i = 0; i < w->source_count; i++) {
        if (w->sources[i].dev == dev && w->sources[i].ino == ino)
            return &w->sources[i];
    }
    return NULL;
}

// Opens a source for one directory entry unless it is already tracked.
static void ps_watch_add_file(ps_journal_watch_t *w, int dirfd, int dirindex,
                              const char *name, int startup) {
    char path[PS_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", w->dirs[dirindex], name);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return;

    // O_NONBLOCK: a FIFO under a journal name (a crafted --journal-dir)
    // must not block the open. Cleared once the file is known to be
    // regular.
    int fd = openat(dirfd, name,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK);
    if (fd < 0)
        return;

    struct stat st;
    int fl;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (fl = fcntl(fd, F_GETFL)) < 0 ||
        fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
        close(fd);
        return;
    }

    ps_source_t *known = ps_watch_find(w, st.st_dev, st.st_ino);
    if (known) {
        known->seen = 1;
        close(fd);
        return;
    }

    if (!ps_watch_has_slot(w, strcmp(name, PS_SYSTEM_JOURNAL) == 0)) {
        close(fd);
        w->refused++;
        return;
    }

    ps_source_t *s = &w->sources[w->source_count];
    int r = ps_source_open(s, fd, &st, path, startup);
    close(fd);
    if (r < 0) {
        // Retried at the next rescan; a file journald is still creating
        // has no valid header yet.
        w->open_failed++;
        ps_watch_warn(w, "cannot open journal file", path, -r);
        return;
    }
    s->dir = dirindex;
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->seen = 1;
    w->source_count++;
}

// Marks the open sources whose file is still present under an active name
// in directory d.
static void ps_watch_mark_present(ps_journal_watch_t *w, int d) {
    DIR *dh = opendir(w->dirs[d]);
    if (!dh)
        return;

    struct dirent *de;
    while ((de = readdir(dh)) != NULL) {
        struct stat st;
        if (!ps_is_active_journal_name(de->d_name) ||
            fstatat(dirfd(dh), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode))
            continue;
        ps_source_t *s = ps_watch_find(w, st.st_dev, st.st_ino);
        if (s)
            s->seen = 1;
    }
    closedir(dh);
}

// Opens the active journal files of directory d that are not read yet,
// system.journal first.
static void ps_watch_open_new(ps_journal_watch_t *w, int d, int startup) {
    DIR *dh = opendir(w->dirs[d]);
    if (!dh)
        return;

    ps_watch_add_file(w, dirfd(dh), d, PS_SYSTEM_JOURNAL, startup);

    struct dirent *de;
    while ((de = readdir(dh)) != NULL) {
        if (ps_is_active_journal_name(de->d_name) &&
            strcmp(de->d_name, PS_SYSTEM_JOURNAL) != 0)
            ps_watch_add_file(w, dirfd(dh), d, de->d_name, startup);
    }
    closedir(dh);
}

// Reconciles the open sources with the active journal files on disk. A
// source whose file is gone or was replaced is drained one last time
// through fn and closed before new files are opened, so its slot is free
// for its successor. startup: position new sources at their end.
static void ps_watch_scan(ps_journal_watch_t *w, int startup, ps_entry_fn_t fn,
                          void *ctx) {
    int woken = w->need_scan;

    w->open_failed = 0;
    for (int i = 0; i < w->source_count; i++)
        w->sources[i].seen = 0;

    for (int d = 0; d < w->dir_count; d++) {
        if (w->inotify_fd >= 0 && w->wd[d] < 0)
            w->wd[d] =
                inotify_add_watch(w->inotify_fd, w->dirs[d], PS_INOTIFY_MASK);
        ps_watch_mark_present(w, d);
    }

    int i = 0;
    while (i < w->source_count) {
        if (w->sources[i].seen) {
            i++;
            continue;
        }
        ps_source_drain(w, &w->sources[i], fn, ctx);
        ps_source_close(&w->sources[i]);
        w->source_count--;
        w->sources[i] = w->sources[w->source_count];
    }

    w->refused = 0;
    for (int d = 0; d < w->dir_count; d++)
        ps_watch_open_new(w, d, startup);

    if (w->refused > 0 && ps_watch_may_warn(w, &w->last_limit_warn_usec))
        sd_journal_print(LOG_WARNING,
                         "pamsignal: %d user journal files not read: at "
                         "most %d are read at once. Auth events written to "
                         "them (su, sudo by those users) are missed",
                         w->refused, PS_USER_SOURCES_MAX);

    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    // Only a scan woken by a change in the directory starts a retry
    // window: a file that stays unreadable is then retried by the periodic
    // scan alone, as before.
    if (w->open_failed == 0)
        w->retry_until_usec = 0;
    else if (woken)
        w->retry_until_usec = now + PS_RESCAN_USEC;
    w->need_scan = 0;
    w->last_scan_usec = now;
}

// Consumes pending inotify events and notes whether the set of files may
// have changed.
static void ps_watch_read_events(ps_journal_watch_t *w) {
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));

    for (;;) {
        ssize_t len = read(w->inotify_fd, buf, sizeof(buf));
        if (len <= 0)
            return;

        for (ssize_t off = 0;
             off + (ssize_t)sizeof(struct inotify_event) <= len;) {
            const struct inotify_event *ev =
                (const struct inotify_event *)(buf + off);
            if (ev->mask & PS_INOTIFY_RESCAN)
                w->need_scan = 1;
            if (ev->mask & IN_IGNORED) {
                for (int d = 0; d < w->dir_count; d++) {
                    if (w->wd[d] == ev->wd)
                        w->wd[d] = -1;
                }
            }
            off += (ssize_t)sizeof(struct inotify_event) + ev->len;
        }
    }
}

// Waits up to timeout_ms for journal activity or a signal.
static void ps_watch_wait(ps_journal_watch_t *w, int timeout_ms) {
    if (w->inotify_fd < 0) {
        (void)poll(NULL, 0, timeout_ms);
        return;
    }

    struct pollfd pfd = {.fd = w->inotify_fd, .events = POLLIN};
    if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN))
        ps_watch_read_events(w);
}

// One round of the read loop: wait, pick up file changes, drain.
static void ps_watch_step(ps_journal_watch_t *w, int timeout_ms,
                          ps_entry_fn_t fn, void *ctx) {
    if (w->retry_until_usec != 0 && timeout_ms > (int)(PS_RETRY_USEC / 1000ULL))
        timeout_ms = (int)(PS_RETRY_USEC / 1000ULL);
    ps_watch_wait(w, timeout_ms);

    // Drain before rescanning, so a file that was just archived is read to
    // its end through the handle that already has its position.
    ps_watch_drain_all(w, fn, ctx);

    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    int retry = w->retry_until_usec != 0 && now < w->retry_until_usec &&
                now - w->last_scan_usec >= PS_RETRY_USEC;
    if (w->retry_until_usec != 0 && now >= w->retry_until_usec)
        w->retry_until_usec = 0;
    if (w->need_scan || retry || now - w->last_scan_usec >= PS_RESCAN_USEC) {
        ps_watch_scan(w, 0, fn, ctx);
        ps_watch_drain_all(w, fn, ctx); // files that just appeared
    }
}

// Sets up the directories and inotify. dir: read only this directory
// (--journal-dir); NULL for this machine's runtime and persistent journal.
// Copies path into buf (size > 0), replacing every path component of 32
// hex digits (a machine ID, confidential per machine-id(5)) with
// MACHINE-ID. Truncates at a component boundary when buf is too small.
static void ps_mask_machine_id(const char *path, char *buf, size_t size) {
    size_t o = 0;
    const char *p = path;

    while (*p != '\0') {
        size_t n = strcspn(p, "/");
        int id = n == 32 && strspn(p, "0123456789abcdefABCDEF") >= 32;
        const char *src = id ? "MACHINE-ID" : p;
        size_t len = id ? strlen("MACHINE-ID") : n;
        if (o + len >= size)
            break;
        memcpy(buf + o, src, len);
        o += len;
        p += n;
        if (*p == '/') {
            if (o + 1 >= size)
                break;
            buf[o++] = '/';
            p++;
        }
    }
    buf[o] = '\0';
}

// dir: read this directory instead of the local journal; runtime_dir (only
// with dir) is then the runtime directory and dir the persistent one.
static int ps_watch_new(ps_journal_watch_t **out, const char *dir,
                        const char *runtime_dir, int quiet) {
    ps_journal_watch_t *w = calloc(1, sizeof(*w));
    if (!w)
        return -ENOMEM;
    w->quiet = quiet;
    for (int d = 0; d < PS_DIRS_MAX; d++)
        w->wd[d] = -1;

    if (dir) {
        int n = snprintf(w->dirs[0], PS_PATH_MAX, "%s", dir);
        if (n <= 0 || n >= PS_PATH_MAX) {
            free(w);
            return -ENAMETOOLONG;
        }
        ps_mask_machine_id(w->dirs[0], w->labels[0], PS_PATH_MAX);
        w->dir_count = 1;
        if (runtime_dir) {
            n = snprintf(w->dirs[PS_DIR_RUNTIME], PS_PATH_MAX, "%s",
                         runtime_dir);
            if (n <= 0 || n >= PS_PATH_MAX) {
                free(w);
                return -ENAMETOOLONG;
            }
            ps_mask_machine_id(w->dirs[PS_DIR_RUNTIME],
                               w->labels[PS_DIR_RUNTIME], PS_PATH_MAX);
            w->dir_count = PS_DIRS_MAX;
        }
    } else {
        sd_id128_t machine;
        char id[SD_ID128_STRING_MAX];
        int r = sd_id128_get_machine(&machine);
        if (r < 0) {
            free(w);
            return r;
        }
        sd_id128_to_string(machine, id);
        snprintf(w->dirs[0], PS_PATH_MAX, "/var/log/journal/%s", id);
        snprintf(w->dirs[1], PS_PATH_MAX, "/run/log/journal/%s", id);
        snprintf(w->labels[0], PS_PATH_MAX, "/var/log/journal/MACHINE-ID");
        snprintf(w->labels[1], PS_PATH_MAX, "/run/log/journal/MACHINE-ID");
        w->dir_count = 2;
    }

    w->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (w->inotify_fd < 0 && !quiet)
        sd_journal_print(LOG_WARNING,
                         "pamsignal: inotify unavailable (%s), checking the "
                         "journal once a second",
                         strerror(errno));

    *out = w;
    return 0;
}

static void ps_watch_free(ps_journal_watch_t *w) {
    if (!w)
        return;
    for (int i = 0; i < w->source_count; i++)
        ps_source_close(&w->sources[i]);
    if (w->inotify_fd >= 0)
        close(w->inotify_fd);
    free(w);
}

// Journal files are opened through /proc/self/fd (see ps_source_open), so
// without it no file can be read. Returns 0 or a negative errno.
static int ps_proc_fd_check(void) {
    return access("/proc/self/fd", X_OK) == 0 ? 0 : -errno;
}

// --- Public API ---

int ps_journal_watch_init(ps_journal_watch_t **w) {
    // Record the start point before positioning, so anything already in
    // the journal when the sources are opened is older than the gate.
    ps_start_gate_arm();

    int r = ps_proc_fd_check();
    if (r < 0) {
        sd_journal_print(LOG_ERR,
                         "pamsignal: cannot open journal files without "
                         "/proc/self/fd: %s",
                         strerror(-r));
        return PS_ERR_JOURNAL;
    }

    r = ps_watch_new(w, NULL, NULL, 0);
    if (r < 0) {
        sd_journal_print(LOG_ERR,
                         "pamsignal: cannot locate the journal "
                         "(machine ID): %s",
                         strerror(-r));
        return PS_ERR_JOURNAL;
    }

    // Bans from before this start, for login_from_banned_ip. Read before
    // the sources open, so a ban written meanwhile is seen live instead.
    ps_f2b_seed();
    ps_watch_scan(*w, 1, ps_daemon_entry, NULL);
    if ((*w)->source_count == 0)
        sd_journal_print(LOG_WARNING,
                         "pamsignal: no journal files found yet in %s or %s, "
                         "waiting for them",
                         (*w)->dirs[0], (*w)->dirs[1]);
    return PS_OK;
}

// --- Heartbeat (docs/adr/0001-reliable-webhook-delivery.md) ----------
//
// Every webhook_heartbeat_sec the daemon writes a heartbeat entry: the first
// one right after startup (it announces the new stream), then one per
// interval. A heartbeat takes no EVENT_SEQUENCE number, so the sequence keeps
// counting events only. It carries the last number handed out instead
// (PAMSIGNAL_LAST_SEQUENCE, 0 before the first event), which lets a receiver
// notice lost events at the end of a stream, where no later event would
// reveal the gap. Its EVENT_ID is "<stream>-hb-<count, 16 hex digits>".

static uint64_t heartbeat_count = 0;
static uint64_t heartbeat_last_usec = 0; // CLOCK_MONOTONIC; 0 = none yet

// Returns 1 when a heartbeat is due at monotonic time now: none sent yet, or
// interval_sec or more since the last one. interval_sec <= 0 disables them.
static int ps_heartbeat_due(uint64_t now, uint64_t last, int interval_sec) {
    if (interval_sec <= 0)
        return 0;
    if (last == 0 || now < last)
        return 1;
    return now - last >= (uint64_t)interval_sec * 1000000ULL;
}

// Formats a heartbeat's event ID. Returns 0, or -1 (buf emptied) when the
// stream is empty or the ID does not fit.
static int ps_heartbeat_id(const char *stream, uint64_t count, char *buf,
                           size_t size) {
    if (!buf || size == 0)
        return -1;
    buf[0] = '\0';
    if (!stream || stream[0] == '\0')
        return -1;
    // "-hb-" plus 16 hex digits after the stream, and the terminator.
    if (strlen(stream) + 4 + 16 >= size)
        return -1;
    int n = snprintf(buf, size, "%s-hb-%016" PRIx64, stream, count);
    if (n <= 0 || (size_t)n >= size) {
        buf[0] = '\0';
        return -1;
    }
    return 0;
}

static void ps_emit_heartbeat(int interval_sec) {
    char host[256] = "unknown";
    if (gethostname(host, sizeof(host)) == 0)
        host[sizeof(host) - 1] = '\0';
    else
        snprintf(host, sizeof(host), "unknown");
    // Same rule as sanitize_string() in utils.c for parsed fields.
    for (char *c = host; *c; c++) {
        if ((unsigned char)*c < 0x20 || (unsigned char)*c == 0x7f)
            *c = '?';
    }

    heartbeat_count++;
    char event_id[PS_EVENT_ID_MAX];
    ps_heartbeat_id(ps_stream_id(), heartbeat_count, event_id,
                    sizeof(event_id));
    char last_seq[24];
    char ts[24];
    char interval[16];
    snprintf(last_seq, sizeof(last_seq), "%" PRIu64, stream_seq);
    uint64_t now_rt = ps_clock_usec(CLOCK_REALTIME);
    snprintf(ts, sizeof(ts), "%" PRIu64, now_rt);
    snprintf(interval, sizeof(interval), "%d", interval_sec);

    sd_journal_send(
        "MESSAGE=pamsignal: heartbeat last_sequence=%s every=%ss", last_seq,
        interval, "PRIORITY=%d", LOG_INFO, "SYSLOG_IDENTIFIER=pamsignal",
        "EVENT_ACTION=heartbeat", "EVENT_CATEGORY=process", "EVENT_KIND=state",
        "EVENT_MODULE=pamsignal", "HOST_HOSTNAME=%s", host,
        "PAMSIGNAL_VERSION=%s", PAMSIGNAL_VERSION, "PAMSIGNAL_STREAM=%s",
        ps_stream_id(), "PAMSIGNAL_LAST_SEQUENCE=%s", last_seq,
        "PAMSIGNAL_HEARTBEAT_SEC=%s", interval, "EVENT_ID=%s", event_id,
        "PAMSIGNAL_TIMESTAMP_USEC=%s", ts, NULL);

    ps_heartbeat_t hb = {.event_id = event_id,
                         .stream = ps_stream_id(),
                         .hostname = host,
                         .last_sequence = stream_seq,
                         .interval_sec = interval_sec,
                         .timestamp_usec = now_rt};
    ps_notify_heartbeat(&g_config, &hb);
}

// Writes a heartbeat when one is due. Called once per loop iteration, so a
// heartbeat is at most about a second late; an interval changed by SIGHUP
// counts from the last heartbeat written.
static void ps_heartbeat_tick(void) {
    uint64_t now = ps_clock_usec(CLOCK_MONOTONIC);
    int interval_sec = g_config.webhook_heartbeat_sec;
    if (!ps_heartbeat_due(now, heartbeat_last_usec, interval_sec))
        return;
    ps_emit_heartbeat(interval_sec);
    heartbeat_last_usec = now;
}

int ps_journal_watch_run(ps_journal_watch_t *w) {
    while (running) {
        // Pet the systemd watchdog at the top of every iteration. The unit
        // declares WatchdogSec=30s; we wake at most every 1s via the wait
        // timeout below, so this is comfortably under the half-period
        // cadence systemd expects. If reading ever wedges (kernel bug,
        // journal corruption) the watchdog fires and systemd restarts us
        // instead of letting the daemon silently stop processing auth
        // events. No-op when NOTIFY_SOCKET is unset (manual launch outside
        // systemd, test runs).
        sd_notify(0, "WATCHDOG=1");

        if (reload_requested) {
            reload_requested = 0;

            // Block signals around the swap so a second SIGHUP cannot land
            // mid-copy and leave g_config / fail_table out of sync. The
            // pending signal is delivered when sigprocmask restores the mask.
            sigset_t newmask, oldmask;
            sigemptyset(&newmask);
            sigaddset(&newmask, SIGHUP);
            sigaddset(&newmask, SIGINT);
            sigaddset(&newmask, SIGTERM);
            sigprocmask(SIG_BLOCK, &newmask, &oldmask);

            ps_config_t tmp;
            if (ps_config_load(g_config_path, &tmp) == PS_OK) {
                g_config = tmp;
                ps_fail_table_reset();
                sd_journal_print(LOG_INFO, "pamsignal: config reloaded");
            } else {
                sd_journal_print(LOG_WARNING,
                                 "pamsignal: config reload failed, "
                                 "keeping current config");
            }

            sigprocmask(SIG_SETMASK, &oldmask, NULL);
        }

        ps_watch_step(w, 1000, ps_daemon_entry, NULL);
        ps_sudo_flush_idle(0);
        ps_heartbeat_tick();

        if (stale_skipped > 0) {
            sd_journal_print(LOG_INFO,
                             "pamsignal: skipped %lu journal entries "
                             "recorded before startup",
                             stale_skipped);
            stale_skipped = 0;
        }
        if (other_run_skipped > 0) {
            sd_journal_print(LOG_INFO,
                             "pamsignal: skipped %lu journal entries from an "
                             "earlier run of this boot ID, or stamped across "
                             "a wall-clock step",
                             other_run_skipped);
            other_run_skipped = 0;
        }
    }

    ps_sudo_flush_idle(1);
    return PS_OK;
}

void ps_journal_watch_cleanup(ps_journal_watch_t *w) {
    ps_watch_free(w);
    free(fail_table);
    fail_table = NULL;
    fail_table_count = 0;
    fail_table_capacity = 0;
}

// Wall-clock time (usec) at which the entry's monotonic clock read zero.
static int64_t ps_cursor_run_start(const ps_cursor_info_t *ci) {
    return ps_run_start(ci->realtime, ci->monotonic);
}

// --- Journal diagnosis (--diagnose-journal) ---------------------------
//
// A read-only rehearsal of daemon startup: the same journal files, the same
// positioning and the same startup gate, but nothing is logged to the
// journal and nothing is dispatched. It reports which files the daemon
// would read and what its first read would return, and with --follow it
// keeps reading for a while and counts what arrives, which is the evidence
// needed to explain a replay or a missed event (issue #52) without
// guessing.
//
// Output is metadata only: paths of journal files, cursors, boot and
// sequence IDs, timestamps, PIDs, identifier names from the monitored list
// and parsed event types. It never prints message text, user names,
// addresses or host names, so the report can be pasted into a public issue
// as is.

#define PS_DIAG_MAX_PASSED 40
// An entry that passes the gate but is this much older than startup by wall
// clock was recorded before startup: the gate let a replay through.
#define PS_DIAG_OLD_SLACK_USEC (5ULL * 1000000ULL)

// Formats a realtime stamp as UTC ISO 8601. buf must hold 21 bytes.
static void ps_diag_time(uint64_t usec, char *buf, size_t size) {
    time_t secs = (time_t)(usec / 1000000ULL);
    struct tm tm;

    if (size == 0)
        return;
    if (!gmtime_r(&secs, &tm) ||
        strftime(buf, size, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        snprintf(buf, size, "?");
}

// Formats a run start (realtime minus monotonic, may be negative on a
// machine whose wall clock was never set).
static void ps_diag_run_time(int64_t usec, char *buf, size_t size) {
    if (usec < 0)
        snprintf(buf, size, "before-1970");
    else
        ps_diag_time((uint64_t)usec, buf, size);
}

typedef struct {
    FILE *out;
    const char *label; // "walk" or "follow"
    uint64_t start_rt;
    int static_dir; // every entry in the directory predates "startup"
    int list;       // print passing entries
    unsigned long walked;
    unsigned long other_boot;
    unsigned long older_mono;
    unsigned long other_run;
    unsigned long passed;
    unsigned long passed_old;
    unsigned long events;     // trusted auth events among the passing ones
    unsigned long old_events; // ... recorded before startup
    unsigned long mono_errors;
} ps_diag_walk_t;

// Reports the identifier only when it is one from the monitored list, so an
// unexpected value cannot carry free text into the report.
static const char *ps_diag_identifier(sd_journal *j) {
    char ident[64];

    if (ps_entry_field(j, "SYSLOG_IDENTIFIER", ident, sizeof(ident)) != 0)
        return "none";
    for (size_t i = 0;
         i < sizeof(ps_auth_identifiers) / sizeof(ps_auth_identifiers[0]);
         i++) {
        if (strcmp(ident, ps_auth_identifiers[i]) == 0)
            return ps_auth_identifiers[i];
    }
    return "other";
}

// Cuts the ";x=<hash>" part off a journal cursor for printing: the hash is
// derived from the entry's field data, not metadata, and the position is
// clear without it.
static void ps_cursor_drop_hash(char *cursor) {
    char *x = strstr(cursor, ";x=");
    if (x)
        *x = '\0';
}

// Describes one entry that passed the startup gate.
static void ps_diag_print_passed(FILE *out, sd_journal *j,
                                 const ps_diag_walk_t *w, int event_rc,
                                 const ps_pam_event_t *event) {
    char *cursor = NULL;
    ps_cursor_info_t ci;

    if (sd_journal_get_cursor(j, &cursor) < 0 || !cursor ||
        ps_cursor_parse(cursor, &ci) != 0) {
        free(cursor);
        fprintf(out, "  pass cursor=unreadable\n");
        return;
    }

    ps_cursor_drop_hash(cursor);
    char run[32];
    ps_diag_run_time(ps_cursor_run_start(&ci), run, sizeof(run));

    char pid[32];
    if (ps_entry_field(j, "_PID", pid, sizeof(pid)) != 0 ||
        strspn(pid, "0123456789") != strlen(pid))
        snprintf(pid, sizeof(pid), "?");

    fprintf(out,
            "  pass cursor=%s age_s=%" PRId64 " mono_after_start_usec=%" PRId64
            " run_start=%s ident=%s pid=%s event=%s source=%s\n",
            cursor, ps_usec_diff(w->start_rt, ci.realtime) / 1000000,
            ps_usec_diff(ci.monotonic, start_mono_usec), run,
            ps_diag_identifier(j), pid,
            event_rc != 0 ? ps_event_type_str(event->type) : "none",
            event_rc == 1 ? "trusted" : (event_rc < 0 ? "untrusted" : "n/a"));
    free(cursor);
}

// Classifies one entry the way ps_process_entry() would, split by reason.
static void ps_diag_entry(sd_journal *j, void *ctx) {
    ps_diag_walk_t *w = ctx;
    uint64_t mono = 0, rt = 0;
    sd_id128_t boot;
    int64_t run_now = 0;

    w->walked++;
    if (sd_journal_get_monotonic_usec(j, &mono, &boot) < 0) {
        w->mono_errors++;
    } else if (start_boot_known && !sd_id128_equal(boot, start_boot_id)) {
        w->other_boot++;
        return;
    } else if (mono < start_mono_usec) {
        w->older_mono++;
        return;
    } else if (sd_journal_get_realtime_usec(j, &rt) >= 0 &&
               ps_gate_run_now(&run_now) == 0 &&
               ps_entry_from_other_run(rt, mono, run_now)) {
        w->other_run++;
        return;
    }

    ps_pam_event_t event = {0};
    int event_rc = ps_entry_read_event(j, &event);
    if (rt == 0)
        sd_journal_get_realtime_usec(j, &rt);
    int old = w->static_dir ||
              ps_usec_diff(w->start_rt, rt) > (int64_t)PS_DIAG_OLD_SLACK_USEC;

    w->passed++;
    if (old)
        w->passed_old++;
    if (event_rc == 1)
        w->events++;
    if (event_rc == 1 && old)
        w->old_events++;
    if (w->list && w->passed <= PS_DIAG_MAX_PASSED)
        ps_diag_print_passed(w->out, j, w, event_rc, &event);
}

static void ps_diag_print_counts(FILE *out, const ps_diag_walk_t *w) {
    if (w->list && w->passed > PS_DIAG_MAX_PASSED)
        fprintf(out, "  (%lu more passing entries not listed)\n",
                w->passed - PS_DIAG_MAX_PASSED);
    fprintf(out, "%s.entries: %lu\n", w->label, w->walked);
    fprintf(out, "%s.skipped_other_boot: %lu\n", w->label, w->other_boot);
    fprintf(out, "%s.skipped_older_monotonic: %lu\n", w->label, w->older_mono);
    fprintf(out, "%s.skipped_other_run: %lu\n", w->label, w->other_run);
    fprintf(out, "%s.passed_gate: %lu\n", w->label, w->passed);
    fprintf(out, "%s.monotonic_read_errors: %lu\n", w->label, w->mono_errors);
}

// Prints the directories and the files the daemon would read, with the
// position each one starts from.
static void ps_diag_print_sources(FILE *out, const ps_journal_watch_t *w) {
    for (int d = 0; d < w->dir_count; d++) {
        DIR *dh = opendir(w->dirs[d]);
        unsigned long archived = 0;
        if (!dh) {
            fprintf(out, "dir: %s (%s)\n", w->labels[d], strerror(errno));
            continue;
        }

        struct dirent *de;
        while ((de = readdir(dh)) != NULL) {
            size_t len = strlen(de->d_name);
            if (!ps_is_active_journal_name(de->d_name) &&
                ((len > 8 && strcmp(de->d_name + len - 8, ".journal") == 0) ||
                 (len > 9 && strcmp(de->d_name + len - 9, ".journal~") == 0)))
                archived++;
        }
        closedir(dh);
        fprintf(out, "dir: %s watch=%s archived_files_not_read=%lu\n",
                w->labels[d], w->wd[d] >= 0 ? "inotify" : "rescan", archived);
    }

    for (int i = 0; i < w->source_count; i++) {
        const ps_source_t *s = &w->sources[i];
        char *cursor = NULL;
        int r = sd_journal_get_cursor(s->j, &cursor);
        if (r >= 0 && cursor)
            ps_cursor_drop_hash(cursor);
        fprintf(out, "file: %s/%s position=%s\n", w->labels[s->dir], s->name,
                r >= 0 && cursor ? cursor : "head");
        free(cursor);
    }
    fprintf(out, "files.read: %d\n", w->source_count);
    fprintf(out, "files.not_read_limit: %d\n", w->refused);
}

int ps_journal_diagnose(const ps_diagnose_opts_t *opts, FILE *out) {
    if (!opts || !out)
        return 1;

    uint64_t now_rt = ps_clock_usec(CLOCK_REALTIME);
    char when[32];
    ps_diag_time(now_rt, when, sizeof(when));

    fprintf(out, "pamsignal journal diagnosis (format 2)\n");
    fprintf(out, "version: %s\n", PAMSIGNAL_VERSION);
    char journal[PS_PATH_MAX] = "local";
    if (opts->journal_dir)
        ps_mask_machine_id(opts->journal_dir, journal, sizeof(journal));
    fprintf(out, "journal: %s\n", journal);
    if (opts->runtime_journal_dir) {
        if (!opts->journal_dir) {
            fprintf(out, "error: a runtime journal directory needs a "
                         "journal directory\n");
            return 1;
        }
        ps_mask_machine_id(opts->runtime_journal_dir, journal, sizeof(journal));
        fprintf(out, "journal.runtime: %s\n", journal);
    }
    fprintf(out, "clock.realtime: %s (%" PRIu64 " usec)\n", when, now_rt);
    fprintf(out, "clock.monotonic_usec: %" PRIu64 "\n",
            ps_clock_usec(CLOCK_MONOTONIC));
    fprintf(out, "clock.boottime_usec: %" PRIu64 "\n",
            ps_clock_usec(CLOCK_BOOTTIME));

    // Boot ID sources, reported separately because the shipped unit and an
    // interactive shell see different ones.
    sd_id128_t kernel_boot;
    char idbuf[SD_ID128_STRING_MAX];
    int r = sd_id128_get_boot(&kernel_boot);
    if (r >= 0)
        fprintf(out, "boot_id.kernel: %s\n",
                sd_id128_to_string(kernel_boot, idbuf));
    else
        fprintf(out, "boot_id.kernel: unreadable (%s)\n", strerror(-r));

    const char *env = getenv(PS_BOOT_ID_ENV);
    sd_id128_t env_boot;
    if (!env || env[0] == '\0')
        fprintf(out, "boot_id.env: unset\n");
    else if (ps_parse_boot_id(env, &env_boot) == 0)
        fprintf(out, "boot_id.env: %s\n", sd_id128_to_string(env_boot, idbuf));
    else
        fprintf(out, "boot_id.env: malformed\n");

    // The daemon's start point, with the overrides for a captured layout.
    ps_gate_status_t gate_status;
    ps_start_gate_resolve(&gate_status);
    if (opts->boot_id) {
        if (ps_parse_boot_id(opts->boot_id, &start_boot_id) != 0) {
            fprintf(out, "error: malformed boot ID\n");
            return 1;
        }
        start_boot_known = 1;
    }
    if (opts->have_start_mono) {
        start_mono_usec = opts->start_mono_usec;
        start_gate_armed = 1;
    }
    if (opts->have_start_rt) {
        gate_run_usec = ps_run_start(opts->start_rt_usec, start_mono_usec);
        gate_run_fixed = 1;
    }
    uint64_t start_rt = opts->have_start_rt ? opts->start_rt_usec : now_rt;

    fprintf(out, "gate.armed: %d\n", start_gate_armed);
    fprintf(out, "gate.boot_id: %s%s\n",
            start_boot_known ? sd_id128_to_string(start_boot_id, idbuf)
                             : "unknown",
            opts->boot_id ? " (given on the command line)" : "");
    fprintf(out, "gate.start_monotonic_usec: %" PRIu64 "%s\n", start_mono_usec,
            opts->have_start_mono ? " (given on the command line)" : "");
    int64_t gate_run = 0;
    if (ps_gate_run_now(&gate_run) == 0) {
        ps_diag_run_time(gate_run, when, sizeof(when));
        fprintf(out, "gate.run_start: %s%s\n", when,
                gate_run_fixed ? " (from --start-realtime)" : "");
    } else {
        fprintf(out, "gate.run_start: unreadable\n");
    }

    const char *given[] = {opts->journal_dir, opts->runtime_journal_dir};
    for (size_t i = 0; i < sizeof(given) / sizeof(given[0]); i++) {
        if (!given[i])
            continue;
        DIR *probe = opendir(given[i]);
        if (!probe) {
            fprintf(out, "error: cannot open journal directory: %s\n",
                    strerror(errno));
            return 1;
        }
        closedir(probe);
    }

    r = ps_proc_fd_check();
    if (r < 0) {
        fprintf(out,
                "error: cannot open journal files without /proc/self/fd: %s\n",
                strerror(-r));
        return 1;
    }

    ps_journal_watch_t *w = NULL;
    r = ps_watch_new(&w, opts->journal_dir, opts->runtime_journal_dir, 1);
    if (r < 0) {
        fprintf(out, "error: cannot locate the journal: %s\n", strerror(-r));
        return 1;
    }

    // Startup as the daemon does it, then its first read.
    ps_diag_walk_t walk = {.out = out,
                           .label = "walk",
                           .start_rt = start_rt,
                           .static_dir = opts->journal_dir != NULL,
                           .list = 1};
    ps_watch_scan(w, 1, ps_diag_entry, &walk);
    ps_diag_print_sources(out, w);
    fprintf(out, "walk:\n");
    ps_watch_drain_all(w, ps_diag_entry, &walk);
    ps_diag_print_counts(out, &walk);
    fprintf(out, "walk.passed_gate_recorded_before_start: %lu\n",
            walk.passed_old);
    fprintf(out, "walk.passed_gate_would_alert_again: %lu\n", walk.old_events);

    // Optionally keep reading like the event loop and count what arrives.
    if (opts->follow_sec > 0) {
        ps_diag_walk_t follow = {
            .out = out, .label = "follow", .start_rt = start_rt, .list = 1};
        uint64_t until = ps_clock_usec(CLOCK_MONOTONIC) +
                         (uint64_t)opts->follow_sec * 1000000ULL;
        fprintf(out, "follow: %u s\n", opts->follow_sec);
        while (running && ps_clock_usec(CLOCK_MONOTONIC) < until)
            ps_watch_step(w, 250, ps_diag_entry, &follow);
        ps_diag_print_counts(out, &follow);
        fprintf(out, "follow.events: %lu\n", follow.events);
        fprintf(out, "follow.files_read: %d\n", w->source_count);
    }
    fprintf(out, "skipped_flush_copies: %lu\n", w->flush_copies);

    int rc = 0;
    if (walk.passed_old > 0) {
        fprintf(out,
                "verdict: REPLAY. %lu entries recorded before startup pass "
                "the startup gate; %lu of them are auth events that would be "
                "alerted again.\n",
                walk.passed_old, walk.old_events);
        rc = 3;
    } else if (walk.walked > walk.passed) {
        fprintf(out,
                "verdict: WALK. The first read returned %lu older entries, "
                "all dropped by the startup gate.\n",
                walk.walked - walk.passed);
        rc = 3;
    } else {
        fprintf(out, "verdict: CLEAN. The daemon would start at the end of "
                     "every journal file.\n");
    }

    ps_watch_free(w);
    return rc;
}

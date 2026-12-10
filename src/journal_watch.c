#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-journal.h>
#include <time.h>

#include "config.h"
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

static void emit_brute_force_alert(const ps_fail_entry_t *entry,
                                   const ps_pam_event_t *event,
                                   int notify_allowed) {
    char attempts_str[16];
    char window_str[16];
    snprintf(attempts_str, sizeof(attempts_str), "%d", entry->count);
    snprintf(window_str, sizeof(window_str), "%d", g_config.fail_window_sec);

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
            NULL);

        if (notify_allowed) {
            ps_notify_brute_force(&g_config, entry->key, entry->count,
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
            NULL);

        if (notify_allowed) {
            ps_notify_local_brute_force(
                &g_config, entry->service, entry->key, entry->target_username,
                entry->count, g_config.fail_window_sec, event->hostname,
                event->timestamp_usec, event->pid);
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
        snprintf(fails_str, sizeof(fails_str), "%d", fails);
        snprintf(window_str, sizeof(window_str), "%d",
                 g_config.fail_window_sec);
        snprintf(port_str, sizeof(port_str), "%d", event->port);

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
            "HOST_HOSTNAME=%s", event->hostname, NULL);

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
            ps_notify_login_after_failures(&g_config, event, fails,
                                           g_config.fail_window_sec);
            fail_table[i].last_after_fail_alert_usec = event->timestamp_usec;
        }
        return 1;
    }
    return 0;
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
    else if (event->type == PS_EVENT_LOGIN_SUCCESS)
        ps_check_login_after_failures(event);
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
                        pid_str, NULL);
    } else {
        snprintf(msg, sizeof(msg),
                 "pamsignal: %s user=%s from=%s port=%d service=%s auth=%s "
                 "at %s",
                 ps_event_type_str(event->type), event->username,
                 event->source_ip, event->port, ps_service_str(event->service),
                 ps_auth_method_str(event->auth_method), timebuf);

        sd_journal_send("MESSAGE=%s", msg, "PRIORITY=%d", LOG_NOTICE,
                        "SYSLOG_IDENTIFIER=pamsignal", "EVENT_ACTION=%s",
                        ps_event_action_str(event->type), "EVENT_CATEGORY=%s",
                        ps_event_category_str(event->type), "EVENT_KIND=%s",
                        ps_event_kind_str(event->type), "EVENT_OUTCOME=%s",
                        ps_event_outcome_str(event->type), "EVENT_SEVERITY=%s",
                        severity_str, "EVENT_MODULE=pamsignal", "USER_NAME=%s",
                        event->username, "SOURCE_IP=%s", event->source_ip,
                        "SOURCE_PORT=%s", port_str, "SERVICE_NAME=%s",
                        ps_service_str(event->service), "HOST_HOSTNAME=%s",
                        event->hostname, "PROCESS_PID=%s", pid_str, NULL);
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

#define PS_BOOT_ID_ENV "PAMSIGNAL_BOOT_ID"

static sd_id128_t start_boot_id;
static int start_boot_known = 0;
static uint64_t start_mono_usec = 0;
static int start_gate_armed = 0;
static unsigned long stale_skipped = 0;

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

static void ps_start_gate_arm(void) {
    start_gate_armed = 0;
    start_boot_known = 0;
    stale_skipped = 0;

    // The kernel's own value wins when readable (foreground runs, units
    // without ProcSubset=pid); the environment is the fallback for the
    // shipped unit.
    int r = sd_id128_get_boot(&start_boot_id);
    if (r >= 0) {
        start_boot_known = 1;
    } else {
        const char *env = getenv(PS_BOOT_ID_ENV);
        int e = ps_parse_boot_id(env, &start_boot_id);
        if (e == 0) {
            start_boot_known = 1;
        } else if (env && env[0] != '\0') {
            sd_journal_print(LOG_WARNING,
                             "pamsignal: ignoring malformed " PS_BOOT_ID_ENV
                             " (%s), startup gate compares monotonic time "
                             "only",
                             strerror(-e));
        } else {
            sd_journal_print(
                LOG_WARNING,
                "pamsignal: boot ID unavailable (%s) and " PS_BOOT_ID_ENV
                " unset, startup gate compares monotonic time "
                "only",
                strerror(-r));
        }
    }

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: cannot read monotonic clock, startup "
                         "gate disabled: %s",
                         strerror(errno));
        return;
    }

    start_mono_usec =
        ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
    start_gate_armed = 1;
}

// Returns 1 when the current journal entry predates daemon start and must
// be skipped. Fails open (returns 0) when the gate is disarmed or the
// entry's monotonic timestamp cannot be read.
static int ps_entry_is_stale(sd_journal *j) {
    if (!start_gate_armed)
        return 0;

    uint64_t mono = 0;
    sd_id128_t boot;
    if (sd_journal_get_monotonic_usec(j, &mono, &boot) < 0)
        return 0;

    return ps_entry_predates_start(boot, mono, start_boot_id, start_boot_known,
                                   start_mono_usec);
}

static void ps_process_entry(sd_journal *j) {
    const void *data;
    size_t length;

    if (ps_entry_is_stale(j)) {
        stale_skipped++;
        return;
    }

    // Extract MESSAGE field
    int r = sd_journal_get_data(j, "MESSAGE", &data, &length);
    if (r < 0)
        return;

    const char *msg_val = ps_field_value(data, length);
    if (!msg_val)
        return;

    // Copy message to null-terminated buffer
    size_t msg_len = length - (size_t)(msg_val - (const char *)data);
    char message[2048];
    if (msg_len >= sizeof(message))
        msg_len = sizeof(message) - 1;
    memcpy(message, msg_val, msg_len);
    message[msg_len] = '\0';

    // Parse the message
    ps_pam_event_t event;
    if (ps_parse_message(message, &event) != PS_OK)
        return;

    // Extract additional metadata into null-terminated buffers
    char fieldbuf[256];

    // Prevent log spoofing by verifying the executable path. journald
    // records the actual /proc/<pid>/exe at write time; logger(1) and
    // other low-priv injection tools cannot forge it. ps_is_trusted_exe
    // applies path-prefix + basename filters; see its definition above.
    if (sd_journal_get_data(j, "_EXE", &data, &length) == 0) {
        const char *val = ps_field_value(data, length);
        if (val) {
            size_t vlen = length - (size_t)(val - (const char *)data);
            if (vlen >= sizeof(fieldbuf))
                vlen = sizeof(fieldbuf) - 1;
            memcpy(fieldbuf, val, vlen);
            fieldbuf[vlen] = '\0';

            if (!ps_is_trusted_exe(fieldbuf)) {
                return;
            }
        }
    } else {
        // If _EXE is missing entirely, this is likely spoofed from /dev/log.
        return;
    }

    if (sd_journal_get_data(j, "_PID", &data, &length) == 0) {
        const char *val = ps_field_value(data, length);
        if (val) {
            size_t vlen = length - (size_t)(val - (const char *)data);
            if (vlen >= sizeof(fieldbuf))
                vlen = sizeof(fieldbuf) - 1;
            memcpy(fieldbuf, val, vlen);
            fieldbuf[vlen] = '\0';
            char *end;
            errno = 0;
            long pid_val = strtol(fieldbuf, &end, 10);
            if (end != fieldbuf && errno != ERANGE && pid_val >= 0 &&
                pid_val <= INT_MAX)
                event.pid = (pid_t)pid_val;
        }
    }

    if (sd_journal_get_data(j, "_UID", &data, &length) == 0) {
        const char *val = ps_field_value(data, length);
        if (val) {
            size_t vlen = length - (size_t)(val - (const char *)data);
            if (vlen >= sizeof(fieldbuf))
                vlen = sizeof(fieldbuf) - 1;
            memcpy(fieldbuf, val, vlen);
            fieldbuf[vlen] = '\0';
            char *end;
            errno = 0;
            long uid_val = strtol(fieldbuf, &end, 10);
            if (end != fieldbuf && errno != ERANGE && uid_val >= 0 &&
                uid_val <= INT_MAX)
                event.uid = (uid_t)uid_val;
        }
    }

    if (sd_journal_get_data(j, "_HOSTNAME", &data, &length) == 0) {
        const char *val = ps_field_value(data, length);
        if (val) {
            size_t hlen = length - (size_t)(val - (const char *)data);
            if (hlen >= sizeof(event.hostname))
                hlen = sizeof(event.hostname) - 1;
            memcpy(event.hostname, val, hlen);
            event.hostname[hlen] = '\0';
            // Sanitize control characters
            for (char *c = event.hostname; *c; c++) {
                if (*c < 0x20 || *c == 0x7f)
                    *c = '?';
            }
        }
    }

    sd_journal_get_realtime_usec(j, &event.timestamp_usec);

    ps_log_event(&event);
    ps_dispatch_event(&event);
}

// --- Public API ---

int ps_journal_watch_init(sd_journal **j) {
    int r = sd_journal_open(j, SD_JOURNAL_LOCAL_ONLY);
    if (r < 0) {
        sd_journal_print(LOG_ERR, "pamsignal: failed to open journal: %s",
                         strerror(-r));
        return PS_ERR_JOURNAL;
    }

    // Record the start point before positioning, so anything already in
    // the journal when we seek is older than the gate. This also resolves
    // the boot ID used for the _BOOT_ID match below.
    ps_start_gate_arm();

    // Add filters: match any of these syslog identifiers.
    // Include both sshd and sshd-session (newer OpenSSH splits them),
    // and both ssh.service (Ubuntu/Debian) and sshd.service (Fedora/RHEL).
    sd_journal_add_match(*j, "SYSLOG_IDENTIFIER=sshd", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "SYSLOG_IDENTIFIER=sshd-session", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "SYSLOG_IDENTIFIER=sudo", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "SYSLOG_IDENTIFIER=su", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "SYSLOG_IDENTIFIER=login", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "_SYSTEMD_UNIT=sshd.service", 0);
    sd_journal_add_disjunction(*j);
    sd_journal_add_match(*j, "_SYSTEMD_UNIT=ssh.service", 0);

    // Restrict the chain to the current boot: (identifiers) AND _BOOT_ID.
    // Entries from earlier boots can never be new, and dropping them here
    // keeps a large multi-boot journal from being walked on every restart.
    if (start_boot_known) {
        char boot_str[SD_ID128_STRING_MAX];
        char boot_match[sizeof("_BOOT_ID=") + SD_ID128_STRING_MAX];
        sd_id128_to_string(start_boot_id, boot_str);
        int n =
            snprintf(boot_match, sizeof(boot_match), "_BOOT_ID=%s", boot_str);
        if (n > 0 && (size_t)n < sizeof(boot_match)) {
            r = sd_journal_add_conjunction(*j);
            if (r >= 0)
                r = sd_journal_add_match(*j, boot_match, 0);
            if (r < 0) {
                sd_journal_print(LOG_ERR,
                                 "pamsignal: failed to add boot match: %s",
                                 strerror(-r));
                sd_journal_close(*j);
                return PS_ERR_JOURNAL;
            }
        }
    }

    // Seek only after the match chain is complete: sd_journal_add_match()
    // detaches the current read position, and seeking first made a restart
    // replay old matching entries (issue #52).
    r = sd_journal_seek_tail(*j);
    if (r < 0) {
        sd_journal_print(LOG_ERR, "pamsignal: failed to seek to tail: %s",
                         strerror(-r));
        sd_journal_close(*j);
        return PS_ERR_JOURNAL;
    }

    // seek_tail leaves the cursor after the last entry. Step back onto the
    // last matching entry so the first next() in the event loop returns
    // the first entry written after startup.
    r = sd_journal_previous(*j);
    if (r < 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: failed to step back in journal: %s",
                         strerror(-r));
        // Non-fatal: the startup gate still filters older entries
    }

    return PS_OK;
}

int ps_journal_watch_run(sd_journal *j) {
    while (running) {
        // Pet the systemd watchdog at the top of every iteration. The unit
        // declares WatchdogSec=30s; we wake at most every 1s via the
        // sd_journal_wait timeout below, so this is comfortably under the
        // half-period cadence systemd expects. If sd_journal_wait ever
        // wedges (kernel bug, journal corruption) the watchdog fires and
        // systemd restarts us instead of letting the daemon silently stop
        // processing auth events. No-op when NOTIFY_SOCKET is unset (manual
        // launch outside systemd, test runs).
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

        int r = sd_journal_wait(j, 1000000); // 1 second timeout
        if (r < 0) {
            sd_journal_print(LOG_ERR, "pamsignal: journal wait error: %s",
                             strerror(-r));
            continue;
        }

        if (r == SD_JOURNAL_NOP)
            continue;

        while (sd_journal_next(j) > 0) {
            ps_process_entry(j);
        }

        if (stale_skipped > 0) {
            sd_journal_print(LOG_INFO,
                             "pamsignal: skipped %lu journal entries "
                             "recorded before startup",
                             stale_skipped);
            stale_skipped = 0;
        }
    }

    return PS_OK;
}

void ps_journal_watch_cleanup(sd_journal *j) {
    if (j)
        sd_journal_close(j);
    free(fail_table);
    fail_table = NULL;
    fail_table_count = 0;
    fail_table_capacity = 0;
}

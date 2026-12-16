#ifndef FORWARD_H
#define FORWARD_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <systemd/sd-id128.h>

#include "config.h"
#include "fail2ban.h"
#include "pam_event.h"
#include "sudo_cmd.h"
#include "utils.h"

// The journal forwarder (`pamsignal --forward`, webhook_delivery = journal).
// It reads the daemon's own structured entries from the journal, rebuilds
// the webhook JSON from their fields, posts each one and waits for the
// answer, and saves the journal cursor of the last delivered entry. See
// docs/adr/0001-reliable-webhook-delivery.md.

// File name of the saved cursor, inside the state directory.
#define PS_FORWARD_CURSOR_FILE "forward.cursor"

// Backoff between retries: 1 s doubling up to this cap.
#define PS_FORWARD_BACKOFF_CAP_SEC 300

// A Retry-After longer than this is shortened to it.
#define PS_FORWARD_RETRY_AFTER_CAP_SEC 3600

// Pending entries counted for a heartbeat's backlog, at most.
#define PS_FORWARD_BACKLOG_CAP 10000

typedef enum {
    PS_FWD_SKIP,           // not a structured entry the webhook receives
    PS_FWD_EVENT,          // session_opened, login_failure, ...
    PS_FWD_BRUTE_IP,       // brute_force_detected with a source IP
    PS_FWD_BRUTE_LOCAL,    // brute_force_detected on sudo / su
    PS_FWD_AFTER_FAILURES, // login_after_failures
    PS_FWD_HEARTBEAT,      // heartbeat
    PS_FWD_GAP,            // delivery_gap, made by the forwarder itself
    PS_FWD_SUDO,           // sudo_command, sudo_denied, ... (see sudo_kind)
    PS_FWD_FAIL2BAN,       // ip_banned, ip_unbanned
    PS_FWD_BANNED_LOGIN,   // login_from_banned_ip
} ps_fwd_kind_t;

// One entry to forward, rebuilt from the journal fields.
typedef struct ps_fwd_entry_s {
    ps_fwd_kind_t kind;
    // Event fields. Brute force: ev.username is the user (sshd) or the
    // actor (sudo/su), ev.target_username the elevation target. Gap:
    // ev.hostname, ev.timestamp_usec (when the gap was found) and
    // ev.event_id only.
    ps_pam_event_t ev;
    int attempts;   // brute force
    int failures;   // login_after_failures
    int window_sec; // brute force, login_after_failures,
                    // login_from_banned_ip
    // The daemon's stream ID (32 hex digits) and sequence number. Every
    // kind but a gap has a stream; heartbeats have no sequence of their own.
    char stream[SD_ID128_STRING_MAX];
    uint64_t sequence;
    int have_sequence;
    // Heartbeat.
    uint64_t last_sequence;
    int heartbeat_sec;
    char version[32];
    // Added by the forwarder when it sends a heartbeat: entries waiting
    // behind it, and the age of the heartbeat itself (the oldest entry not
    // yet delivered).
    int have_backlog;
    uint64_t backlog;
    uint64_t oldest_age_sec;
    // Gap: why, and the realtime of the last delivered entry (after, 0 when
    // unknown) and of the first entry still available (until, 0 when none).
    const char *gap_reason;
    uint64_t gap_after_usec;
    uint64_t gap_until_usec;
    // sudo events: which one, and the command with pid, uid, hostname,
    // timestamp and event ID copied from ev.
    ps_sudo_event_t sudo_kind;
    ps_sudo_cmd_t sudo;
    // ip_banned / ip_unbanned (ip is ev.source_ip, normalized).
    ps_f2b_event_t f2b;
    // login_from_banned_ip.
    ps_f2b_ban_info_t ban;
} ps_fwd_entry_t;

// Reads one journal field into buf. Returns 0 when the field is present and
// fits buf (NUL-terminated), -1 otherwise.
typedef int (*ps_field_get_t)(void *ctx, const char *field, char *buf,
                              size_t size);

// Fills out from the entry's fields. Returns out->kind; PS_FWD_SKIP for an
// entry without an EVENT_ID, with an unknown EVENT_ACTION, or with a field
// out of range.
ps_fwd_kind_t ps_forward_parse_entry(ps_field_get_t get, void *ctx,
                                     ps_fwd_entry_t *out);

// Seconds to wait before retry number attempt (0 = the first retry).
// retry_after_sec is the receiver's Retry-After, or -1. jitter is any
// random value.
unsigned ps_forward_backoff_sec(unsigned attempt, int retry_after_sec,
                                uint32_t jitter);

// Whether an entry found while resuming from a cursor that no longer
// matches any entry was already delivered: same boot and not later in
// monotonic time, or another boot and not later in realtime.
int ps_forward_already_sent(const ps_cursor_info_t *saved, sd_id128_t boot_id,
                            uint64_t monotonic_usec, uint64_t realtime_usec);

// Cursor file in the state directory dirfd. load returns 0, -ENOENT when
// there is no file, or another negative errno when it cannot be read or
// does not hold a cursor-like string. save writes a temporary file, fsyncs
// it and renames it over the old one; it returns 0 or a negative errno.
int ps_forward_cursor_load(int dirfd, char *buf, size_t size);
int ps_forward_cursor_save(int dirfd, const char *cursor);

// Whether directory dir exists now but did not at the previous call.
// *present holds the previous answer and is updated. The forwarder uses it
// to notice /var/log/journal appearing after it opened a volatile journal.
int ps_forward_dir_appeared(const char *dir, int *present);

// Runs the forwarder with g_config until SIGTERM / SIGINT. Returns the
// process exit status.
int ps_forward_run(void);

typedef struct {
    const char *journal_dir; // NULL: the system journal
    const char *state_dir;   // NULL: $STATE_DIRECTORY or the default
    const char *boot_id;     // NULL: the running boot
} ps_forward_diag_opts_t;

// Read-only rehearsal of a forwarder start (--diagnose-forward): where it
// would resume, whether it would send a delivery_gap event, and how many
// entries it would send. Sends nothing and does not change the cursor.
// Returns 0, 3 when a gap would be reported, 1 on error.
int ps_forward_diagnose(const ps_forward_diag_opts_t *opts, FILE *out);

#endif /* FORWARD_H */

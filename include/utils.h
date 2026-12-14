#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>
#include <stdint.h>

#include <systemd/sd-id128.h>

#include "pam_event.h"

// Extract value portion from journal "FIELD=value" data
const char *ps_field_value(const char *data, size_t length);

// Parse a journal MESSAGE string into a PAM event
// Returns 0 on successful match, -1 if message is unrecognized
int ps_parse_message(const char *message, ps_pam_event_t *event);

// 1 when type and fp have the shape ps_parse_message keeps for an SSH key
// (letters, digits and dashes; "HASH:" then base64 or hex) and fit the
// event's fields, 0 otherwise.
int ps_ssh_key_valid(const char *type, const char *fp);

// Format microsecond timestamp to "YYYY-MM-DD HH:MM:SS"
void ps_format_timestamp(uint64_t usec, char *buf, size_t buflen);

// Enum to string conversions
const char *ps_event_type_str(ps_event_type_t type);
const char *ps_service_str(ps_service_t service);
const char *ps_auth_method_str(ps_auth_method_t method);

// --- ECS (Elastic Common Schema) mapping helpers ---
//
// Free-form `event.action` value, past-tense lowercase per ECS recommendation.
// Examples: "session_opened", "login_success", "brute_force_detected".
const char *ps_event_action_str(ps_event_type_t type);

// Comma-separated `event.category` values (ECS expects an array, but our
// formatters render this as a JSON array literal directly).
const char *ps_event_category_str(ps_event_type_t type);

// `event.kind`: "event" for normal observations; "alert" for high-severity
// security signals (currently brute-force only).
const char *ps_event_kind_str(ps_event_type_t type);

// `event.outcome`: "success", "failure", or "unknown".
const char *ps_event_outcome_str(ps_event_type_t type);

// `event.severity` numeric value on the syslog-aligned scale used here:
// 3=info, 4=notice, 5=warning, 8=alert.
int ps_event_severity_num(ps_event_type_t type);

// Fixed-width severity bracket for human-readable chat output, e.g.
// "[INFO]  ", "[NOTICE]", "[WARN]  ", "[ALERT] ". 8 chars including the
// trailing space pad so columns align in monospace renderings.
const char *ps_event_severity_label(ps_event_type_t type);

// --- Journal cursors ---

// The positional parts of a journal cursor.
typedef struct {
    sd_id128_t seqnum_id;
    sd_id128_t boot_id;
    uint64_t seqnum;
    uint64_t monotonic;
    uint64_t realtime;
} ps_cursor_info_t;

// Parses a string of 1 to 16 hex digits (nothing else) into *out.
// Returns 0 or -EINVAL.
int ps_parse_hex_u64(const char *s, uint64_t *out);

// Splits a journal cursor ("s=<seqnum id>;i=<seqnum>;b=<boot id>;
// m=<monotonic>;t=<realtime>;x=<hash>", numbers in hex) into its parts.
// Returns 0 when all five positional parts were present and well formed.
int ps_cursor_parse(const char *cursor, ps_cursor_info_t *out);

#endif /* UTILS_H */

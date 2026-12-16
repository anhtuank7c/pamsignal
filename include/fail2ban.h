#ifndef FAIL2BAN_H
#define FAIL2BAN_H

#include <stddef.h>
#include <stdint.h>

// Fail2Ban bans, as reported by the action pamsignal ships
// (/etc/fail2ban/action.d/pamsignal.conf). The action writes one journal
// entry per ban or unban with `logger --journald`:
//
//   SYSLOG_IDENTIFIER=pamsignal-fail2ban
//   PAMSIGNAL_FAIL2BAN_ACTION=ban | unban
//   PAMSIGNAL_FAIL2BAN_JAIL=sshd
//   PAMSIGNAL_FAIL2BAN_IP=203.0.113.7
//   PAMSIGNAL_FAIL2BAN_FAILURES=5          (ban only)
//   PAMSIGNAL_FAIL2BAN_BANTIME=600         (ban only; -1 = permanent)
//   PAMSIGNAL_FAIL2BAN_RESTORED=0 | 1      (ban only; 1 = re-applied when
//                                           Fail2Ban started)
//
// Fail2Ban runs as root, so only entries with _UID=0 are read. logger
// usually exits before journald reads /proc, so _EXE, _COMM and
// _SYSTEMD_UNIT cannot be relied on (measured on Fail2Ban 1.0.2 and 1.1.0).

#define PS_F2B_IDENTIFIER "pamsignal-fail2ban"

#define PS_F2B_JAIL_MAX 64
#define PS_F2B_IP_MAX   46 // INET6_ADDRSTRLEN

typedef enum { PS_F2B_BAN, PS_F2B_UNBAN } ps_f2b_action_t;

// Bantime when the action did not report one.
#define PS_F2B_BANTIME_UNKNOWN (-2)

typedef struct {
    ps_f2b_action_t action;
    char jail[PS_F2B_JAIL_MAX];
    char ip[PS_F2B_IP_MAX]; // normalized (inet_ntop of inet_pton)
    int failures;           // -1 when not reported
    long long bantime_sec;  // -1 permanent, PS_F2B_BANTIME_UNKNOWN
    int restored;           // 0 or 1
} ps_f2b_event_t;

// Reads one journal field into buf. Returns 0 when the field is present and
// fits buf (NUL-terminated), -1 otherwise. Same contract as the
// forwarder's ps_field_get_t.
typedef int (*ps_f2b_get_t)(void *ctx, const char *field, char *buf,
                            size_t size);

// Fills out from the action's fields. Returns 0, or -1 when the action,
// jail or IP is missing or malformed. A malformed optional field is
// dropped (reported as unknown), not fatal.
int ps_f2b_parse(ps_f2b_get_t get, void *ctx, ps_f2b_event_t *out);

// A jail name as Fail2Ban's own jails are named: 1 to 63 letters, digits,
// '-', '_' or '.'. Anything else is refused, so a name can be printed in
// chat without escaping.
int ps_f2b_jail_valid(const char *s);

// Writes the canonical text form of an IPv4 or IPv6 address to out.
// Returns 0, or -1 when in is not an address or out is too small.
int ps_ip_normalize(const char *in, char *out, size_t size);

const char *ps_f2b_action_str(ps_f2b_action_t action);

// --- What Fail2Ban banned recently ---
//
// One slot per IP. Times are journal realtime (usec). The last ban and the
// last unban are kept separately, so entries applied out of order (a
// replay, a seed read from the journal) give the same result.

#define PS_F2B_SLOTS 4096

typedef struct {
    int used;
    char ip[PS_F2B_IP_MAX];
    char jail[PS_F2B_JAIL_MAX]; // jail of the last ban
    uint64_t ban_usec;          // last ban, 0 when none seen
    uint64_t unban_usec;        // last unban, 0 when none seen
    long long bantime_sec;      // of the last ban
    uint64_t alert_usec;        // last login_from_banned_ip chat alert
} ps_f2b_slot_t;

typedef struct {
    ps_f2b_slot_t slot[PS_F2B_SLOTS];
} ps_f2b_table_t;

// What ps_f2b_table_note did.
#define PS_F2B_NOTE_IGNORED  (-1) // bad input
#define PS_F2B_NOTE_UPDATED  0    // the IP already had a slot
#define PS_F2B_NOTE_INSERTED 1    // a free slot was taken
#define PS_F2B_NOTE_EVICTED  2    // another IP was dropped to make room

// Records a ban or unban seen at ts_usec. A full table drops the IP whose
// ban ended first (ps_f2b_ban_end) and, when evicted_end is not NULL,
// stores that end there. Returns one of PS_F2B_NOTE_*.
int ps_f2b_table_note(ps_f2b_table_t *t, const ps_f2b_event_t *ev,
                      uint64_t ts_usec, uint64_t *evicted_end);

// When the ban recorded in s ends: the unban when one came after it, the
// ban plus its bantime, UINT64_MAX for a permanent ban, or the ban itself
// when its length is unknown.
uint64_t ps_f2b_ban_end(const ps_f2b_slot_t *s);

// The slot for ip (any text form) when that IP was banned at now_usec or
// its ban ended at most window_usec before; NULL otherwise, and always when
// window_usec is 0. A ban recorded after now_usec does not count.
ps_f2b_slot_t *ps_f2b_table_hit(ps_f2b_table_t *t, const char *ip,
                                uint64_t now_usec, uint64_t window_usec);

// What a login_from_banned_ip alert says about the ban.
typedef struct {
    char jail[PS_F2B_JAIL_MAX];
    uint64_t banned_usec; // when the ban began, 0 when not seen
    int still_banned;     // 1 when the ban had not ended at the login
    uint64_t ended_usec;  // when it ended, 0 while still banned
} ps_f2b_ban_info_t;

// Describes the ban in s as of now_usec.
void ps_f2b_ban_info(const ps_f2b_slot_t *s, uint64_t now_usec,
                     ps_f2b_ban_info_t *out);

#endif /* FAIL2BAN_H */

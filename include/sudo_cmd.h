#ifndef SUDO_CMD_H
#define SUDO_CMD_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "pam_event.h"

// What sudo's own log line said about one invocation. sudo writes it before
// the command runs:
//   "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
// with a status in front of the fields when the command was refused or the
// password failed ("bob : user NOT in sudoers ; PWD=/ ; ...").
typedef enum {
    PS_SUDO_RAN,    // no status: the command was allowed
    PS_SUDO_DENIED, // "user NOT in sudoers", "command not allowed", ...
    PS_SUDO_FORGED  // a field name appears twice: see ps_parse_sudo_line()
} ps_sudo_status_t;

// Why sudo refused, for PS_SUDO_DENIED.
typedef enum {
    PS_SUDO_REASON_NONE,
    PS_SUDO_REASON_NOT_IN_SUDOERS, // "user NOT in sudoers"
    PS_SUDO_REASON_NOT_ALLOWED,    // "command not allowed"
    PS_SUDO_REASON_NOT_ON_HOST     // "user NOT authorized on host"
} ps_sudo_reason_t;

// How much of a command leaves the host (sudo_command_detail).
typedef enum {
    PS_SUDO_DETAIL_OFF,      // no sudo_command events
    PS_SUDO_DETAIL_PROGRAM,  // the program path only (default)
    PS_SUDO_DETAIL_REDACTED, // program, arguments, directory and variables,
                             // with what the secret rules match replaced
    PS_SUDO_DETAIL_FULL      // everything sudo logged
} ps_sudo_detail_t;

// The events a sudo line produces.
typedef enum {
    PS_SUDO_EV_COMMAND, // sudo_command: a command ran (webhook only)
    PS_SUDO_EV_DENIED,  // sudo_denied: sudo refused it
    PS_SUDO_EV_SECRET,  // secret_on_command_line: a secret rule matched
    PS_SUDO_EV_FORGED,  // sudo_log_forged: the line cannot be trusted
    PS_SUDO_EV_COUNT
} ps_sudo_event_t;

// ECS values and journal priority of each event.
typedef struct {
    const char *action;     // EVENT_ACTION and event.action
    const char *event_type; // pamsignal.event_type and the MESSAGE prefix
    const char *category;   // EVENT_CATEGORY, comma-separated
    const char *category_json;
    const char *kind;    // event.kind
    const char *outcome; // event.outcome
    int severity;
    int priority;       // journal PRIORITY
    const char *suffix; // appended to the sudo line's event ID
} ps_sudo_event_info_t;

const ps_sudo_event_info_t *ps_sudo_event_info(ps_sudo_event_t ev);
// 0 and *out set when action names a sudo event, -1 otherwise.
int ps_sudo_event_from_action(const char *action, ps_sudo_event_t *out);

// Secret rules: bit flags, see ps_secret_scan().
#define PS_SECRET_OPTION         0x01u // --password=x, --token x, mysql -px
#define PS_SECRET_VARIABLE       0x02u // MYSQL_PWD=x, AWS_SECRET_ACCESS_KEY=x
#define PS_SECRET_AUTH_HEADER    0x04u // "Authorization: Bearer x"
#define PS_SECRET_URL_CREDENTIAL 0x08u // https://user:pass@host
#define PS_SECRET_USER_PASSWORD  0x10u // curl -u user:pass
#define PS_SECRET_KNOWN_TOKEN    0x20u // AKIA..., ghp_..., xoxb-...
#define PS_SECRET_ALL            0x3fu

#define PS_SUDO_PROGRAM_MAX 256
#define PS_SUDO_ARGS_MAX    1024
#define PS_SUDO_CWD_MAX     256
#define PS_SUDO_ENV_MAX     256
#define PS_SUDO_TTY_MAX     32
#define PS_SECRET_RULES_MAX 128
#define PS_SUDO_REDACTED    "[REDACTED]"

// Longest sudo line read, after joining the pieces sudo split it into (see
// ps_sudo_pending_t). Above three PATH_MAX directories (PWD=, CWD=,
// CHROOT=), so only ENV= and the command itself can be longer.
#define PS_SUDO_LINE_MAX 16384

typedef struct {
    ps_sudo_status_t status;
    ps_sudo_reason_t reason;
    // The account that ran sudo, and USER= (the account it ran as). For a
    // forged line only the actor is known.
    char actor[64];
    char target[64];
    char tty[PS_SUDO_TTY_MAX];
    char cwd[PS_SUDO_CWD_MAX];
    // ENV= (variables given on the sudo command line), COMMAND= split at
    // the first space into the program and its arguments.
    char env[PS_SUDO_ENV_MAX];
    char program[PS_SUDO_PROGRAM_MAX];
    char args[PS_SUDO_ARGS_MAX];
    // 1 when a field was longer than its buffer and was cut.
    int truncated;
    // PS_SECRET_* rules that matched the directory, variables or command.
    unsigned secret_rules;
    // The detail level the fields above were reduced to (OFF is stored as
    // PROGRAM: the alerts still name the program).
    ps_sudo_detail_t detail;

    pid_t pid;
    uid_t uid;
    char hostname[256];
    uint64_t timestamp_usec;
    char event_id[PS_EVENT_ID_MAX];
} ps_sudo_cmd_t;

// Parses one sudo log line into out (zeroed first), keeping only what
// detail allows. Returns 0 when the line is a sudo command line, -1
// otherwise (other sudo messages).
//
// The secret rules always run over everything sudo logged (directory,
// variables, command), whatever detail is, and their result is in
// out->secret_rules. Then PROGRAM and OFF keep the program path only,
// REDACTED keeps every field with what the rules matched replaced by
// PS_SUDO_REDACTED, and FULL keeps every field as logged. Fields are
// sanitized; one longer than its buffer is cut at a word boundary after
// redaction and out->truncated is set.
//
// sudo does not escape " ; " inside the directory, the variables or the
// arguments, so whoever runs sudo can write text that looks like more
// fields: a directory named "x ; USER=root ; COMMAND=/usr/bin/ls" would
// hide the real command behind a harmless one. A genuine line has exactly
// one " ; USER=", one " ; COMMAND=" and at most one " ; ENV="; any other
// count marks the line PS_SUDO_FORGED, with only the actor kept and the
// secret rules run over all of it.
int ps_parse_sudo_line(const char *message, ps_sudo_detail_t detail,
                       ps_sudo_cmd_t *out);

// ps_parse_sudo_line() for a message that may be only the start of a longer
// line (cut = 1: it did not fit PS_SUDO_LINE_MAX). out->truncated is set,
// and the line is marked PS_SUDO_FORGED when the part that was read has no
// COMMAND= or has an ENV=: variables have no length limit, so the real
// fields could lie beyond the cut, behind a fake COMMAND= in a value.
int ps_parse_sudo_line_cut(const char *message, int cut,
                           ps_sudo_detail_t detail, ps_sudo_cmd_t *out);

// Lowers cmd to detail when it carries more (OFF counts as PROGRAM): FULL
// to REDACTED runs the secret rules over the kept text again; PROGRAM
// clears it. A cmd already at or below detail is left alone.
void ps_sudo_cmd_reduce(ps_sudo_cmd_t *cmd, ps_sudo_detail_t detail);

// Runs the secret rules over text, a command line as sudo logs it (words
// joined by single spaces). Returns the PS_SECRET_* rules that matched.
// When redacted is not NULL it receives text with each matched value
// replaced by PS_SUDO_REDACTED; returns the rules anyway if it does not fit,
// with redacted cut at a word boundary and *cut set to 1 (cut may be NULL).
// program is the command's program (its basename picks rules that apply
// only to it, such as mysql -p); NULL for text without one.
unsigned ps_secret_scan(const char *program, const char *text, char *redacted,
                        size_t len, int *cut);

// Writes the names of the rules in mask, comma-separated, to buf
// ("secret_option,known_token"); empty for 0.
void ps_secret_rules_str(unsigned mask, char *buf, size_t len);

// Parses a comma-separated list of rule names back into a mask. Unknown
// names are ignored.
unsigned ps_secret_rules_parse(const char *s);

const char *ps_sudo_reason_str(ps_sudo_reason_t reason);
ps_sudo_reason_t ps_sudo_reason_parse(const char *s);
const char *ps_sudo_detail_str(ps_sudo_detail_t detail);
// 0 and *out set for "off", "program", "redacted", "full"
// (case-insensitive), -1 otherwise.
int ps_sudo_detail_parse(const char *s, ps_sudo_detail_t *out);

// --- Lines split over several journal entries ---
//
// sudo hands syslog at most syslog_maxlen bytes (960 by default) per
// message. A longer line is split at a space, and every piece after the
// first is logged as "   alice : (command continued) <rest>". The first
// piece alone can then look like a complete line: run sudo from a
// directory named "x ; USER=root ; COMMAND=/bin/true <900 bytes>" and the
// first piece reads "PWD=/tmp/x ; USER=root ; COMMAND=/bin/true", with the
// real USER= and COMMAND= in the pieces that follow (measured on sudo
// 1.9.15). So a line is parsed only once it is complete: its pieces are
// joined per sudo process, and the line is handed on when the same process
// logs something else or no piece has come for PS_SUDO_PENDING_USEC.

#define PS_SUDO_PENDING_SLOTS 4
#define PS_SUDO_PENDING_USEC  1000000ULL

typedef struct {
    pid_t pid;          // 0: free
    uint64_t last_usec; // CLOCK_MONOTONIC time of the latest piece
    char actor[64];
    int cut; // the joined line did not fit line[]
    size_t len;
    // pid, uid, hostname, timestamp_usec and event_id of the first piece;
    // the parser fills the rest.
    ps_sudo_cmd_t meta;
    char line[PS_SUDO_LINE_MAX];
} ps_sudo_pending_t;

typedef struct {
    ps_sudo_pending_t slot[PS_SUDO_PENDING_SLOTS];
} ps_sudo_pending_set_t;

// Whether message is a continuation piece. Returns 1 and sets actor and
// *rest (the text after "(command continued) "), 0 otherwise.
int ps_sudo_continuation(const char *message, char *actor, size_t actor_len,
                         const char **rest);

// Whether message starts like a sudo line: "<actor> : " with something
// other than a continuation after it. Returns 1 and sets actor.
int ps_sudo_line_start(const char *message, char *actor, size_t actor_len);

// The slot holding pid's line, or NULL.
ps_sudo_pending_t *ps_sudo_pending_find(ps_sudo_pending_set_t *set, pid_t pid);

// A free slot, or NULL when all are in use.
ps_sudo_pending_t *ps_sudo_pending_free(ps_sudo_pending_set_t *set);

// The slot whose latest piece is oldest, or NULL when none is in use.
ps_sudo_pending_t *ps_sudo_pending_oldest(ps_sudo_pending_set_t *set);

// Starts slot s with the first piece. msg_cut: the piece itself was longer
// than what the caller read.
void ps_sudo_pending_begin(ps_sudo_pending_t *s, const char *actor,
                           const char *message, int msg_cut,
                           const ps_sudo_cmd_t *meta, uint64_t now_usec);

// Appends a continuation's rest, after one space (sudo dropped the space it
// split at).
void ps_sudo_pending_append(ps_sudo_pending_t *s, const char *rest, int msg_cut,
                            uint64_t now_usec);

// Parses the joined line into out, with the first piece's pid, uid,
// hostname, timestamp and event ID, and frees the slot. Returns what
// ps_parse_sudo_line_cut() returns.
int ps_sudo_pending_take(ps_sudo_pending_t *s, ps_sudo_detail_t detail,
                         ps_sudo_cmd_t *out);

// Whether a continuation's rest holds a field separator sudo writes
// (" ; USER=", " ; COMMAND=", " ; ENV="). Used for a piece whose line is no
// longer pending: if it carries fields, the line already reported was
// incomplete and may have shown a fake command.
int ps_sudo_rest_has_fields(const char *rest);

#endif /* SUDO_CMD_H */

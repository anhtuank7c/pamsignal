#ifndef NOTIFY_H
#define NOTIFY_H

#include <stdint.h>
#include <sys/types.h>

#include "config.h"
#include "fail2ban.h"
#include "pam_event.h"
#include "sudo_cmd.h"

// Send alert for a PAM event (login success/fail, session open/close).
void ps_notify_event(const ps_config_t *cfg, const ps_pam_event_t *event);

// event_id, where taken, is the detection's ECS event.id (journal field
// EVENT_ID); pass NULL or "" to omit it from the webhook JSON.

// Send alert for brute-force detection. last_pid is the failing sshd auth
// child from the breaching attempt, included for forensic context, even
// though the process is typically already reaped by the time the alert
// reaches the operator.
void ps_notify_brute_force(const ps_config_t *cfg, const char *event_id,
                           const char *source_ip, int attempts, int window_sec,
                           const char *last_username, const char *hostname,
                           uint64_t timestamp_usec, pid_t last_pid);

// Brute-force on a local elevation service (sudo/su) where there is no
// remote source IP. actor_username is the user pressing keys (`ruser=` in
// the pam_unix message); target_username is the user being elevated to
// (`user=`). service distinguishes sudo vs su in the alert payload.
void ps_notify_local_brute_force(const ps_config_t *cfg, const char *event_id,
                                 ps_service_t service,
                                 const char *actor_username,
                                 const char *target_username, int attempts,
                                 int window_sec, const char *hostname,
                                 uint64_t timestamp_usec, pid_t last_pid);

// Send alert for a successful login that follows a run of failures from the
// same source IP: a likely guessed password. event is the LOGIN_SUCCESS
// event; failures is the length of the run that preceded it.
void ps_notify_login_after_failures(const ps_config_t *cfg,
                                    const char *event_id,
                                    const ps_pam_event_t *event, int failures,
                                    int window_sec);

// A heartbeat, as written to the journal (see journal_watch.c).
typedef struct {
    const char *event_id;
    const char *stream;
    const char *hostname;
    uint64_t last_sequence;
    int interval_sec;
    uint64_t timestamp_usec;
    const char *version; // NULL: this build's version
} ps_heartbeat_t;

// Post a heartbeat to the custom webhook when webhook_heartbeat_post is set
// and webhook_url is configured. Heartbeats never go to chat channels.
void ps_notify_heartbeat(const ps_config_t *cfg, const ps_heartbeat_t *hb);

// Webhook body size for a sudo event: a command line, directory and
// variables escaped for JSON, plus the scaffolding.
#define PS_SUDO_JSON_MAX 8192

// Send a sudo event. sudo_command goes to the webhook only, never to chat.
// sudo_denied, secret_on_command_line and sudo_log_forged also go to chat
// when their notification type is enabled and chat_allowed is set (the
// caller applies a per-actor cooldown). event_id is the event's ECS
// event.id.
void ps_notify_sudo(const ps_config_t *cfg, ps_sudo_event_t kind,
                    const ps_sudo_cmd_t *cmd, const char *event_id,
                    int chat_allowed);

// Send a Fail2Ban ban or unban to the webhook. Never to chat: a busy
// server bans many addresses a day. event_id is the event's ECS event.id.
void ps_notify_fail2ban(const ps_config_t *cfg, const ps_f2b_event_t *ev,
                        const char *event_id, const char *hostname,
                        uint64_t timestamp_usec);

// Send alert for a successful login from an IP that Fail2Ban banned. event
// is the LOGIN_SUCCESS event, ban what is known about the ban. Chat gets it
// when login_from_banned_ip is enabled and chat_allowed is set (the caller
// applies a per-IP cooldown); the webhook gets every one.
void ps_notify_banned_ip_login(const ps_config_t *cfg, const char *event_id,
                               const ps_pam_event_t *event,
                               const ps_f2b_ban_info_t *ban, int window_sec,
                               int chat_allowed);

// --- Forwarder (webhook_delivery = journal) ---

// The answer to one webhook POST.
typedef struct {
    int curl_exit;       // curl's exit code; 128 when killed or not reaped,
                         // -1 when curl could not be started
    int http_status;     // status of the last response, 0 when none
    int retry_after_sec; // Retry-After in seconds, -1 when absent or a date
} ps_http_result_t;

typedef enum {
    PS_DELIVERY_OK,       // 2xx: delivered
    PS_DELIVERY_RETRY,    // try again later
    PS_DELIVERY_REJECTED, // the receiver refused this payload: skip it
} ps_delivery_t;

// Posts body to webhook_url and waits for curl. Fills res and returns 0, or
// returns -1 when curl could not be started (res->curl_exit is then -1).
// SIGCHLD must not be ignored by the caller.
int ps_webhook_post_wait(const ps_config_t *cfg, char *body,
                         ps_http_result_t *res);

// Reads the status and Retry-After of the last response from curl's header
// dump (several responses when there was a 100 Continue).
void ps_parse_http_headers(const char *buf, size_t len, ps_http_result_t *res);

// 2xx is delivered. 400, 413, 415 and 422 mean the receiver refused this
// payload. Everything else (network errors, auth failures, 404, 408, 429,
// 5xx, redirects) is retried: the payload may be fine, and skipping it
// would lose it.
ps_delivery_t ps_classify_delivery(const ps_http_result_t *res);

struct ps_fwd_entry_s;

// Renders the webhook JSON for a forwarded entry: the same body as direct
// mode plus event.sequence and pamsignal.stream (and pamsignal.forwarder on
// heartbeats). Returns 0, or -1 when the entry cannot be rendered in len
// bytes.
int ps_format_forward_json(const ps_config_t *cfg,
                           const struct ps_fwd_entry_s *e, char *buf,
                           size_t len);

// Send a test message to every configured channel and wait for each curl to
// finish, printing one result line per channel to stdout. Unlike the alert
// paths above this is synchronous and treats an HTTP error status as a
// failure; it must not be called once SIGCHLD is ignored (i.e. only from the
// --test-alert one-shot mode, never from the running daemon).
// Returns the number of channels that failed, or -1 if none is configured.
int ps_notify_test(const ps_config_t *cfg, const char *hostname,
                   uint64_t timestamp_usec);

#endif /* NOTIFY_H */

#ifndef PAM_EVENT_H
#define PAM_EVENT_H

#include <arpa/inet.h>
#include <stdint.h>
#include <sys/types.h>

// Room for "<32 hex seqnum id>-<16 hex seqnum>" plus a detection suffix
// such as "-laf" (see ps_event_id_from_cursor in journal_watch.c).
#define PS_EVENT_ID_MAX 64

// sshd key types are short names ("ED25519-CERT", "ECDSA-SK"). A SHA256
// fingerprint is "SHA256:" plus 43 base64 characters, an MD5 one "MD5:"
// plus 47; the rest is headroom for hashes OpenSSH may add.
#define PS_SSH_KEY_TYPE_MAX 32
#define PS_SSH_KEY_FP_MAX   128

typedef enum {
    PS_EVENT_SESSION_OPEN,
    PS_EVENT_SESSION_CLOSE,
    PS_EVENT_LOGIN_SUCCESS,
    PS_EVENT_LOGIN_FAILED,
    PS_EVENT_UNKNOWN
} ps_event_type_t;

typedef enum {
    PS_AUTH_PASSWORD,
    PS_AUTH_PUBLICKEY,
    PS_AUTH_KEYBOARD_INTERACTIVE,
    PS_AUTH_UNKNOWN
} ps_auth_method_t;

typedef enum {
    PS_SERVICE_SSHD,
    PS_SERVICE_SUDO,
    PS_SERVICE_SU,
    PS_SERVICE_LOGIN,
    PS_SERVICE_OTHER
} ps_service_t;

typedef struct {
    ps_event_type_t type;
    ps_auth_method_t auth_method;
    ps_service_t service;
    // username is the actor: for sshd this is the account being attacked
    // ("Failed password for X"), for sudo/su this is `ruser=` (the local user
    // pressing keys).
    char username[64];
    // target_username is populated only for sudo/su auth failures, where the
    // PAM message has ruser=<actor> and user=<target>. Empty for sshd.
    char target_username[64];
    // actor is populated only for session-open events whose pam_unix line
    // names a login account different from the session user ("session
    // opened for user root(uid=0) by alice(uid=1000)"): the account that
    // logged in to the session sudo/su ran from. That is usually the person
    // who ran it, but after "su - bob" bob's sudo still reports alice; the
    // sudo log names the account that typed sudo. Empty when pam_unix logs
    // no name ("by (uid=0)", sudo outside a login session), when the name
    // equals the session user (an SSH login is logged "alice(uid=1000) by
    // alice(uid=0)"), for the console placeholder "LOGIN", or when "by" is
    // absent.
    char actor[64];
    char source_ip[INET6_ADDRSTRLEN];
    int port;
    // The key an sshd public key login used, from "Accepted publickey for
    // USER from IP port N ssh2: TYPE FINGERPRINT": the type as sshd names
    // it ("ED25519", "RSA-CERT") and the fingerprint ("SHA256:<base64>", or
    // "MD5:<hex>" with FingerprintHash md5). For a certificate this is the
    // certificate key's own fingerprint. Both empty for every other event,
    // and when the line does not have this exact shape.
    char ssh_key_type[PS_SSH_KEY_TYPE_MAX];
    char ssh_key_fingerprint[PS_SSH_KEY_FP_MAX];
    pid_t pid;
    uid_t uid;
    char hostname[256];
    uint64_t timestamp_usec;
    // Stable ID of the source journal entry (ECS event.id). Filled by the
    // journal reader after parsing; empty when no ID could be derived.
    char event_id[PS_EVENT_ID_MAX];
} ps_pam_event_t;

#endif /* PAM_EVENT_H */

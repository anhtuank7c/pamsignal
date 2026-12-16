# Architecture

> **English** · [Tiếng Việt](vi/architecture.md)

PAMSignal is designed around one core principle: **do one thing well with minimal moving parts.**

It subscribes to the systemd journal, filters for PAM-related messages from sshd, sudo, su, and login, parses each message to extract structured data (username, source IP, port, service, auth method), and writes structured events back to the journal with custom fields. It tracks failed login attempts per IP and detects brute-force patterns. Optionally, it sends best-effort alerts to messaging platforms without risking the core monitoring.

Single binary. Single config file. Single dependency (`libsystemd`). No database, no web server, no separate relay process.

## Diagrams

The diagrams below are editable SVG files: GitHub shows them as images, and opening the same file in [draw.io](https://www.drawio.com/) lets you edit it (see [Editing the diagrams](development.md#editing-the-diagrams)). Click a diagram to open it full size.

### Architecture

[![PAMSignal architecture: PAM services write to journald; the pamsignal daemon reads, parses and re-journals each event, then forks curl to send alerts](diagrams/architecture.drawio.svg)](diagrams/architecture.drawio.svg)

The numbers follow one authentication event:

1. An SSH client, or a local user running `sudo` / `su` / `login`, tries to authenticate.
2. The PAM service writes a log line to journald, which stamps it with trusted metadata (`_EXE`, `_PID`, `_UID`, `_HOSTNAME`).
3. The daemon wakes on an inotify event and reads the entry from the journal file it was written to, keeping only the syslog identifiers sshd, sshd-session, sudo, su and login, plus anything from `ssh.service` / `sshd.service` and the entries of the [Fail2Ban action](configuration.md#fail2ban) (`pamsignal-fail2ban`).
4. `utils.c` parses the message into a structured event.
5. `journal_watch.c` writes the structured event back to the journal (see [Structured journal fields](#structured-journal-fields)).
6. `notify.c` decides whether the event should alert and formats it.
7. The daemon forks a short-lived `curl` child and does not wait for it.
8. curl sends the alert over HTTPS.
9. The administrator receives the chat message.

| Module | Responsibility |
|--------|----------------|
| `main.c` | CLI parsing (`--check-config`, `--test-alert`, ...), refusing root, journal access check, startup order, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_NPROC` cap on curl children |
| `init.c` | Signal handlers (atomic flags), automatic reaping of curl children, PID file |
| `config.c` | INI parser, validation, `trusted_sources`, SIGHUP reload into a temporary struct |
| `journal_watch.c` | Journal reading (one reader per active journal file), startup gate, event loop, `_EXE` spoof check, structured journal output, brute-force, login-after-failures and banned-IP tracking |
| `utils.c` | Anchored PAM message parsers, IP validation (`inet_pton`), log sanitization |
| `sudo_cmd.c` | sudo's own command line: parser, forged-line check, joining lines sudo split, secret rules, detail levels |
| `fail2ban.c` | The Fail2Ban action's entries: parser, jail and IP checks, the table of recent bans behind `login_from_banned_ip` |
| `notify.c` | Notification-type filter and cooldown, chat text (compact / pretty), ECS JSON, memfd-backed curl config, fork+exec dispatch |

### Event flow

[![Sequence diagram: one failed SSH password from log line to chat alert, including the brute-force and login-after-failures trackers](diagrams/event-flow.drawio.svg)](diagrams/event-flow.drawio.svg)

The journal record is always written before any alert is attempted. An entry that matches no PAM pattern, or whose `_EXE` is missing or is not a trusted binary, is dropped. Trusted means a path under `/usr/`, `/bin/`, `/sbin/`, `/lib/`, `/lib64/` or `/opt/` whose basename is `sshd`, `sshd-session`, `sudo`, `su`, `login` or `systemd-logind`. A per-event chat alert is skipped for sudo/su failures (those alert only as brute force) and for sources in `trusted_sources`; the brute-force and login-after-failures trackers still see every event.

sudo's own command line (`alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=...`) takes a separate path through `sudo_cmd.c`, before the PAM parsers. sudo splits a line longer than about 960 bytes into several entries, the later ones starting `(command continued)`, and the first piece alone can look like a complete, harmless line. The pieces are therefore joined per sudo process (four lines at a time, up to 16 KB each), and a line is parsed once it is complete: when the same process writes anything else, normally its pam_unix session line, or after a second without another piece. A piece that arrives after its line was handed on and carries fields is reported as `sudo_log_forged`. A refused command has no session line, so it is reported when that second has passed. A sudo entry must come from a trusted `sudo` binary or, since sudo usually exits before journald reads its executable, have no `_EXE` and a `_COMM` of `sudo`. Both are read from `/proc` after the line arrives, so a program could send a line and then exec sudo to borrow them; the line must therefore also name the account of the `_UID` the kernel attached to it, unless that is root (see [Configuration → sudo commands](configuration.md#sudo-commands)). sudo writes `TTY=`, `CHROOT=` (with `-R`) and `PWD=` before `USER=`; a line naming one user and one command with its fields out of that order is reported as `sudo_log_forged`. journald's rate limit can drop pieces of a split line during a burst of log traffic; the line is then read from the pieces that arrived, so a flood timed with a long sudo command can leave only its harmless-looking first piece.

The [Fail2Ban action](configuration.md#fail2ban) writes its entries with `logger --journald`, which usually exits before journald reads its `/proc` entry, so there is no `_EXE` to check. Fail2Ban runs its actions as root, and only entries with `_UID=0` are read; any other writer of the `pamsignal-fail2ban` identifier is ignored. The jail must be 1 to 63 letters, digits, `-`, `_` or `.`, and the IP must parse with `inet_pton`; it is stored in its canonical form, so `2001:DB8::1` and `2001:db8::1` are one address, and an IPv4-mapped `::ffff:192.0.2.1` is `192.0.2.1`. Each ban and unban is recorded in a table of 4096 IPs, keeping the last ban and the last unban apart, so entries read out of order give the same answer; when the table is full the IP whose ban ended first is dropped (a permanent ban last), with a warning if that ban still counted for `banned_ip_window_sec`. At start the daemon reads the action's entries of the last 30 days, plus `banned_ip_window_sec`, back from the journal into that table, newest first, until 16384 entries or 4096 IPs. In direct mode `ip_banned` and `ip_unbanned` webhooks are limited to 30 a minute: each is a curl child, and a Fail2Ban restart bans every IP again at once.

### Lifecycle

[![Sequence diagram: startup under systemd, the watchdog loop, SIGHUP reload and shutdown](diagrams/lifecycle.drawio.svg)](diagrams/lifecycle.drawio.svg)

## Alert isolation model

Alerts are **best-effort and cannot break the core monitoring**. Here's how:

The [event flow](#event-flow) diagram shows this after step ② (`ps_notify_event`): the parent forks, the child runs curl, and the parent returns to the event loop without waiting.

**Why this is safe:**

1. The parent **always writes to the journal first**: the core record is persisted before any alert attempt
2. `fork()` creates a copy-on-write child: cheap on Linux, no shared state
3. The parent **does not wait** for the child; it continues the event loop immediately
4. If the child crashes, segfaults, or hangs, the parent is completely unaffected
5. If Telegram/Slack/Discord is down, the child times out and exits, pamsignal keeps monitoring
6. `SIGCHLD` is ignored (`SA_NOCLDWAIT`) so zombie processes are automatically reaped
7. The child `exec`s `/usr/bin/curl` with a cleared environment (`PATH=/usr/bin:/bin` only); no HTTP library linked into the parent process at all
8. `RLIMIT_NPROC` is capped at 64 for the daemon's user, so an alert flood cannot fork without bound: extra `fork()` calls fail and those alerts are dropped with a journal warning

### Curl invocation (memfd-backed config)

Every per-channel sender (Telegram, Slack/Discord, Teams, WhatsApp, custom webhook) funnels through one internal entry point (`post_alert` in `src/notify.c`) that writes the per-request configuration to an in-memory `memfd_create()`-backed file and passes it to curl as `-K /dev/fd/9`. The memfd has its CLOEXEC bit cleared via `dup2`; every other inherited file descriptor is closed in the child before `execv`.

What lands in the memfd config:

- `url = "<endpoint>"`: always present.
- `header = "<full Name: value>"`: present when the channel needs an auth header. WhatsApp uses this internally for its Meta Cloud API Bearer; the custom-webhook channel uses it for `webhook_auth_header`.
- `cert = "<path>"`, `key = "<path>"`, `cacert = "<path>"`: present when the custom-webhook channel has mTLS configured. The paths are not themselves secret (the file *contents* are, and stay on disk under the daemon's trust boundary), but routing them through the same memfd config keeps the curl child's `argv` minimal and uniform regardless of how many auth options are configured.

Effect on the curl child's `/proc/<pid>/cmdline`: every alert dispatch produces an `argv` of `curl -s -S -o /dev/null --retry 3 --retry-connrefused --retry-max-time 60 --max-time 10 --proto =https --proto-redir =https -H "Content-Type: application/json" -K /dev/fd/9 -d <body>`, identical apart from the JSON body no matter which channel it's for or which authentication mode is in use. `-o /dev/null` keeps the response body out of the journal, which is where systemd sends the daemon's stdout. (`pamsignal --test-alert` uses `-f` instead of the retry options, so an HTTP error status becomes a non-zero exit; it waits for each child to report a per-channel result.) A local unprivileged user reading `/proc/*/cmdline` cannot tell from the command line whether a token, a client cert, or both are configured, let alone harvest the values.

The `--proto =https` / `--proto-redir =https` flags stay on `argv` (not in the config file) so they're externally inspectable as a hardening guarantee: anyone reviewing the running process can confirm cleartext / non-HTTPS schemes are refused even before the validator gate.

## Journal forwarder

With `webhook_delivery = journal` (see [Configuration → Webhook delivery](configuration.md#webhook-delivery)) the daemon stops posting to `webhook_url`, and a second process from the same binary, `pamsignal --forward` (unit `pamsignal-forward.service`), delivers the webhook instead. The design is recorded in [ADR-0001](adr/0001-reliable-webhook-delivery.md).

- **The journal is the queue.** The daemon writes every event as a structured journal entry before anything else, as it always has. The forwarder reads those entries back, matched on the fields journald itself sets from the sender's credentials (`_SYSTEMD_UNIT=pamsignal.service` and the `pamsignal` uid), so a local user who writes `SYSLOG_IDENTIFIER=pamsignal` cannot inject events into the webhook.
- **The payload is rebuilt from the structured fields**, never from `MESSAGE`, with the same formatters, `json_escape` and size limits as direct mode, plus `event.sequence` and `pamsignal.stream`. Source IPs are validated again with `inet_pton`.
- **One request at a time, waiting for the answer.** The forwarder forks the same hardened `curl` child as the daemon (memfd-backed secrets, cleared environment, `--proto =https`), with `-D -` so it can read the status line and `Retry-After` from a pipe. A `2xx` advances; `400`, `413`, `415` and `422` skip the entry; anything else is retried with capped exponential backoff.
- **The only state is a cursor.** After a delivery the forwarder saves the journal cursor of that entry in `/var/lib/pamsignal/forward.cursor` (temporary file, `fsync`, `rename`, mode `0600`, `O_NOFOLLOW`), at most once a second while entries keep coming and always when it catches up or stops. On restart it seeks to that cursor. If no entry has it any more, because journald vacuumed it or because a flush from `/run` to `/var` copied it under a new cursor, the forwarder walks from the oldest entry and skips what it already sent, comparing boot ID and monotonic time within one boot and wall-clock time across boots. A gap is reported as a `delivery_gap` event. When the journal was volatile at the forwarder's start and `/var/log/journal` appears later (the journal is made persistent and flushed), the forwarder reopens the journal and resumes the same way: an open journal does not watch a directory that did not exist when it was opened, and the flush deletes the `/run` files it was reading.
- **Isolated from detection.** The forwarder can stop, hang or crash without touching the daemon, which never waits for it. It runs as the `pamsignal` user with the same sandbox as the daemon's unit, and only `StateDirectory=` is writable.

## Structured journal fields

PAMSignal writes events using `sd_journal_send()` with [Elastic Common Schema (ECS)] aligned field names so existing SIEM tooling can ingest the journal directly via the standard ECS field names rather than a vendor-specific dictionary. (Through the v0.2.x series PAMSignal also emitted a parallel `PAMSIGNAL_*` field set; those legacy fields were retired in v0.3.0, so update any `journalctl PAMSIGNAL_EVENT=…` queries to the ECS forms below. `PAMSIGNAL_ACTOR` is a newer, separate field, not one of the retired ones.)

Every entry is written with `SYSLOG_IDENTIFIER=pamsignal` and a human-readable `MESSAGE` (for example `pamsignal: LOGIN_FAILED user=root from=203.0.113.45 port=51234 service=sshd auth=password at <ts>`). For login / session events:

| Field | Example | Description |
|-------|---------|-------------|
| `EVENT_ACTION` | `login_failure` | One of `session_opened`, `session_closed`, `login_success`, `login_failure`, `brute_force_detected`, `login_after_failures` |
| `EVENT_CATEGORY` | `authentication` | Comma-separated list; sessions add `session`, brute-force and login-after-failures add `intrusion_detection` |
| `EVENT_KIND` | `event` | `event` for observations, `alert` for brute-force and login-after-failures |
| `EVENT_OUTCOME` | `failure` | `success`, `failure`, or `unknown` |
| `EVENT_SEVERITY` | `5` | 3=info, 4=notice, 5=warning, 8=alert, 9=critical |
| `EVENT_MODULE` | `pamsignal` | Always `pamsignal` |
| `USER_NAME` | `root` | For sshd and sessions this is the account logged in to (or attacked); for a sudo/su failure this is the local actor (`ruser`) |
| `SOURCE_IP` | `203.0.113.45` | Login events only. Remote IP (validated); empty when the log line had none (e.g. a local sudo/su or console `login` failure) |
| `SOURCE_PORT` | `51234` | Login events only. Remote port (`0` when unknown) |
| `SERVICE_NAME` | `sshd` | PAM service: `sshd`, `sudo`, `su`, `login`, `other` |
| `HOST_HOSTNAME` | `web-01` | Server hostname |
| `PROCESS_PID` | `12345` | The sshd / sudo / su PID associated with the event |
| `PAMSIGNAL_ACTOR` | `alice` | Session events only: the account that logged in to the session `sudo`/`su` ran from. Empty when it equals `USER_NAME` (an SSH login), for a console login (`LOGIN`), for `session_closed`, or when pam_unix logs no name |
| `PROCESS_USER_ID` | `0` | UID of the process that wrote the PAM line |
| `PAMSIGNAL_AUTH_METHOD` | `password` | Login events only: `password`, `publickey`, `keyboard-interactive`, or `unknown` |
| `PAMSIGNAL_SSH_KEY_TYPE` | `ED25519` | Login events only: the key type of a public key login, as sshd names it. Empty for other logins and when sshd did not log the key |
| `PAMSIGNAL_SSH_KEY_FINGERPRINT` | `SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk` | Login events only: the fingerprint of that key (also in `MESSAGE` as `key=`). Empty when `PAMSIGNAL_SSH_KEY_TYPE` is |

Login and session entries use `PRIORITY=5` (notice). The detections pamsignal writes itself carry a different field set:

| Detection | `PRIORITY` | `EVENT_*` values | Other fields |
|-----------|-----------|------------------|--------------|
| Brute force, remote (keyed by IP) | 4 (warning) | `brute_force_detected`, `authentication,intrusion_detection`, `alert`, `unknown`, `8` | `USER_NAME` (last username tried), `SOURCE_IP`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_ATTEMPTS`, `PAMSIGNAL_WINDOW_SEC` |
| Brute force, local sudo/su (keyed by actor) | 4 (warning) | same as above | `USER_NAME` (the actor), `USER_TARGET_NAME` (the user the actor tried to become, e.g. `root`), `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_ATTEMPTS`, `PAMSIGNAL_WINDOW_SEC` |
| Login after failures | 2 (crit) | `login_after_failures`, `authentication,intrusion_detection`, `alert`, `success`, `9` | `USER_NAME`, `SOURCE_IP`, `SOURCE_PORT`, `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_AUTH_METHOD`, `PAMSIGNAL_FAILURES`, `PAMSIGNAL_WINDOW_SEC` |
| sudo command | 6 (info) | `sudo_command`, `process`, `event`, `success`, `3` | the sudo fields below |
| sudo refused | 4 (warning) | `sudo_denied`, `authentication,intrusion_detection`, `alert`, `failure`, `8` | the sudo fields below |
| Secret on a sudo command line | 4 (warning) | `secret_on_command_line`, `process`, `alert`, `unknown`, `5` | the sudo fields below |
| Forged sudo line | 4 (warning) | `sudo_log_forged`, `process,intrusion_detection`, `alert`, `unknown`, `8` | the sudo fields below, all empty but `USER_NAME`, `PROCESS_PID`, `PROCESS_USER_ID` and `PAMSIGNAL_SUDO_DETAIL` |
| Fail2Ban ban / unban | 5 (notice) | `ip_banned` or `ip_unbanned`, `network,intrusion_detection`, `event`, `unknown`, `3` | `SOURCE_IP`, `HOST_HOSTNAME`, `PAMSIGNAL_FAIL2BAN_JAIL`, `PAMSIGNAL_FAIL2BAN_FAILURES` and `PAMSIGNAL_FAIL2BAN_BANTIME_SEC` (empty when not reported; `-1` = permanent), `PAMSIGNAL_FAIL2BAN_RESTORED` |
| Login from a banned IP | 2 (crit) | `login_from_banned_ip`, `authentication,intrusion_detection`, `alert`, `success`, `9` | `USER_NAME`, `SOURCE_IP`, `SOURCE_PORT`, `SERVICE_NAME`, `HOST_HOSTNAME`, `PROCESS_PID`, `PAMSIGNAL_AUTH_METHOD`, `PAMSIGNAL_SSH_KEY_TYPE`, `PAMSIGNAL_SSH_KEY_FINGERPRINT`, `PAMSIGNAL_FAIL2BAN_JAIL`, `PAMSIGNAL_FAIL2BAN_BANNED_USEC` (0 when unknown), `PAMSIGNAL_FAIL2BAN_STILL_BANNED` (`0` or `1`), `PAMSIGNAL_FAIL2BAN_ENDED_USEC` (0 while banned), `PAMSIGNAL_BANNED_IP_WINDOW_SEC` |

In a detection, `PROCESS_PID` is the PID from the attempt that crossed the threshold (or the successful login), `PAMSIGNAL_ATTEMPTS` is the number of failures that crossed it, `PAMSIGNAL_FAILURES` is the length of the run before the successful login, and `PAMSIGNAL_WINDOW_SEC` is the configured `fail_window_sec`.

A detection entry is written every time the threshold is crossed; `alert_cooldown_sec` only spaces out the chat and webhook alerts.

The sudo events carry the command at the `sudo_command_detail` level, so the entry holds only what may leave the host (sudo's own line, with everything, is next to it in the journal). Every field is present; the ones the level or the event does not use are empty:

| Field | Example | Description |
|-------|---------|-------------|
| `USER_NAME` | `alice` | The account that typed `sudo` |
| `USER_TARGET_NAME` | `root` | The account the command ran as (`USER=`) |
| `SERVICE_NAME` | `sudo` | Always `sudo` |
| `PROCESS_PID`, `PROCESS_USER_ID` | `12375`, `1001` | The sudo process and the user who ran it |
| `PROCESS_EXECUTABLE` | `/usr/bin/mysql` | The program |
| `PAMSIGNAL_SUDO_DETAIL` | `program` | The level the entry was written at |
| `PAMSIGNAL_SUDO_TTY` | `pts/0` | Terminal, empty without one |
| `PAMSIGNAL_SUDO_ARGS`, `PAMSIGNAL_SUDO_CWD`, `PAMSIGNAL_SUDO_ENV` | `-u root -p[REDACTED] shop` | Arguments, working directory and variables; only at `redacted` (secrets replaced) and `full` |
| `PAMSIGNAL_SUDO_TRUNCATED` | `0` | `1` when a field or the line was cut |
| `PAMSIGNAL_SUDO_REASON` | `not_in_sudoers` | `sudo_denied` only |
| `PAMSIGNAL_SECRET_RULES` | `secret_option` | Comma-separated names of the secret rules that matched |

`EVENT_ID` is that of sudo's own entry (its first piece, for a split line); the `secret_on_command_line` entry adds `-sec`. Every sudo event is written to the journal; `alert_cooldown_sec` spaces out chat alerts per event, actor and program.

Every entry, login, session or detection, also carries identity fields, so a consumer can drop duplicates and notice lost entries ([ADR-0001](adr/0001-reliable-webhook-delivery.md)):

| Field | Example | Description |
|-------|---------|-------------|
| `EVENT_ID` | `0102...0f10-0000000000001f3b` | Stable ID of the event, sent as ECS `event.id`. Built from the source PAM entry's journal sequence number ID and sequence number, so the same entry read twice gets the same ID. Detections add `-bf` (brute force), `-laf` (login after failures) or `-ban` (login from a banned IP) to the ID of the entry that triggered them; a Fail2Ban ban or unban takes the ID of the action's entry. If the source position cannot be read the ID is random |
| `PAMSIGNAL_STREAM` | `5f0c...9a21` | 32 hex digits, chosen at random each time the daemon starts (systemd's invocation ID if no random bytes are available) |
| `EVENT_SEQUENCE` | `42` | 1, 2, 3, ... within the stream. A missing number means a lost entry; a new stream means the daemon restarted |
| `PAMSIGNAL_TIMESTAMP_USEC` | `1774794181000000` | When the source PAM entry was written, in microseconds since the epoch (the webhook's `@timestamp`). The entry's own `__REALTIME_TIMESTAMP` is a little later |

`-t pamsignal` matches `SYSLOG_IDENTIFIER`, which any local user can set with `logger -t pamsignal`. To drop duplicates or detect losses by `EVENT_ID` and `EVENT_SEQUENCE`, match only the entries the daemon itself wrote, on fields journald sets and a user cannot forge: `_SYSTEMD_UNIT=pamsignal.service` and `_UID` of the `pamsignal` user. Otherwise a forged entry can claim the ID of a real event that has not been written yet and hide it. The webhook is not affected: only the daemon builds its JSON.

The daemon also writes a heartbeat entry (`PRIORITY=6`, info) right after it starts and then every `webhook_heartbeat_sec` seconds (default 300, 0 = off; see [configuration](configuration.md#heartbeat)). A heartbeat proves the daemon and the journal are working even when nobody logs in:

| Field | Example | Description |
|-------|---------|-------------|
| `EVENT_ACTION`, `EVENT_CATEGORY`, `EVENT_KIND`, `EVENT_MODULE` | `heartbeat`, `process`, `state`, `pamsignal` | Fixed values |
| `HOST_HOSTNAME` | `web-01` | The host name when the heartbeat was written |
| `PAMSIGNAL_VERSION` | `0.11.0` | Daemon version |
| `PAMSIGNAL_STREAM` | `5f0c...9a21` | The same stream ID as the events of this daemon start |
| `PAMSIGNAL_LAST_SEQUENCE` | `42` | The last `EVENT_SEQUENCE` handed out in this stream, 0 before the first event. A consumer that has received fewer events lost the rest, also at the end of a stream where no later event would show the gap |
| `PAMSIGNAL_HEARTBEAT_SEC` | `300` | The interval in force, so a consumer knows when to expect the next one |
| `EVENT_ID` | `5f0c...9a21-hb-000000000000001a` | The stream ID, `-hb-` and the heartbeat count in this stream (16 hex digits) |
| `PAMSIGNAL_TIMESTAMP_USEC` | `1774794181000000` | When the heartbeat was written |

A heartbeat takes no `EVENT_SEQUENCE` number, so the sequence counts events only.

Query examples:

```bash
# All pamsignal events
journalctl -t pamsignal

# Only failed logins
journalctl -t pamsignal EVENT_ACTION=login_failure

# Only brute-force alerts (both IP-keyed and local-actor-keyed)
journalctl -t pamsignal EVENT_ACTION=brute_force_detected

# Logins that succeeded right after a run of failures
journalctl -t pamsignal EVENT_ACTION=login_after_failures

# Fail2Ban bans, and logins from banned IPs
journalctl -t pamsignal EVENT_ACTION=ip_banned
journalctl -t pamsignal EVENT_ACTION=login_from_banned_ip

# Commands alice ran with sudo, and the ones sudo refused
journalctl -t pamsignal EVENT_ACTION=sudo_command USER_NAME=alice
journalctl -t pamsignal EVENT_ACTION=sudo_denied

# Events from a specific IP
journalctl -t pamsignal SOURCE_IP=203.0.113.45

# One event by its ID (as sent in the webhook's event.id), only from the daemon
journalctl _SYSTEMD_UNIT=pamsignal.service _UID=$(id -u pamsignal) \
  EVENT_ID=0102030405060708090a0b0c0d0e0f10-0000000000001f3b

# JSON output (for scripting)
journalctl -t pamsignal -o json
```

[Elastic Common Schema (ECS)]: https://www.elastic.co/guide/en/ecs/current/index.html

## Design decisions

**Why systemd journal as the primary output?**
The journal is already there. It provides structured fields, access control, persistence, and rotation. Administrators can query with `journalctl` filters. Scripts can consume JSON output. No custom log format to maintain.

**Why fork+exec curl for alerts (not libcurl, not a separate relay)?**
Three concerns balanced:
- **Usability:** One binary, one config file. No Python, no pip, no second service to manage.
- **Isolation:** Child process crash cannot affect the parent. No HTTP library in the parent's address space.
- **Simplicity:** `curl` is already on almost every Linux server (and the packages depend on it). No new library to compile or link.

A separate relay (journal subscriber in Python) is the architecturally purest approach but doubles the operational complexity. Fork+exec achieves the same fault isolation with zero user-facing complexity. The one relay PAMSignal has, the [journal forwarder](#journal-forwarder), is opt-in and is the same binary reading the same config file; it exists because retrying until delivered needs a process that may wait, and the daemon must never wait.

**Why one reader per journal file (not one handle over the whole journal)?**
A single `sd_journal` handle merges all journal files into one stream by comparing entries: by sequence number inside one file chain, otherwise by monotonic time when the boot ID matches. Some container platforms (OpenVZ) keep the boot ID across a container restart while the monotonic clock starts again, so the monotonic times of two runs cannot be compared. The merge order then contradicts itself: a restart could replay old logins, and new entries could be skipped for days because they compared as older than the read position ([#52](https://github.com/anhtuank7c/pamsignal/issues/52)). Newer systemd releases compare the same way. The daemon therefore opens only the files journald writes to (`system.journal`, `user-<uid>.journal`), each through its own handle that never compares entries across files. A file present at startup is read from its end, a file that appears later (rotation, a user's first session) from its start, and a file that is rotated away is read to its end before it is closed. inotify on the journal directories wakes the loop, and a rescan every 10 seconds covers lost events. journald creates a new file before it writes its header, so a file that cannot be opened yet when its name appears is retried every 200 ms for the next 10 seconds. Archived files are never opened, which also keeps the journal size out of the service's memory. At most 64 files are open at once; user journals may take 60 of them, so `system.journal`, which carries the sshd and login events, always gets a slot, and refused user journals are logged with a count. Since journald's flush from `/run` to `/var` writes the same entry into a second file, an entry already read from another file is dropped; only entries from a trusted executable enter that check, and a sudo entry without `_EXE` enters its timestamp part, which no writer can choose.

The startup gate drops anything recorded before the daemon started, as defense in depth: an entry of another boot, an entry stamped before the start point on the monotonic clock, and an entry of an earlier run of the same boot ID (its wall-clock time minus its monotonic time differs from the current run's).

**Why non-root?**
The daemon only needs to read the journal. Running as root would widen the attack surface for zero benefit. The `systemd-journal` group grants read access.

**Why a static fail table (not a hash map)?**
The table is bounded at `max_tracked_ips` entries (default 256). A flat array with linear scan is simpler, has no allocator overhead, and is fast enough for this scale. If you're tracking 100,000 IPs, you need a different tool.

**Why INI config (not YAML/JSON)?**
Zero dependencies. The config is a flat list of 26 `key = value` settings, and YAML/JSON parsing libraries add complexity for no benefit. Sysadmins can edit it with `vi` in 10 seconds.

**Why no network code in the parent process?**
Every network dependency (libcurl, sockets, TLS) is an attack surface. A security monitoring tool should minimize its own attack surface. The parent reads from the journal, writes to the journal, and forks children for alerts. The children exec `curl` and exit. The parent never makes a network call.

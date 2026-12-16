# Configuration

> **English** · [Tiếng Việt](vi/configuration.md)

`/etc/pamsignal/pamsignal.conf`: one `key = value` per line. All keys are optional; defaults apply if the file is missing or a key is absent. Packages install the commented sample [`pamsignal.conf.example`](../pamsignal.conf.example) at this path.

Since this file may contain alert credentials, it should have restricted permissions:

```bash
sudo chown root:pamsignal /etc/pamsignal/pamsignal.conf
sudo chmod 0640 /etc/pamsignal/pamsignal.conf
```

## File format and validation

- **Syntax.** One `key = value` per line; whitespace around the key and the value is ignored. A line whose first non-blank character is `#` is a comment. There are no inline comments: a `#` after a value becomes part of the value. Values are not quoted (quotes are kept literally). If a key appears twice, the last one wins.
- **Unknown keys** are ignored with a warning (`config:N: unknown key: ...`) in the journal, and on stderr under `--check-config`. A misspelled key therefore does not stop the daemon; read the `--check-config` output for warnings.
- **Bad values** are errors: an out-of-range number, an unknown token, a malformed URL, token or CIDR, or a line without `=`. With any error the daemon refuses to start, and a reload keeps the current config.
- **File checks.** The file is opened with `O_NOFOLLOW` (a symlink is refused), must be a regular file owned by root or the daemon user, and must not be group- or world-writable. Otherwise the daemon refuses to start.
- **Missing file.** The daemon starts with the defaults (no alert channels; events go to the journal only). `--check-config` and `--test-alert` exit `1` instead, since a missing file there usually means a mistyped path.

## Full reference

```ini
# Brute-force detection
fail_threshold = 5
fail_window_sec = 300
max_tracked_ips = 256
alert_cooldown_sec = 60

# Context tags (optional)
provider = aws
service_name = web-api

# Login-after-failures detection (0 = disabled)
success_after_fail_threshold = 3

# Flag a login from an IP Fail2Ban banned, up to this long after the ban
# ends (needs the pamsignal Fail2Ban action; 0 = off)
banned_ip_window_sec = 86400

# Trusted sources (default: empty)
trusted_sources = 10.0.0.0/8, 203.0.113.7

# Chat-dispatch filter (default: all)
enable_notification_type = all

# Chat message layout: compact (default) or pretty
message_style = compact

# How much of each sudo command leaves the host: off, program (default),
# redacted or full
sudo_command_detail = program

# Telegram
telegram_bot_token = <bot_token>
telegram_chat_id = <chat_id>

# Slack
slack_webhook_url = <webhook_url>

# Microsoft Teams
teams_webhook_url = <webhook_url>

# WhatsApp (Meta Cloud API)
whatsapp_access_token = <access_token>
whatsapp_phone_number_id = <phone_number_id>
whatsapp_recipient = <recipient_number>

# Discord
discord_webhook_url = <webhook_url>

# Custom webhook
webhook_url = <webhook_url>
# Who posts to it: direct (the daemon, default) or journal (pamsignal-forward)
webhook_delivery = direct

# Custom webhook authentication (optional)
webhook_auth_header = Authorization: Bearer <token>

# Custom webhook mTLS (optional, advanced)
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
webhook_ca_bundle   = /etc/pamsignal/webhook-ca.pem

# Heartbeat entries in the journal (0 = off), optionally posted to the webhook
webhook_heartbeat_sec = 300
webhook_heartbeat_post = 0
```

## Brute-force detection

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `fail_threshold` | `5` | 1 - 10000 | Failed attempts before triggering alert |
| `fail_window_sec` | `300` | 1 - 86400 | Time window (seconds) for counting failures per IP, or per local actor for `sudo`/`su` |
| `max_tracked_ips` | `256` | 1 - 100000 | Maximum IPs (and local actors) tracked at once; when full, the least recently active entry is replaced |
| `alert_cooldown_sec` | `60` | 0 - 86400 | Seconds before the same alert repeats in chat (0 = no limit); see below |

`alert_cooldown_sec` works in two ways:

- **Brute-force and login-after-failures alerts: per source.** Repeat brute-force alerts are spaced per IP (or per local actor), login-after-failures alerts per IP.
- **All other per-event alerts: per event type, user and source IP.** A `login_success`, `login_failed`, `session_open` or `session_close` alert for the same user from the same IP is sent at most once per `alert_cooldown_sec`; any other user, IP or event type alerts immediately. Up to 128 such keys are tracked; when the table is full the oldest is dropped, which can only let an alert through early.

The journal records every event and every detection either way. Set `0` to send every routine event to chat.

## Login-after-failures detection

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `success_after_fail_threshold` | `3` | 0 - 10000 | Failed attempts from one IP that make a following successful login suspicious (0 = disabled) |

A successful login from an IP that has just failed several times is the pattern of a guessed password, and it is the one alert you should never ignore. When a login succeeds from a source IP with at least `success_after_fail_threshold` failures, the most recent within `fail_window_sec`, PAMSignal raises a `[CRIT]` `login_after_failures` alert (severity 9), on top of the normal `login_success` event.

- **One alert per incident.** Any successful login from that IP clears its run of failures, so the alert does not repeat on the next login.
- **Not muted by `trusted_sources`.** It fires for trusted networks too. Repeat chat alerts for the same IP are spaced by `alert_cooldown_sec`, like brute-force alerts; the journal records every occurrence. To turn it off, set the threshold to `0` or leave `login_after_failures` out of `enable_notification_type`.
- **Independent of the brute-force counter.** The run survives a brute-force alert, so an attacker who trips `fail_threshold` and then gets in is still flagged.
- **Remote logins only.** It is keyed by source IP; local `sudo`/`su` elevation has no IP and is not covered.

A person who mistypes their own password three times and then gets it right triggers it too. Raise the threshold if that is common on your hosts.

## Fail2Ban

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `banned_ip_window_sec` | `86400` | 0 - 2592000 | How long after a Fail2Ban ban ends a successful login from that IP is still flagged (0 = off) |

PAMSignal reads the bans [Fail2Ban](https://github.com/fail2ban/fail2ban) makes through an action it ships, `/etc/fail2ban/action.d/pamsignal.conf`. The action blocks nothing, so add it next to the action that does, in each jail you want reported:

```ini
# /etc/fail2ban/jail.d/pamsignal.local
[sshd]
action = %(action_)s
         pamsignal
```

Then run `sudo systemctl reload fail2ban`. From then on, Fail2Ban writes one journal entry per ban and unban, and PAMSignal:

- **Reports each ban and unban** as `ip_banned` and `ip_unbanned`, in the journal and to the custom webhook. They never go to chat: a public server bans addresses all day, and Fail2Ban doing its job needs nobody's attention.
- **Flags a login from a banned IP.** A successful login from an IP that Fail2Ban still bans, or whose ban ended at most `banned_ip_window_sec` ago, raises a `[CRIT]` `login_from_banned_ip` alert (severity 9) on top of the normal `login_success` event. Either the ban did not cover the way the login came in, or the attacker came back after the ban with a working password.

Details:

- **Restarts.** At start, PAMSignal reads the action's entries of the last 30 days (plus `banned_ip_window_sec`) back from the journal, newest first, so bans made before it started still count. It stops after 16384 entries or 4096 IPs. A Fail2Ban restart unbans every IP on stop and bans it again on start; that second ban carries `restored: true`.
- **Who can write these entries.** Fail2Ban runs its actions as root, and PAMSignal reads only entries written by root (`_UID=0`, which journald records and the writer cannot choose). An entry with the action's identifier from any other user is ignored.
- **Not muted by `trusted_sources`**, like login-after-failures. Repeat chat alerts for the same IP are spaced by `alert_cooldown_sec`; the journal and the webhook get every one. To turn it off, set `banned_ip_window_sec = 0` or leave `login_from_banned_ip` out of `enable_notification_type`.
- **Remote logins only.** It is keyed by source IP.
- **A manual ban** (`fail2ban-client set sshd banip ...`) reports `failures: 0`. A ban of an IP range is not tracked.
- **Busy hosts.** PAMSignal remembers 4096 IPs. With more banned within `banned_ip_window_sec`, the IP whose ban ended first is dropped and a warning is logged. With `webhook_delivery = direct`, at most 30 bans and unbans a minute are posted to the webhook, so a Fail2Ban restart with hundreds of bans cannot crowd out other alerts; the rest are in the journal, and `webhook_delivery = journal` delivers every one.
- **Ignored entries are logged.** An entry with the action's identifier from a user other than root, or from root with a missing or malformed action, jail or IP, is ignored with a warning, at most once a minute. A jail name is 1 to 63 letters, digits, `-`, `_` or `.`.

Without the action in a jail, nothing changes: no ban events and no `login_from_banned_ip`. The deb and rpm packages install the action file (Fail2Ban itself is not required); `meson install` puts it under `<sysconfdir>/fail2ban/action.d/`. The other direction, Fail2Ban banning the IPs PAMSignal flags as brute force, is described in [Fail2ban integration](../examples/fail2ban/README.md).

## Context tags

| Key | Default | Description |
|-----|---------|-------------|
| `provider` | *(empty)* | Free-text tag, for example `aws` or `hetzner` (at most 63 characters) |
| `service_name` | *(empty)* | Free-text tag, for example `web-api` (at most 63 characters) |

When set, they are appended to every chat alert (`provider=aws service_name=web-api` in the compact style, `Provider` / `Service name` rows in the pretty style) and sent as `labels` in the webhook JSON. Use them to tell servers apart when several report to one channel.

## Trusted sources

| Key | Default | Description |
|-----|---------|-------------|
| `trusted_sources` | *(empty)* | Comma-separated IPv4/IPv6 addresses or CIDR networks (at most 32) whose routine login alerts are not sent to chat |

Use it for the places you log in from every day (an office range, a VPN, a bastion host) so those logins stop pinging the channel.

```ini
trusted_sources = 10.0.0.0/8, 203.0.113.7, 2001:db8::/32
```

- **What is muted.** Only the per-event `login_success` and `login_failed` chat alerts for events whose source IP is inside a listed network.
- **What still fires.** `brute_force` and `login_after_failures` alerts. A compromised machine inside a trusted network cannot attack silently.
- **The journal is unaffected.** `journalctl -t pamsignal` records every event from every source.
- **Session events are not covered.** `session_open` / `session_close` carry no source IP. Mute them with `enable_notification_type` instead.

A bare address means that single host. The prefix length must be at least 1 (`0.0.0.0/0` is rejected), hostnames are not resolved, and a malformed entry is a hard config error. An IPv4-mapped IPv6 peer (`::ffff:10.1.2.3`) matches the IPv4 entries.

## Notification-type filter

`enable_notification_type` selects which event categories trigger chat alerts. It is a comma-separated list. The default (when the key is omitted, or when `all` is given) is every category, preserving prior behaviour. Unknown tokens are a hard config error; empty values and empty list elements are rejected.

| Token | Triggers chat alert when… |
|-------|---------------------------|
| `login_success` | A successful login is detected (sshd) |
| `login_failed` | A failed login is detected (sshd, login; sudo/su failures stay subject to the existing per-event suppression; see below) |
| `session_open` | A PAM session opens (sshd, sudo, su, login) |
| `session_close` | A PAM session closes |
| `brute_force` | Either remote (IP-based) or local (sudo/su actor-based) brute-force threshold is crossed |
| `login_after_failures` | A login succeeds from an IP with a run of recent failures (see [Login-after-failures detection](#login-after-failures-detection)) |
| `sudo_denied` | sudo refuses a command: the user is not in sudoers, the command is not allowed, or not on this host (see [sudo commands](#sudo-commands)) |
| `secret_on_command_line` | A password, token or key sits on a sudo command line |
| `sudo_log_forged` | A sudo log line cannot be trusted: someone wrote text that imitates its fields |
| `login_from_banned_ip` | A login succeeds from an IP Fail2Ban banned (see [Fail2Ban](#fail2ban)) |
| `all` | Sentinel for every category above (equivalent to omitting the key) |

> **Upgrading with an explicit list?** `login_after_failures`, `sudo_denied`, `secret_on_command_line`, `sudo_log_forged` and `login_from_banned_ip` are newer categories. If your config already names specific tokens (for example `login_success,brute_force`), add them to receive those alerts; with `all` or the key omitted you get them automatically.

**Scope.** This filter only gates chat dispatch (Telegram, Slack, Teams, WhatsApp, Discord, and the custom webhook in `direct` [delivery mode](#webhook-delivery); with `webhook_delivery = journal` the webhook receives every event). The local `journalctl -t pamsignal` trail records every event regardless, so the forensic log stays complete. The existing per-event suppression for sudo/su `LOGIN_FAILED` (only the brute-force alert fires) is independent and layered beneath this filter.

Examples:

```ini
# Only successful logins and brute-force detections
enable_notification_type = login_success,brute_force

# Only brute-force
enable_notification_type = brute_force

# Everything (default)
enable_notification_type = all
```

## sudo commands

sudo logs every command it runs or refuses (`alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt install nginx`). PAMSignal reads that line and reports four events:

| Event | When | Where it goes |
|-------|------|---------------|
| `sudo_command` | sudo ran a command | Journal and webhook only, never chat |
| `sudo_denied` | sudo refused: user not in sudoers, command not allowed, or not allowed on this host | Chat, journal, webhook |
| `secret_on_command_line` | A secret rule matched the command, the variables given to sudo, or the working directory | Chat, journal, webhook |
| `sudo_log_forged` | The line cannot be trusted (see below) | Chat, journal, webhook |

| Key | Default | Values | Description |
|-----|---------|--------|-------------|
| `sudo_command_detail` | `program` | `off`, `program`, `redacted`, `full` | How much of each command leaves the host |

- **`off`**: no `sudo_command` events. Refusals, secrets and forged lines are still reported.
- **`program`** (default): the program path (`/usr/bin/apt`) and the terminal. No arguments, no working directory, no variables.
- **`redacted`**: the whole command line, the working directory and the variables, with every value a secret rule matches replaced by `[REDACTED]`.
- **`full`**: everything sudo logged, as it is.

You choose the level and are responsible for what it sends. Weigh these before raising it:

- **The rules do not find every secret.** A password given as a plain argument (`htpasswd -b file alice s3cret`) or a token in a format the rules do not know passes through `redacted` unchanged. `redacted` lowers the risk; it does not remove it.
- **The full line stays on the host anyway.** sudo writes it to the journal itself, so with `program` an investigator still reads the details on the host: `journalctl _COMM=sudo`.
- **Chat never gets more than the program**, whatever the level. Arguments, directory and variables only ever go to the journal and the webhook.

**Secret rules.** They run on every sudo line, whatever the level, and report which rule matched, never the value. `secret_on_command_line` says "alice put a password on the command line"; the password itself stays in the host's journal, where sudo wrote it.

| Rule | Matches |
|------|---------|
| `secret_option` | `--password=x`, `--token x`, `--api-key x`, `--client-secret x` and other options named like a secret; `mysql -px`; `sshpass -p x` |
| `secret_variable` | A variable named like a secret: `MYSQL_PWD=x`, `PGPASSWORD=x`, `AWS_SECRET_ACCESS_KEY=x`, `GITHUB_TOKEN=x` |
| `auth_header` | `Authorization: Bearer x`, `X-API-Key: x` |
| `url_credential` | A password in a URL: `https://user:pass@host` |
| `user_password` | `curl -u user:pass` |
| `known_token` | AWS access key IDs (`AKIA...`), GitHub (`ghp_...`, `github_pat_...`), GitLab (`glpat-...`), Slack (`xoxb-...`), Stripe (`sk_live_...`) |

**Forged lines.** sudo does not escape ` ; ` inside the working directory, the variables or the arguments, so anyone allowed to run sudo can write text that looks like more fields. Running a command from a directory named `x ; USER=root ; COMMAND=/bin/true` makes sudo's line show two commands, and only one of them ran. sudo also splits lines longer than about 960 bytes into several journal entries (`(command continued)`), so a long enough directory name can push the real command into the next entry. PAMSignal joins the pieces before it reads the line, and reports `sudo_log_forged` instead of a command whenever a field appears more than once or out of sudo's order, or when a line longer than 16 KB could hide the command past the part it read. A legitimate command whose arguments contain ` ; USER=` or ` ; COMMAND=` is reported as forged too. Look at the line on the host before you trust either reading.

**Trust.** Only lines written by a sudo binary under a system path are read (`_EXE`). sudo often exits before journald records its executable, and always does after refusing a command; such a line is accepted when its process is named `sudo`. Either way, the user ID the kernel attached to the line (`_UID`) must be the account the line names, or root: the executable and the process name are read after the line arrives, so a program could send a line and then start sudo to borrow them. Whoever wrote a line can then report only on themselves.

**Limits.** sudo's default text log format only: with `Defaults log_format=json`, or with sudo logging to its own file and not syslog, there are no sudo events. A refused command is reported a second or two after sudo exits, when no further piece of its line can come. journald's rate limit can drop pieces of a long line during a burst of log traffic; the line is then read from the pieces that arrived.

## Message style

| Key | Default | Values | Description |
|-----|---------|--------|-------------|
| `message_style` | `compact` | `compact`, `pretty` | Layout of the alerts sent to chat channels |

`compact` is the one-line `key=value` text PAMSignal has always sent. `pretty` is easier to read on a phone: a headline, then one row per field with a bold label and a monospace value.

```ini
message_style = pretty
```

```text
🚨 Brute force detected
Host: web-01
Source: 203.0.113.50
User: root
Attempts: 12 in 300s
Time: 2026-03-29 14:23:01 +0000
```

- **Per-platform markup.** Each channel gets its own syntax (Telegram HTML, Slack mrkdwn, Discord markdown, WhatsApp formatting, an Adaptive Card for Teams), so labels render bold and values monospace everywhere. See [Alerts → Pretty format](./alerts.md#pretty-format).
- **Safe with hostile input.** User names and host names come from the journal and are attacker-influenced. In both styles they are only ever sent inside a code span (on Teams, a card text run that is never parsed as markdown), with backticks, markup characters, control characters and invisible Unicode neutralised first, so a login attempt as `<!channel>`, `@everyone` or `[click](https://evil.example)` cannot ping anyone or become a link. See [Alerts → How untrusted text is neutralised](./alerts.md#how-untrusted-text-is-neutralised).
- **Falls back when too long.** A pretty message that would not fit is sent in the compact form instead of being cut.
- **Compact is monospace.** The compact line is itself sent as one code span, so it renders in a fixed-width font on every platform.
- **Webhook unaffected.** The custom webhook's ECS JSON is identical in both styles.

Run `sudo -u pamsignal pamsignal --test-alert` to see the chosen style in your channel before reloading.

## Alert channels

Only configure the channels you use. PAMSignal sends alerts to all channels that have credentials set. Alerts are fire-and-forget: curl retries a transient failure (a timeout, a refused connection, HTTP 408, 429, 500, 502, 503 or 504) up to 3 times within 60 seconds, then the alert is dropped, and a failed delivery never stops monitoring. The one exception is the custom webhook with `webhook_delivery = journal`, which is retried until delivered (see [Webhook delivery](#webhook-delivery)). Use `--test-alert` to confirm a channel works.

Values are checked at load time. `slack_webhook_url`, `teams_webhook_url`, `discord_webhook_url` and `webhook_url` must start with `https://` and contain no whitespace, quotes or shell metacharacters. `telegram_bot_token` must look like `123456:ABC...` (digits, a colon, then at least 20 letters, digits, `_` or `-`) and needs a `telegram_chat_id` (a number, negative for groups, or `@channelname`). When `whatsapp_access_token` is set, `whatsapp_phone_number_id` and `whatsapp_recipient` must be digits only. A value longer than its key allows (511 characters for the URL keys) is an error, never silently cut off, and so is a line longer than 1022 characters.

See [Alerts](./alerts.md) for message formats, setup guides, and payload reference.

| Key | Channel | Description |
|-----|---------|-------------|
| `telegram_bot_token` | Telegram | Bot token from [@BotFather](https://t.me/BotFather) |
| `telegram_chat_id` | Telegram | Chat, group, or channel ID |
| `slack_webhook_url` | Slack | Incoming webhook URL |
| `teams_webhook_url` | Teams | Workflows webhook URL ("Send webhook alerts to a channel"); the retired Office 365 connector URLs no longer work |
| `whatsapp_access_token` | WhatsApp | Meta Cloud API access token |
| `whatsapp_phone_number_id` | WhatsApp | Phone Number ID from dashboard |
| `whatsapp_recipient` | WhatsApp | Recipient phone with country code (e.g. `84901234567`) |
| `discord_webhook_url` | Discord | Webhook URL from channel settings |
| `webhook_url` | Custom | Your endpoint URL (receives JSON POST) |

## Custom webhook authentication

The `webhook_url` channel supports two optional, additive authentication mechanisms: neither, either, or both. Telegram, Slack, Teams, WhatsApp, and Discord authenticate through their own URL/token schemes and are unaffected.

| Key | Mode | Description |
|-----|------|-------------|
| `webhook_auth_header` | Header | Single arbitrary HTTP header sent on every POST. Full `Name: value` form so any auth scheme works (Bearer, API key, Splunk HEC, Datadog, HMAC). The value is rendered into a memfd-backed curl `-K` config file, so the secret never appears in `argv` or `/proc/<pid>/cmdline`. |
| `webhook_client_cert` | mTLS | Path to a PEM-encoded client certificate. Must be set together with `webhook_client_key`. |
| `webhook_client_key` | mTLS | Path to the matching PEM-encoded private key. **Must not be group- or world-readable**; pamsignal refuses to start otherwise. Use `0600 pamsignal:pamsignal`: the daemon (user `pamsignal`) must be able to read it, and no group may. |
| `webhook_ca_bundle` | mTLS | Optional path to a CA bundle PEM. Only needed when the receiver's CA is not in the system trust store (private CA, internal cert-manager). |

**Common patterns:**

```ini
# Bearer-only: most receivers (Wazuh, Splunk HEC, Datadog, custom Express receivers).
webhook_url = https://siem.example.com/ingest/pamsignal
webhook_auth_header = Authorization: Bearer <token>

# mTLS-only: environments with PKI in place; transport-layer service identity.
webhook_url = https://siem.internal.example.com/ingest
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key

# Combined: corporate SIEM gateways that want both transport auth and per-request authorization.
webhook_url = https://siem.internal.example.com/ingest
webhook_auth_header = Authorization: Bearer <jwt>
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
webhook_ca_bundle   = /etc/pamsignal/internal-ca.pem
```

*Any of these patterns can be paired with `enable_notification_type` to narrow which event categories reach the webhook. See [Notification-type filter](#notification-type-filter) above for the full list of tokens (`login_success`, `login_failed`, `session_open`, `session_close`, `brute_force`, `login_after_failures`, `sudo_denied`, `secret_on_command_line`, `sudo_log_forged`, `all`).*

**Validation enforced at config load:**

- Setting any of the three TLS keys without `webhook_url` is a config-load error.
- `webhook_client_cert` and `webhook_client_key` must be set together; one without the other is rejected.
- All cert/key/CA paths are opened with `O_NOFOLLOW` (symlinks rejected) and must be regular files owned by `root` or the daemon user.
- Path strings containing control characters, `"`, or `\` are rejected so the value is unambiguous in the curl `-K` config.
- `webhook_auth_header` must be in `Name: value` form; values containing CR, LF, `"`, or `\` are rejected (CRLF header injection / quote-escape protection).

Encrypted (passphrase-protected) keys are not supported. Manage key secrecy via filesystem permissions, `systemd-creds`, or your cert manager's secret-injection model.

See [Alerts → Custom webhook (ECS JSON)](./alerts.md#custom-webhook-ecs-json) for the on-the-wire payload, the receiver-pattern table (Bearer / X-API-Key / Splunk / Datadog / Wazuh), and the operator-side mTLS deployment notes.

## Webhook delivery

| Key | Default | Values | Description |
|-----|---------|--------|-------------|
| `webhook_delivery` | `direct` | `direct`, `journal` | Who posts to `webhook_url`: the daemon itself, or the journal forwarder |

- **`direct`** (default): the daemon posts each alert to `webhook_url` as it happens, fire-and-forget, like the chat channels. A post that fails (receiver down, timeout) is lost. `enable_notification_type` and `alert_cooldown_sec` apply.
- **`journal`**: the daemon stops posting to `webhook_url`. A second process, `pamsignal --forward` (the `pamsignal-forward.service` unit, shipped disabled), reads the daemon's entries back from the journal, posts them one at a time, waits for each answer, and retries until each entry is delivered. The journal is the queue; the forwarder only keeps the cursor of the last delivered entry, in `/var/lib/pamsignal/forward.cursor`. The webhook receives every structured event, every detection and every heartbeat: `enable_notification_type` and `alert_cooldown_sec` then apply to chat channels only. Chat channels work as before.

To turn it on, set both keys, check, reload the daemon and enable the forwarder:

```ini
webhook_url = https://siem.example.com/ingest/pamsignal
webhook_delivery = journal
```

```bash
sudo -u pamsignal pamsignal --check-config
sudo systemctl reload pamsignal
sudo systemctl enable --now pamsignal-forward
```

`--check-config` then prints `webhook delivery: journal (sent by pamsignal-forward.service)`, and warns when the journal is volatile (no `/var/log/journal/<machine-id>`): entries not yet delivered would be lost on reboot. See [Deployment → Reliable webhook delivery](deployment.md#reliable-webhook-delivery).

What the forwarder does with each answer:

| Answer | Action |
|--------|--------|
| `2xx` | Delivered; the next entry follows |
| `400`, `413`, `415`, `422` | The receiver refused this payload. Logged as a warning and skipped, because sending the same body again would block the queue for good |
| Anything else: connection or TLS error, timeout, `401`, `403`, `404`, `408`, `429`, `5xx`, a redirect | Retried after 1 s, doubling up to 5 minutes, with jitter. A `Retry-After` in seconds is honoured (up to 1 hour). Nothing is skipped, so fixing a wrong token or URL delivers the backlog |

Delivery is at least once: if the forwarder stops between the receiver's answer and saving its cursor, that entry is sent again. Receivers should dedupe on `(host.hostname, event.id)`. In this mode every payload also carries `event.sequence` and `pamsignal.stream`, heartbeats report the forwarder's backlog, and a `delivery_gap` event reports entries the journal no longer holds; see [Alerts → Reliable delivery](./alerts.md#reliable-delivery-journal-mode).

The forwarder reads only entries journald attributes to `pamsignal.service` and the `pamsignal` user, so it works with the daemon started by the shipped unit, not with a daemon run by hand. On its first start, with no cursor saved yet, it sends the current boot's entries. Setting `webhook_delivery` back to `direct` and reloading both units stops the forwarder.

## Heartbeat

| Key | Default | Range | Description |
|-----|---------|-------|-------------|
| `webhook_heartbeat_sec` | `300` | 0 - 86400 | Seconds between heartbeat entries in the journal (0 = off) |
| `webhook_heartbeat_post` | `0` | 0 - 1 | `1` also posts each heartbeat to `webhook_url` |

The daemon writes a `heartbeat` entry to the journal right after it starts and then every `webhook_heartbeat_sec` seconds. It carries the daemon version, the stream ID and the last event sequence number, so a consumer of the journal can tell a quiet host (heartbeats arrive, no events) from a host or pipeline that stopped reporting (nothing arrives), and can spot events lost at the end of a stream. The fields are listed in the [architecture doc](architecture.md#structured-journal-fields). Heartbeats never go to chat channels. With `webhook_heartbeat_post = 1` and `webhook_url` set, each one is also posted to the webhook (payload in [Alerts → Custom webhook](./alerts.md#custom-webhook-ecs-json)); it is off by default so existing receivers get no new payloads. With `webhook_delivery = journal` the forwarder delivers every heartbeat from the journal, whatever `webhook_heartbeat_post` says. A change takes effect at the next reload and counts from the last heartbeat written.

## CLI flags

| Flag | Short | Description |
|------|-------|-------------|
| `--foreground` | `-f` | Run in foreground (don't daemonize) |
| `--config PATH` | `-c PATH` | Use alternative config file path |
| `--check-config` | `-t` | Validate the config file, print any errors, and exit |
| `--test-alert` | `-T` | Send a test message to every configured channel and exit |
| `--forward` | | Run the journal forwarder (`webhook_delivery = journal`): post the daemon's journal entries to `webhook_url` and retry until each is delivered. Started by `pamsignal-forward.service`; see [Webhook delivery](#webhook-delivery) |
| `--diagnose-forward` | | Rehearse a forwarder start without sending anything: print where it would resume from the saved cursor, whether it would report a delivery gap, and how many entries it would send, then exit (0 = no gap, 3 = gap). See [Reliable webhook delivery](deployment.md#reliable-webhook-delivery) |
| `--diagnose-journal` | | Rehearse startup against the journal without sending anything, print which journal files would be read and what the first read returns (metadata only), and exit. `--follow SECONDS` keeps reading and counts new entries. See [Old alerts after a restart](deployment.md#old-alerts-after-a-restart) |
| `--version` | `-V` | Print the version and exit |
| `--help` | `-h` | Print a usage summary and exit |

The daemon, `--forward`, `--check-config`, `--test-alert`, `--diagnose-journal` and `--diagnose-forward` refuse to run as root; `--version` and `--help` work as any user. Relative paths are resolved to absolute before daemonization. An unrecognized option, or `-c` without a path, is an error: pamsignal prints a message and exits with status `2` instead of starting.

## Check the config and test your alerts

After editing the config, validate it before reloading, then confirm the channels actually deliver:

```bash
sudo -u pamsignal pamsignal --check-config
sudo -u pamsignal pamsignal --test-alert
```

`--check-config` prints every problem with its line number and exits `1`, or a short summary and `0`:

```text
pamsignal: config:2: trusted_sources must be a comma-separated list of at most 32 IPv4/IPv6 addresses or CIDR networks (prefix length 1 or more)
pamsignal: config has 1 error(s)
pamsignal: failed to load config: /etc/pamsignal/pamsignal.conf
```

```text
pamsignal: /etc/pamsignal/pamsignal.conf: configuration OK
  alert channels: telegram slack
  trusted sources: 2
  message style: compact
  sudo commands: program
```

Warnings such as `config:7: unknown key: fail_treshold` are printed too but do not change the exit status, so read the output, not only the exit code.

`--test-alert` sends one test message per configured channel, waits for each to finish, and prints a verdict. A rejected request (wrong token, revoked webhook) is a failure, and curl's own error is shown above the verdict:

```text
telegram  ok
curl: (22) The requested URL returned error: 404
slack     FAILED (curl exit code 22; see the curl message above)
pamsignal: 1 alert channel(s) failed
```

It exits `0` only if every configured channel accepted the message, and `1` if any failed or none is configured. The test message uses your `message_style` and ignores `enable_notification_type` and `alert_cooldown_sec`.

Both commands must run as the service user, not root: the ownership checks on the config and TLS key files are relative to the user running them, so only then does the result match what the daemon will see. Both also work with `-c PATH`.

## Reload without restart

```bash
sudo systemctl reload pamsignal
```

This sends SIGHUP to the daemon. If the new config is valid, it takes effect immediately. The brute-force tracking table is kept (failure counts and cooldowns survive the reload); if `max_tracked_ips` shrinks, entries beyond the new size are dropped. If the config has errors, the daemon keeps the current config and logs `config reload failed, keeping current config`.

With `webhook_delivery = journal`, reload the forwarder too (`sudo systemctl reload pamsignal-forward`), for example after changing `webhook_url` or the webhook credentials. It follows the same rule. A valid config that no longer says `webhook_delivery = journal`, or has no `webhook_url`, stops the forwarder, so the receiver never gets the same events from two senders.

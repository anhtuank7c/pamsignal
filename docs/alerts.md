# Alerts

> **English** · [Tiếng Việt](vi/alerts.md)

PAMSignal sends best-effort alerts to messaging platforms when login events or brute-force patterns are detected. Alerts are sent via `fork()+exec(curl)`, a short-lived child process that cannot affect the core monitoring.

If an alert fails (network down, API error, timeout), the daemon carries on without knowing: it never waits for the curl child or reads its result. pamsignal logs a journal warning only when it cannot build or start an alert (message too long, `memfd_create()` or `fork()` failure). Run `pamsignal --test-alert` to check each channel end to end. The event is always persisted in the journal first.

## Supported channels

| Channel | Config keys needed |
|---------|-------------------|
| Telegram | `telegram_bot_token`, `telegram_chat_id` |
| Slack | `slack_webhook_url` |
| Microsoft Teams | `teams_webhook_url` |
| WhatsApp | `whatsapp_access_token`, `whatsapp_phone_number_id`, `whatsapp_recipient` |
| Discord | `discord_webhook_url` |
| Custom webhook | `webhook_url` |

Only configure the channels you use. PAMSignal sends to all channels that have credentials set. See [Configuration](./configuration.md) for the full config reference.

## Message format

Since v0.2.0, alert payloads follow [Elastic Common Schema (ECS)] conventions:

- **Chat channels** (Telegram / Slack / Teams / WhatsApp / Discord) get a single-line, severity-prefixed `key=value` text message (`message_style = compact`, the default) or a multi-line message (`message_style = pretty`, see [Pretty format](#pretty-format)).
- **Custom webhook** gets a JSON document with nested ECS objects (`event.*`, `host.*`, `user.*`, `source.*`, `service.*`, `process.*`) plus a `pamsignal.*` namespace for vendor-specific fields.

This means the webhook output drops directly into Elastic SIEM and Wazuh without remapping, and is one Vector / Logstash config away from any other modern SIEM.

[Elastic Common Schema (ECS)]: https://www.elastic.co/guide/en/ecs/current/index.html

### Chat text format

Severity bracket is fixed-width (8 chars) so columns align in monospace renderings. Field order is severity → action → identity → location → metadata → `pid` → `ts`. The `pid=` field is the live process for `session_opened` and `login_success` events (you can `kill <pid>` to disconnect the user) and the failing-auth child for failures (already reaped, so useful as forensic context only). On `session_opened`, `actor=` names the account that logged in to the session `sudo`/`su` was run from (pam_unix's `by <name>(uid=N)`). That is usually the person who ran it, but if alice ran `su - bob` and bob then ran `sudo`, the actor is still `alice`; sudo's own log names the account that typed `sudo`. `actor=` is left out when it would just repeat `user=` (an SSH login is logged `alice(uid=1001) by alice(uid=0)`), for a console login (`by LOGIN(uid=0)`, where `LOGIN` is a placeholder) and when pam_unix logs no name (`by (uid=0)`, sudo run outside a login session, e.g. from cron).

```
[INFO]   auth.session_opened user=root actor=alice host=web-01 service=sudo pid=12345 ts=2026-03-29T14:23:01+0000 provider=aws service_name=web-api
[INFO]   auth.session_closed user=root host=web-01 service=sshd pid=12346 ts=2026-03-29T14:25:10+0000 provider=aws service_name=web-api
[NOTICE] auth.login_success user=admin src=192.168.1.100:52341 host=web-01 service=sshd auth=password pid=12345 ts=2026-03-29T14:23:01+0000
[NOTICE] auth.login_success user=deploy src=198.51.100.7:50122 host=web-01 service=sshd auth=publickey key=SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk key_type=ED25519 pid=12349 ts=2026-03-29T14:23:05+0000
[WARN]   auth.login_failure user=root src=203.0.113.50:39182 host=web-01 service=sshd auth=password pid=12347 ts=2026-03-29T14:23:01+0000
[ALERT]  auth.brute_force_detected src=203.0.113.50 attempts=12 window=300s user=root host=web-01 pid=12347 ts=2026-03-29T14:23:01+0000
[ALERT]  auth.brute_force_detected actor=alice target=root attempts=5 window=300s service=sudo host=web-01 pid=12348 ts=2026-03-29T14:23:01+0000
[CRIT]   auth.login_after_failures user=root src=203.0.113.50:40112 failures=7 window=300s host=web-01 service=sshd auth=password pid=12360 ts=2026-03-29T14:24:10+0000
[ALERT]  auth.sudo_denied actor=bob target=root reason=not_in_sudoers program=/bin/bash host=web-01 pid=12371 ts=2026-03-29T14:25:02+0000
[WARN]   auth.secret_on_command_line actor=alice target=root program=/usr/bin/mysql rules=secret_option host=web-01 pid=12375 ts=2026-03-29T14:25:40+0000
[ALERT]  auth.sudo_log_forged actor=alice host=web-01 pid=12380 ts=2026-03-29T14:26:13+0000
[CRIT]   auth.login_from_banned_ip user=deploy src=203.0.113.50:40150 jail=sshd banned=2026-03-29T14:20:02+0000 ban_end=active host=web-01 service=sshd auth=password pid=12390 ts=2026-03-29T14:27:30+0000
```

On a public key login, `key=` is the fingerprint of the key sshd accepted and `key_type=` its type (`ED25519`, `RSA`, `ECDSA-SK`, `ED25519-CERT` for a certificate, ...). Several people sharing one account (`deploy`, `ubuntu`) each log in with their own key, so the fingerprint says who it was: `ssh-keygen -lf key.pub` prints the fingerprint of a public key to match it against. For a certificate it is the certificate key's own fingerprint. Both are left out when sshd's line names no key.

The `actor=` / `target=` brute-force line is emitted when a local user (`alice`) repeatedly fails `sudo`/`su` authentication on the host. There is no `src=` because the attempt has no remote endpoint; ECS `user.name` carries the actor and `user.target.name` the elevation target. Per-event `auth.login_failure` alerts are **not** emitted for sudo/su. Only the brute-force aggregate fires, so a mistyped password does not page the operator. The journal entry from `pamsignal` is still written for every individual failure.

The `[CRIT]` line is the login-after-failures alert: a login **succeeded** from an IP that had just failed `failures` times, which is what a guessed password looks like. It is sent in addition to the normal `auth.login_success` line, and fires even for `trusted_sources`; repeats for the same IP are spaced by `alert_cooldown_sec`. See [Configuration → Login-after-failures detection](./configuration.md#login-after-failures-detection).

The `auth.sudo_*` and `auth.secret_on_command_line` lines come from sudo's own log line, not from PAM (see [Configuration → sudo commands](./configuration.md#sudo-commands)). `actor=` is the account that typed `sudo`, `target=` the account it ran as, and `program=` the program only: chat text never carries arguments, the working directory or variables, whatever `sudo_command_detail` says. `reason=` is `not_in_sudoers`, `command_not_allowed` or `not_allowed_on_host`. `rules=` names the secret rules that matched, never the value. `sudo_log_forged` carries only the actor, since nothing else on the line can be trusted. A command sudo ran (`sudo_command`) goes to the journal and the webhook only.

The last line is a login from an IP that [Fail2Ban](./configuration.md#fail2ban) banned. `jail=` is the jail that banned it, `banned=` when the ban began (`unknown` when PAMSignal saw only its end) and `ban_end=` is `active` while the ban still holds, otherwise when it ended. Like login-after-failures, it is sent on top of `auth.login_success`, fires for `trusted_sources` too, and repeats for one IP are spaced by `alert_cooldown_sec`. The bans and unbans themselves (`ip_banned`, `ip_unbanned`) never reach chat.

*(Note: Custom context tags like `provider=aws service_name=web-api` will be appended automatically if configured in `pamsignal.conf`)*

### Pretty format

Set `message_style = pretty` to replace the single line above with a multi-line message: a headline, then one row per field with a bold label and a monospace value. The headline replaces the severity label and action name, and the rows for each event are listed in the table below. What each platform receives:

```text
Telegram (HTML parse mode)
🚨 <b>Brute force detected</b>
<b>Host:</b> <code>web-01</code>
<b>Source:</b> <code>203.0.113.50</code>
<b>User:</b> <code>root</code>
<b>Attempts:</b> <code>12 in 300s</code>
<b>Time:</b> <code>2026-03-29 14:23:01 +0000</code>

Slack / WhatsApp
🚨 *Brute force detected*
*Host:* `web-01`
*Source:* `203.0.113.50`

Discord
🚨 **Brute force detected**
**Host:** `web-01`
**Source:** `203.0.113.50`
```

| Headline | Event | Rows |
|---|---|---|
| ✅ Login success / ❌ Login failed | `login_success`, `login_failure` | Host, User, Source (remote logins only), Auth, Key (public key logins), PID, Time |
| 🔓 Session opened / 🔒 Session closed | `session_opened`, `session_closed` (sshd and other services) | Host, User, Actor (when known), Service, PID, Time |
| 🔓 Console login / 🔒 Console logout | `session_opened`, `session_closed` (`login`) | Host, User, Service, PID, Time |
| 🔑 Sudo to root (or Sudo used) / 🔒 Sudo ended | `session_opened`, `session_closed` (`sudo`) | Host, By (when known), Run as, PID, Time |
| 🔁 Switched to root (or User switched) / 🔒 User switch ended | `session_opened`, `session_closed` (`su`) | Host, From (when known), Switched to, PID, Time |
| 🚨 Brute force detected | `brute_force_detected` (remote) | Host, Source, User, Attempts, Time |
| 🚨 Brute force detected (local) | `brute_force_detected` (sudo/su) | Host, Actor, Target, Service, Attempts, Time |
| 🔥 Login after failed attempts | `login_after_failures` | Host, User, Source, Failures, Auth, PID, Time |
| 🚫 Sudo denied | `sudo_denied` | Host, By, Run as, Program, Reason, PID, Time |
| 🔐 Secret on the command line | `secret_on_command_line` | Host, By, Run as, Program, Rules, PID, Time |
| ⚠ Forged sudo log line | `sudo_log_forged` | Host, By, PID, Time |
| 🚨 Login from a banned IP | `login_from_banned_ip` | Host, User, Source, Ban, Auth, Key (public key logins), PID, Time |
| 🔔 PAMSignal test alert | `pamsignal --test-alert` | Host, Time |

A `sudo` or `su` session is not a login: someone already on the host is acting as another account, so its headline says that instead of "Session opened". "Sudo to root" and "Switched to root" are used when the target is `root`, "Sudo used" and "User switched" for any other account. **By** / **From** is the actor (see the `actor=` notes above) and **Run as** / **Switched to** is the session user. The closing alert of a plain `sudo <command>` arrives right after the command finishes; for `su -`, `sudo -i` or `sudo su` it marks the moment the root shell was left. Only the pretty style changes: the compact line, the event names and the webhook JSON stay the same for every service.

`Provider` and `Service name` rows are appended when those tags are configured. Teams gets the same rows in an Adaptive Card: bold headline and labels, monospace values (see [Microsoft Teams](#microsoft-teams)).

### How untrusted text is neutralised

User names and host names come from the journal, and a user name is chosen by whoever is trying to log in. Nothing derived from them is ever sent as ordinary message text, in either style:

- **Pretty:** every value is the content of a code span.
- **Compact:** the whole line is sent as one code span (`<code>…</code>` on Telegram, backticks elsewhere), so it also renders monospace, which is what its fixed-width layout was designed for.
- **Teams:** there are no code spans in Adaptive Card markdown, so every piece of text is a `TextRun` inside a `RichTextBlock`, which Teams never parses as markdown. The control-character and Unicode rows below apply; the backtick and `&` `<` `>` rows do not, since those characters are harmless there.

Inside a code span no platform parses markup, resolves mentions, or turns text into links. Before the text goes in:

| Input | Becomes | Why |
|---|---|---|
| A backtick | `'` | It is the only character that can close a code span |
| `&` `<` `>` | `&amp;` `&lt;` `&gt;` on Telegram, Slack | They are syntax there (HTML tags, `<!channel>`, `<url\|text>`) |
| Control characters, including CR / LF / TAB | `?` | A line break would start a forged row |
| Unicode line and paragraph separators (U+2028, U+2029), C1 controls | `?` | Same, for clients that treat them as line breaks |
| Bidirectional overrides and isolates (U+202A–202E, U+2066–2069), zero-width and other invisible format characters | `?` | They reorder or hide the visible text |
| Bytes that are not well-formed UTF-8 | `?` | The chat APIs reject the whole request otherwise, which would suppress the alert |

So a login attempt as `[reset-password](https://evil.example)`, `https://evil.example`, `@everyone`, `<!channel>` or `/start` arrives as that literal text and nothing more. Discord alerts additionally carry `"allowed_mentions":{"parse":[]}`. A message that would exceed 2000 bytes is sent in the compact form, and if that does not fit either the alert is dropped with a journal warning rather than cut in the middle of its markup.

The same UTF-8 check applies to the custom webhook's JSON: an invalid byte in a field becomes `?` so the body always parses.

### Telegram

Sent via the [Bot API `sendMessage`](https://core.telegram.org/bots/api#sendmessage) with `parse_mode` set to `HTML` in both styles: the compact line is wrapped in `<code>`, the pretty message uses `<b>` and `<code>`.

**Setup:**
1. Create a bot with [@BotFather](https://t.me/BotFather) and copy the token
2. Add the bot to your group/channel
3. Get the chat ID (send a message, then check `https://api.telegram.org/bot<token>/getUpdates`)
4. Set `telegram_bot_token` and `telegram_chat_id` in `pamsignal.conf`. The token must look like `<digits>:<at least 20 of A-Z a-z 0-9 _ ->`; the chat ID is a number (negative for groups) or `@channelusername`. Both are checked at config load.

### Slack

Sent as the `text` field via [incoming webhook](https://api.slack.com/messaging/webhooks): the compact line wrapped in backticks, or the pretty message in Slack mrkdwn.

**Setup:**
1. Go to [Slack App Directory](https://api.slack.com/apps) and create an app
2. Enable **Incoming Webhooks** and create a webhook for your channel
3. Set `slack_webhook_url` in `pamsignal.conf`

### Microsoft Teams

Sent as an [Adaptive Card](https://adaptivecards.io/) to a Teams **Workflows** webhook. Microsoft has retired the Office 365 connector webhooks (`https://<tenant>.webhook.office.com/...`), so a connector URL no longer delivers anything; create a Workflows webhook instead.

> **Not yet tested on a live Teams tenant.** The card format is covered by unit tests, but no alert has been delivered to a real Workflows webhook yet. If you run it, please report the result (works, or the error Teams returns) in an issue.

With `message_style = pretty` the card holds the pretty message (bold headline and labels, monospace values); otherwise it holds the compact line in a monospace font. The request body for a compact alert:

```json
{
  "type": "message",
  "attachments": [{
    "contentType": "application/vnd.microsoft.card.adaptive",
    "contentUrl": null,
    "content": {
      "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
      "type": "AdaptiveCard",
      "version": "1.2",
      "body": [
        {"type": "RichTextBlock", "inlines": [
          {"type": "TextRun", "text": "[WARN]   auth.login_failure user=bob src=192.0.2.1:22 ...", "fontType": "Monospace"}
        ]}
      ]
    }
  }]
}
```

**Setup:**
1. In Teams, open the **...** menu next to the channel and choose **Workflows**
2. Pick the **Send webhook alerts to a channel** template, name the workflow, and confirm the team and channel
3. Copy the webhook URL it shows and set it as `teams_webhook_url` in `pamsignal.conf`
4. Run `sudo -u pamsignal pamsignal --test-alert`

The card is posted by the account that created the workflow (shown as "<name> via Workflows"). Treat the URL as a secret: anyone who has it can post to the channel. It must be at most 511 characters.

### WhatsApp

Sent as a `text` message via the [Meta WhatsApp Cloud API](https://developers.facebook.com/docs/whatsapp/cloud-api) (`POST https://graph.facebook.com/v21.0/<phone_number_id>/messages`, with the token as a Bearer header).

**Setup:**
1. Create a [Meta Business app](https://developers.facebook.com/apps/) and add WhatsApp
2. Get your **Phone Number ID** and generate a **permanent access token**
3. Set `whatsapp_access_token`, `whatsapp_phone_number_id`, and `whatsapp_recipient` in `pamsignal.conf`. The phone number ID and the recipient must be digits only (international format without `+`).

> **Note:** WhatsApp Cloud API requires a verified Meta Business account for production use.

### Discord

Sent as the `content` field via [Discord webhook](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), with `allowed_mentions` set so no mention is ever resolved.

**Setup:**
1. In your Discord channel, go to **Settings > Integrations > Webhooks > New Webhook**
2. Set `discord_webhook_url` in `pamsignal.conf`

### Custom webhook (ECS JSON)

Sent as a `POST` request with `Content-Type: application/json`. Conforms to ECS so it can be ingested into Elastic Stack, Wazuh, or any pipeline that speaks ECS without field remapping.

> **Want to build your own receiver?** See the ready-to-deploy **[Node.js](../examples/nodejs-webhook/README.md)** and **[Python](../examples/python-webhook/README.md)** receivers. They show how to authenticate, parse the ECS JSON payload, and route PAMSignal events. Both also store every event in SQLite and serve it through the same read-only API, so a dashboard or script can build a per-user timeline of logins, `sudo` and `su` across all your servers.

**Login event:**

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f3b",
    "action": "login_failure",
    "category": ["authentication"],
    "kind": "event",
    "outcome": "failure",
    "severity": 5,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 39182},
  "process": {"pid": 12347, "user": {"id": "0"}},
  "pamsignal": {
    "event_type": "LOGIN_FAILED",
    "auth_method": "password"
  },
  "labels": {
    "provider": "aws",
    "service_name": "database"
  }
}
```

*(Note: The `labels` object is only included if you have defined `provider` or `service_name` in your `pamsignal.conf`)*

`event.id` identifies the event. If the same event is sent twice, for example when a restart reads an old journal entry again, both copies carry the same `event.id`, so a receiver that stores it under a unique constraint can ignore the repeat. The ID is unique within one host's journal; a receiver that collects from several hosts should make the constraint `(host.hostname, event.id)`, because servers cloned from an image that already held journal files continue the same journal sequence. The ID is built from the event's position in the journal and says nothing about the event itself ([architecture](architecture.md#structured-journal-fields)).

On a public key login (`pamsignal.auth_method` `publickey`), `pamsignal.ssh_key` names the key sshd accepted, so logins to a shared account such as `deploy` can be told apart by key:

```json
"pamsignal": {
  "event_type": "LOGIN_SUCCESS",
  "auth_method": "publickey",
  "ssh_key": {"type": "ED25519", "fingerprint": "SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk"}
}
```

**Session event** (no `source.*` because it's not a network event). `pamsignal.actor` is present only on `session_opened` when the actor is known (see [Chat text format](#chat-text-format)):

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f40",
    "action": "session_opened",
    "category": ["authentication", "session"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sudo"},
  "process": {"pid": 12345, "user": {"id": "0"}},
  "pamsignal": {"event_type": "SESSION_OPEN", "actor": "alice"}
}
```

**Brute-force detection, remote (sshd, or sudo/su with `rhost=` set)**: keyed by source IP, `event.kind=alert`, severity 8:

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f47-bf",
    "action": "brute_force_detected",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "unknown",
    "severity": 8,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "source": {"ip": "203.0.113.50"},
  "process": {"pid": 12347},
  "pamsignal": {
    "event_type": "BRUTE_FORCE_DETECTED",
    "attempts": 12,
    "window_sec": 300
  }
}
```

**Brute-force detection, local (sudo/su without remote endpoint)**: keyed by actor (`ruser=`), no `source.*`. `user.name` is the actor; `user.target.name` is the elevation target:

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f4c-bf",
    "action": "brute_force_detected",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "unknown",
    "severity": 8,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "alice", "target": {"name": "root"}},
  "service": {"name": "sudo"},
  "process": {"pid": 12348},
  "pamsignal": {
    "event_type": "BRUTE_FORCE_DETECTED",
    "attempts": 5,
    "window_sec": 300
  }
}
```

**sudo command** (`sudo_command`, here with `sudo_command_detail = redacted`): `user.name` is the account that typed `sudo`, `user.target.name` the account it ran as, `process.pid` and `process.user.id` the sudo process and its user. At the default `program` level `process.command_line`, `process.working_directory` and `pamsignal.sudo.env` are absent and only `process.executable` names the command. `pamsignal.secret_rules` lists the rules that matched, also at `program`:

```json
{
  "@timestamp": "2026-03-29T14:25:40+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f60",
    "action": "sudo_command",
    "category": ["process"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "alice", "target": {"name": "root"}},
  "service": {"name": "sudo"},
  "process": {
    "pid": 12375,
    "user": {"id": "1001"},
    "executable": "/usr/bin/mysql",
    "command_line": "/usr/bin/mysql -u root -p[REDACTED] shop",
    "working_directory": "/home/alice"
  },
  "pamsignal": {
    "event_type": "SUDO_COMMAND",
    "sudo": {"detail": "redacted", "tty": "pts/0"},
    "secret_rules": ["secret_option"]
  }
}
```

The same line also gives a `secret_on_command_line` event (`event.kind=alert`, severity 5, `event.id` ending in `-sec`) with the same fields. `sudo_denied` adds `pamsignal.reason` and has `event.outcome=failure`, severity 8. `sudo_log_forged` has only `user.name`, `process.pid`, `process.user.id` and `pamsignal.sudo.detail`. When a field was longer than PAMSignal keeps (1024 bytes of arguments, 256 of directory or variables) or the line was longer than 16 KB, `pamsignal.sudo.truncated` is `true`.

**Login after failures**: a remote login that succeeded right after a run of failures, `event.kind=alert`, `event.outcome=success`, severity 9. No `process.user.id`:

```json
{
  "@timestamp": "2026-03-29T14:24:10+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f52-laf",
    "action": "login_after_failures",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "success",
    "severity": 9,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 40112},
  "process": {"pid": 12360},
  "pamsignal": {
    "event_type": "LOGIN_AFTER_FAILURES",
    "auth_method": "password",
    "failures": 7,
    "window_sec": 300
  }
}
```

**Fail2Ban ban**: an IP that a jail with the [pamsignal action](./configuration.md#fail2ban) banned, `event.kind=event`, `event.outcome=unknown`, severity 3. Webhook only, never chat. `failures` and `bantime_sec` are left out when Fail2Ban did not report them; `bantime_sec` is `-1` for a permanent ban, and `restored` is `true` when Fail2Ban banned the IP again as it started. With `webhook_delivery = direct` at most 30 bans and unbans a minute are posted; the rest stay in the journal (see [Configuration → Fail2Ban](./configuration.md#fail2ban)). An unban (`ip_unbanned`, `IP_UNBANNED`) has the same shape with only `jail` in `pamsignal.fail2ban`:

```json
{
  "@timestamp": "2026-03-29T14:20:02+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f80",
    "action": "ip_banned",
    "category": ["network", "intrusion_detection"],
    "kind": "event",
    "outcome": "unknown",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "source": {"ip": "203.0.113.50"},
  "pamsignal": {
    "event_type": "IP_BANNED",
    "fail2ban": {"jail": "sshd", "failures": 5, "bantime_sec": 600, "restored": false}
  }
}
```

**Login from a banned IP**: a remote login that succeeded from an IP Fail2Ban still bans, or banned at most `banned_ip_window_sec` before, `event.kind=alert`, `event.outcome=success`, severity 9. `pamsignal.fail2ban.banned_at` is left out when PAMSignal saw only the end of the ban, and `ended_at` while the ban still holds. `pamsignal.ssh_key` is added for a public key login:

```json
{
  "@timestamp": "2026-03-29T14:27:30+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001fa4-ban",
    "action": "login_from_banned_ip",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "success",
    "severity": 9,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "deploy"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 40150},
  "process": {"pid": 12390},
  "pamsignal": {
    "event_type": "LOGIN_FROM_BANNED_IP",
    "auth_method": "password",
    "fail2ban": {
      "jail": "sshd",
      "banned_at": "2026-03-29T14:20:02+0000",
      "still_banned": true,
      "window_sec": 86400
    }
  }
}
```

**Test alert** (`pamsignal --test-alert` only; not a detection):

```json
{
  "@timestamp": "2026-03-29T14:30:00+0000",
  "event": {
    "action": "test_alert",
    "category": ["configuration"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {"event_type": "TEST_ALERT"}
}
```

**Heartbeat** (with `webhook_delivery = journal`, or with `webhook_heartbeat_post = 1`; not an authentication event):

```json
{
  "@timestamp": "2026-03-29T14:35:00+0000",
  "event": {
    "id": "5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21-hb-000000000000001a",
    "action": "heartbeat",
    "category": ["process"],
    "kind": "state",
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {
    "event_type": "HEARTBEAT",
    "version": "0.11.0",
    "stream": "5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21",
    "last_sequence": 42,
    "heartbeat_sec": 300
  }
}
```

Every payload gets the same `labels` object when `provider` or `service_name` is set.

**HTTP details:**

| Property | Value |
|----------|-------|
| Method | `POST` |
| Content-Type | `application/json` |
| Scheme | HTTPS only: `webhook_url` must start with `https://`, and curl runs with `--proto =https --proto-redir =https` |
| Timeout | 10 seconds (`--max-time 10`) |
| Retries | `webhook_delivery = direct`: up to 3 (`--retry 3 --retry-connrefused --retry-max-time 60`) after a timeout, a refused connection or HTTP 408, 429, 500, 502, 503 or 504, never after another status such as 401. No retry starts after 60 seconds, and the curl child is stopped after 80 seconds. Chat channels are retried the same way. When a 2xx answer is lost on the way back, the receiver gets the payload twice: dedupe on `event.id` |
| Response | `webhook_delivery = direct`: not checked. Delivery is fire-and-forget, so a non-2xx status is not logged. `pamsignal --test-alert` does check it (curl `-f`) and reports each channel as `ok` or `FAILED`. `webhook_delivery = journal`: the forwarder reads the status and retries; see [Reliable delivery](#reliable-delivery-journal-mode) |

**Authentication (optional):**

Set `webhook_auth_header` in `pamsignal.conf` to send an arbitrary HTTP header with each POST:

```ini
webhook_url = https://siem.example.com/ingest/pamsignal
webhook_auth_header = Authorization: Bearer s3cr3t-token-here
```

Common patterns:

| Receiver | Header |
|----------|--------|
| Bearer / OAuth | `Authorization: Bearer <token>` |
| Generic API key | `X-API-Key: <key>` |
| Splunk HEC | `Authorization: Splunk <token>` |
| Datadog Logs | `DD-API-KEY: <key>` |
| Wazuh API | `Authorization: Bearer <jwt>` |

The header value is passed to curl via a memfd-backed `-K` config file, so the secret never appears in `argv`, `/proc/<pid>/cmdline`, or any process listing. Only one header is supported. It must be in `Name: value` form and requires `webhook_url`; a value containing control characters (including `\r` and `\n`), `"`, or `\` is rejected at config load.

**Mutual TLS (optional, advanced):**

For environments that already run a PKI (internal CA, cert-manager, SPIFFE, service-mesh issuance), pamsignal can authenticate to the receiver with a client certificate. Stronger than shared-secret auth: the private key never travels over the wire, and credential rotation is delegated to the cert-management pipeline.

```ini
webhook_url = https://siem.internal.example.com/ingest
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
# Optional: only if the receiver's CA isn't in the system trust store
webhook_ca_bundle   = /etc/pamsignal/webhook-ca.pem
```

mTLS combines additively with `webhook_auth_header`. Operators with receivers like Wazuh API or corporate SIEM gateways often require both (mTLS for transport-layer service identity, Bearer for app-layer rate-limit / multi-tenancy).

**Operational requirements:**

- `webhook_client_cert` and `webhook_client_key` must be set together; setting one without the other is a config-load error.
- All three keys require `webhook_url`.
- `webhook_client_key` must not be group- or world-readable (any group or other read bit is a config-load error), and curl runs as the daemon user, so the key must be owned by that user: use `0600 pamsignal:pamsignal` (or `0400`). A `0640 root:pamsignal` key is rejected.
- All three paths are opened with `O_NOFOLLOW` (symlinks rejected) at config load and must exist as regular files owned by `root` or the daemon user.
- Path values containing `\r`, `\n`, `"`, or `\` are rejected at config load.
- Encrypted (passphrase-protected) keys are not supported. Use filesystem permissions, `systemd-creds`, or your cert manager's secret-injection model instead.
- The cert/key paths flow through the same memfd-backed curl config as the auth header, so they don't appear in `argv` either, which keeps the alert child's process listing minimal.

### Event types

| `event.action` (ECS) | `pamsignal.event_type` | When | Severity | `enable_notification_type` token |
|---|---|---|---|---|
| `session_opened` | `SESSION_OPEN` | A PAM session opens (sshd / sudo / su / login) | 3 (info) | `session_open` |
| `session_closed` | `SESSION_CLOSE` | A PAM session closes | 3 (info) | `session_close` |
| `login_success` | `LOGIN_SUCCESS` | Successful SSH auth (password, public key, or keyboard-interactive) | 4 (notice) | `login_success` |
| `login_failure` | `LOGIN_FAILED` | Failed SSH auth (password or keyboard-interactive), or a failed console `login` | 5 (warning) | `login_failed` |
| `login_failure` (sudo/su) | `LOGIN_FAILED` | Failed sudo/su attempt, **journal-only** (no per-event chat alert; tracked toward the brute-force threshold) | 5 (warning) | `login_failed` (suppression is independent and still applies) |
| `brute_force_detected` | `BRUTE_FORCE_DETECTED` | Failed attempts from one IP **or** from one local actor (sudo/su) exceeded the threshold within the window | 8 (alert) | `brute_force` |
| `login_after_failures` | `LOGIN_AFTER_FAILURES` | A login succeeds from an IP with at least `success_after_fail_threshold` recent failures: a likely guessed password | 9 (critical) | `login_after_failures` |
| `sudo_command` | `SUDO_COMMAND` | sudo ran a command. **Webhook only**, never chat; none with `sudo_command_detail = off` | 3 (info) | none (not a chat alert) |
| `sudo_denied` | `SUDO_DENIED` | sudo refused a command | 8 (alert) | `sudo_denied` |
| `secret_on_command_line` | `SECRET_ON_COMMAND_LINE` | A secret rule matched a sudo command line | 5 (warning) | `secret_on_command_line` |
| `sudo_log_forged` | `SUDO_LOG_FORGED` | A sudo log line cannot be trusted: a field appears twice | 8 (alert) | `sudo_log_forged` |
| `ip_banned` | `IP_BANNED` | Fail2Ban banned an IP (needs the [pamsignal action](./configuration.md#fail2ban)). **Webhook only**, never chat | 3 (info) | none (not a chat alert) |
| `ip_unbanned` | `IP_UNBANNED` | Fail2Ban lifted a ban. **Webhook only**, never chat | 3 (info) | none (not a chat alert) |
| `login_from_banned_ip` | `LOGIN_FROM_BANNED_IP` | A login succeeds from an IP Fail2Ban still bans, or banned at most `banned_ip_window_sec` before | 9 (critical) | `login_from_banned_ip` |

The last column is the token to list in `enable_notification_type` to receive that category as a chat alert. The default (`all`, or the key omitted) enables every category. The filter gates chat dispatch and, in the default `direct` delivery mode, the custom webhook; `journalctl -t pamsignal` records every event regardless. With `webhook_delivery = journal` the webhook receives every event in this table, including the sudo/su failures that never alert in chat. See [Configuration → Notification-type filter](./configuration.md#notification-type-filter) for the full reference.

`pamsignal --test-alert` sends one extra payload that is not a detection: `event.action` = `test_alert`, `event.category` = `["configuration"]`, `pamsignal.event_type` = `TEST_ALERT`, severity 3, with only `@timestamp`, `event.*`, `host.hostname` and any `labels` (see the example above). Receivers can ignore it or use it as a connectivity check.

With `webhook_heartbeat_post = 1` the daemon also posts a heartbeat right after it starts and then every `webhook_heartbeat_sec` seconds (see [Configuration → Heartbeat](./configuration.md#heartbeat)). It is off by default, so existing receivers see no new payloads. With `webhook_delivery = journal` the forwarder delivers every heartbeat instead, with its backlog added. A heartbeat has `event.kind` = `state` and `event.action` = `heartbeat`, and no `user`, `source`, `process`, `event.outcome` or `event.severity`. Store it apart from the event timeline. It answers two questions:
- **Is the host still reporting?** No heartbeat for more than two intervals means the daemon, the host or the network path is down; heartbeats without events mean a quiet host.
- **Did events go missing?** `pamsignal.last_sequence` is the last journal `EVENT_SEQUENCE` of this daemon start (`pamsignal.stream`). With `webhook_delivery = journal` every event carries its `event.sequence`, so compare the two (see [Reliable delivery](#reliable-delivery-journal-mode)). In `direct` mode the payloads carry no sequence; compare with the journal instead.

A heartbeat is never sent to chat channels, and `enable_notification_type` and `alert_cooldown_sec` do not apply to it.

### Reliable delivery (journal mode)

With `webhook_delivery = journal` the webhook is fed by the journal forwarder, `pamsignal-forward.service` (see [Configuration → Webhook delivery](./configuration.md#webhook-delivery)). It posts one entry at a time, waits for the answer and retries until the receiver accepts it, so a receiver that is down, restarting or overloaded loses nothing: it gets the backlog, in order, when it comes back. The payloads are the ones above, with these additions:

- **`event.sequence`**: the event's number in its stream, `1`, `2`, `3`, ... Heartbeats and `delivery_gap` have none.
- **`pamsignal.stream`**: the random ID of the daemon start that wrote the event. A new value means the daemon restarted, and its sequence starts again at `1`.
- **`pamsignal.forwarder`** (heartbeats only): `backlog`, the number of entries waiting behind this heartbeat (counted up to 10000), and `oldest_age_sec`, how long ago this heartbeat was written. A large age means the forwarder is catching up after an outage.

What a receiver should do:

1. **Dedupe on `(host.hostname, event.id)`.** Delivery is at least once: an entry is sent again when the forwarder stops between the receiver's answer and saving its position. Answer `2xx` for a duplicate too.
2. **Track sequences per `(host.hostname, pamsignal.stream)`.** Sequence 41 followed by 44 in one stream means two events are missing. A heartbeat's `pamsignal.last_sequence` above the highest sequence received means events are missing at the end of the stream.
3. **Watch heartbeats.** No heartbeat for more than two `pamsignal.heartbeat_sec` intervals: the daemon, the forwarder, the host or the network path is down.
4. **Answer with the status that says what happened.** `2xx` means stored. `400`, `413`, `415` or `422` means "this payload is wrong, never send it again": the forwarder logs a warning and moves on. Any other status, `401`, `403`, `404`, `429` and `5xx` included, makes the forwarder retry the same payload (1 s, doubling to 5 minutes, or after `Retry-After` seconds), and the entries behind it wait.

The [Python](../examples/python-webhook/README.md#duplicates-and-missing-events) and [Node.js](../examples/nodejs-webhook/README.md#duplicates-and-missing-events) example receivers do all four, and list each stream's missing numbers through their read-only API.

When the journal no longer holds the entry the forwarder stopped at (journald rotated or vacuumed it during a long outage, or a volatile journal was lost on reboot), the forwarder resumes at the oldest entry still available and first sends a `delivery_gap` event:

```json
{
  "@timestamp": "2026-03-29T15:02:11+0000",
  "event": {
    "id": "gap-0b4c2f1e9a8d4c7b6e5f4a3b2c1d0e9f-00000000000004d2",
    "action": "delivery_gap",
    "category": ["process"],
    "kind": "state",
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {
    "event_type": "DELIVERY_GAP",
    "reason": "cursor_vacuumed",
    "after": "2026-03-27T09:14:05+0000",
    "until": "2026-03-29T06:00:12+0000"
  }
}
```

`after` is when the last delivered entry was written and `until` is when the oldest entry still in the journal was written: events between the two may be lost. The sequence numbers show exactly which ones. `reason` is `cursor_vacuumed`, or `cursor_unreadable` when the saved position itself could not be read (then `after` is absent and the forwarder restarts at the current boot).

### Field reference (ECS webhook JSON)

| Path | Type | Present in | Description |
|---|---|---|---|
| `@timestamp` | string | All | ISO 8601 with timezone offset |
| `event.id` | string | All except test alert | Stable ID of the event; the same event sent twice has the same ID. Detections end in `-bf` (brute force), `-laf` (login after failures) or `-ban` (login from a banned IP), `secret_on_command_line` in `-sec`. Matches the `EVENT_ID` journal field |
| `event.sequence` | integer | Journal mode: all except heartbeat and `delivery_gap` | Number of the event in its stream (`pamsignal.stream`), from 1. Matches the `EVENT_SEQUENCE` journal field |
| `event.action` | string | All | One of the values in the table above, `test_alert`, `heartbeat`, or `delivery_gap` |
| `event.category` | array&lt;string&gt; | All | `"authentication"` first; sessions add `"session"`, brute-force and login-after-failures add `"intrusion_detection"`. The test alert has only `"configuration"`, the heartbeat and `delivery_gap` only `"process"`. sudo events: `["process"]` for `sudo_command` and `secret_on_command_line`, `["authentication","intrusion_detection"]` for `sudo_denied`, `["process","intrusion_detection"]` for `sudo_log_forged`. Fail2Ban: `["network","intrusion_detection"]` for `ip_banned` and `ip_unbanned`, `["authentication","intrusion_detection"]` for `login_from_banned_ip` |
| `event.kind` | string | All | `"event"` for observations, `sudo_command`, `ip_banned`, `ip_unbanned` and the test alert, `"alert"` for brute-force, login-after-failures, `login_from_banned_ip` and the other sudo events, `"state"` for the heartbeat and `delivery_gap` |
| `event.outcome` | string | All except heartbeat and `delivery_gap` | `"success"`, `"failure"`, or `"unknown"` (brute-force, `ip_banned`, `ip_unbanned`) |
| `event.severity` | integer | All except heartbeat and `delivery_gap` | 3=info, 4=notice, 5=warning, 8=alert, 9=critical |
| `event.module` | string | All | Always `"pamsignal"` |
| `event.dataset` | string | All | Always `"pamsignal.events"` |
| `host.hostname` | string | All | Server hostname |
| `user.name` | string | All except test alert, heartbeat, `delivery_gap`, `ip_banned` and `ip_unbanned` | Username from the PAM message; for local brute-force, the actor |
| `user.target.name` | string | Local brute-force, sudo events except `sudo_log_forged` | The account the actor tried to become, or the account sudo ran the command as |
| `service.name` | string | Login, session, local brute-force, login-after-failures, `login_from_banned_ip`, sudo events | PAM service: `sshd`, `sudo`, `su`, `login`, `other`; always `sudo` for sudo events |
| `source.ip` | string | Login, remote brute-force, login-after-failures, `ip_banned`, `ip_unbanned`, `login_from_banned_ip` | Remote IP (validated via `inet_pton`); empty string when the log line had none (e.g. a local `login` failure) |
| `source.port` | integer | Login, login-after-failures, `login_from_banned_ip` | Remote port (0 when unknown) |
| `process.pid` | integer | All except test alert, heartbeat, `delivery_gap`, `ip_banned` and `ip_unbanned` | Process ID: the live sshd session for `login_success`/`session_opened`, the (already reaped) auth child for failures and brute-force |
| `process.user.id` | string | Login, session, sudo events | UID of the PAM-handled process; for sudo events, the user who ran sudo |
| `process.executable` | string | sudo events except `sudo_log_forged` | The program sudo ran or refused, as sudo resolved it (`/usr/bin/apt`) |
| `process.command_line` | string | sudo events, `sudo_command_detail` `redacted` or `full` | The program and its arguments, with matched secrets replaced by `[REDACTED]` at `redacted` |
| `process.working_directory` | string | Same as `process.command_line` | sudo's `PWD=` |
| `pamsignal.event_type` | string | All | Uppercase event name (`SESSION_OPEN`, `LOGIN_FAILED`, `BRUTE_FORCE_DETECTED`, `LOGIN_AFTER_FAILURES`, `TEST_ALERT`, `HEARTBEAT`, `DELIVERY_GAP`, ...). Still sent in every payload |
| `pamsignal.actor` | string | Session opened (when known) | Account that logged in to the session `sudo`/`su` ran from, usually who ran it (see the chat text format above for the `su` caveat). `user.name` stays the session's user. Absent when it equals `user.name` (an SSH login), for a console login (`LOGIN`), or when pam_unix logs no name |
| `pamsignal.auth_method` | string | Login, login-after-failures, `login_from_banned_ip` | `password`, `publickey`, `keyboard-interactive`, or `unknown` |
| `pamsignal.ssh_key.type` | string | Login and `login_from_banned_ip`, public key, when sshd logged the key | Key type as sshd names it: `ED25519`, `RSA`, `ECDSA`, `ECDSA-SK`, `ED25519-SK`, or the same with `-CERT` for a certificate |
| `pamsignal.ssh_key.fingerprint` | string | Same as `pamsignal.ssh_key.type` | `SHA256:` and 43 base64 characters (`MD5:` and hex with `FingerprintHash md5`), as printed by `ssh-keygen -lf` |
| `pamsignal.attempts` | integer | Brute-force | Number of failed attempts that breached the threshold |
| `pamsignal.failures` | integer | Login-after-failures | Length of the run of failed attempts that preceded the successful login |
| `pamsignal.window_sec` | integer | Brute-force + Login-after-failures | Configured time window |
| `pamsignal.fail2ban.jail` | string | `ip_banned`, `ip_unbanned`, `login_from_banned_ip` | The Fail2Ban jail (letters, digits, `-`, `_`, `.`) |
| `pamsignal.fail2ban.failures` | integer | `ip_banned`, when reported | Failures Fail2Ban counted before the ban; 0 for a manual `fail2ban-client set <jail> banip` |
| `pamsignal.fail2ban.bantime_sec` | integer | `ip_banned`, when reported | Ban length in seconds, `-1` for a permanent ban |
| `pamsignal.fail2ban.restored` | boolean | `ip_banned` | `true` when Fail2Ban banned the IP again as it started |
| `pamsignal.fail2ban.banned_at` | string | `login_from_banned_ip`, when known | ISO 8601 time the ban began |
| `pamsignal.fail2ban.still_banned` | boolean | `login_from_banned_ip` | `true` when the ban still held at the login |
| `pamsignal.fail2ban.ended_at` | string | `login_from_banned_ip`, when the ban had ended | ISO 8601 time of the unban, or of the end of the ban's time |
| `pamsignal.fail2ban.window_sec` | integer | `login_from_banned_ip` | The `banned_ip_window_sec` in force |
| `pamsignal.version` | string | Heartbeat | Daemon version |
| `pamsignal.stream` | string | Heartbeat; journal mode: all except `delivery_gap` | Random ID of the daemon start that wrote the event; a new value means the daemon restarted |
| `pamsignal.last_sequence` | integer | Heartbeat | Last journal `EVENT_SEQUENCE` handed out in this stream, 0 before the first event |
| `pamsignal.heartbeat_sec` | integer | Heartbeat | Interval in force, so the receiver knows when to expect the next heartbeat |
| `pamsignal.forwarder.backlog` | integer | Heartbeat, journal mode | Entries waiting behind this heartbeat when it was sent, counted up to 10000 |
| `pamsignal.forwarder.oldest_age_sec` | integer | Heartbeat, journal mode | Seconds since this heartbeat was written; how far behind the forwarder is |
| `pamsignal.reason` | string | `delivery_gap`, `sudo_denied` | `delivery_gap`: `cursor_vacuumed` or `cursor_unreadable`. `sudo_denied`: `not_in_sudoers`, `command_not_allowed` or `not_allowed_on_host` |
| `pamsignal.sudo.detail` | string | sudo events | The `sudo_command_detail` level the event was written at (`off` is sent as `program`) |
| `pamsignal.sudo.tty` | string | sudo events, when sudo logged one | Terminal (`pts/0`); absent for sudo run without one (cron, `ssh host sudo ...`) |
| `pamsignal.sudo.env` | string | Same as `process.command_line`, when variables were given | Variables given on the sudo command line (`sudo VAR=value cmd`) |
| `pamsignal.sudo.truncated` | boolean | sudo events, when something was cut | `true` when a field was longer than PAMSignal keeps, or the line longer than 16 KB |
| `pamsignal.secret_rules` | array&lt;string&gt; | sudo events, when a rule matched | Names of the secret rules that matched (`secret_option`, `secret_variable`, `auth_header`, `url_credential`, `user_password`, `known_token`); never the value |
| `pamsignal.after` | string | `delivery_gap`, when known | ISO 8601 time of the last delivered entry |
| `pamsignal.until` | string | `delivery_gap`, when known | ISO 8601 time of the oldest entry still in the journal |
| `labels.provider` | string | All, when set | The `provider` config value |
| `labels.service_name` | string | All, when set | The `service_name` config value |

### SIEM compatibility

The ECS payload is drop-in for:

- **Elastic SIEM**: schema is native; no remapping
- **Wazuh**: the wazuh-indexer template ingests ECS-shaped events directly
- **Sumo Logic, Datadog, Graylog, Loki**: schema-flexible; index whatever JSON you send

It needs a one-time mapping (Vector / Logstash / Filebeat processor, or the SIEM's own pipeline) for:

- **Splunk**: install the [Add-on for Elastic Common Schema] which maps ECS to Splunk CIM, or POST to HEC and write a CIM-compliant Splunk macro
- **Microsoft Sentinel**: write a [KQL parse function](https://learn.microsoft.com/azure/sentinel/normalization-about-parsers) translating ECS to ASIM
- **AWS Security Hub**: translate to [ASFF] before forwarding

For legacy enterprise SIEMs that prefer CEF (ArcSight) or LEEF (IBM QRadar), use Vector or Logstash to remap the ECS fields. (A native CEF output mode is on the roadmap if there's demand.)

[Add-on for Elastic Common Schema]: https://splunkbase.splunk.com/app/4848
[ASFF]: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html

### Production architecture

Most production SIEMs don't accept webhooks directly. The conventional flow is:

```
pamsignal --HTTPS--> ingest layer (Vector / Fluent Bit / Logstash) --> SIEM
```

pamsignal only posts to `https://` URLs, so the ingest layer must terminate TLS with a certificate curl trusts (the system store, or `webhook_ca_bundle`). Example Vector config receiving from pamsignal and forwarding to Elastic:

```toml
[sources.pamsignal]
type = "http_server"
address = "0.0.0.0:8443"
encoding = "json"
tls.enabled = true
tls.crt_file = "/etc/vector/tls/server.crt"
tls.key_file = "/etc/vector/tls/server.key"

[sinks.elastic]
type = "elasticsearch"
inputs = ["pamsignal"]
endpoints = ["https://es.example.com:9200"]
api_version = "v8"
```

The same pattern works for any non-ECS SIEM: add a `transforms.remap` step between the source and sink to rename fields.

## How alert isolation works

See [Architecture: Alert isolation model](./architecture.md#alert-isolation-model) for the full explanation. In short:

1. Event is **always written to journal first** (core record persisted)
2. Parent `fork()`s a child process
3. Child `execv("/usr/bin/curl", ...)` sends the HTTPS request
4. Parent continues the event loop immediately and does not wait
5. If child crashes or network is down, the parent is unaffected
6. No HTTP library exists in the parent process

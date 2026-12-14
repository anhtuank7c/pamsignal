# Threat Model

> **English** · [Tiếng Việt](vi/threat-model.md)

This document describes what PAMSignal defends against, what it deliberately does not, and the design choices that produce that posture. It is the reference for evaluating future contributions: a change that strengthens an in-scope mitigation is welcome; a change that pulls work into the daemon from an out-of-scope area is not, even if it would be technically possible.

For private vulnerability reporting, see [`SECURITY.md`](../SECURITY.md). The two documents are complementary: `SECURITY.md` is operator-facing (how to report, what versions are supported); this document is contributor-facing (what the daemon's responsibilities are and what they aren't).

## Purpose

PAMSignal observes PAM authentication events on a single host via the systemd journal and, when configured patterns occur (logins, failed logins, brute-force thresholds, a success right after a run of failures), dispatches alerts over HTTPS to operator-chosen channels. The daemon's job is to be a **trustworthy detection signal** for the operator. Every defense in this document exists to preserve that property: the alert the operator receives accurately reflects what happened on the host.

## Observation scope

PAMSignal observes events that flow through the host's PAM stack and into systemd's journal. That is a *specific* signal source. It reads only the entries written by `sshd` / `sshd-session`, `sudo`, `su` and `login` (journal match on those `SYSLOG_IDENTIFIER`s plus the `ssh.service` / `sshd.service` units, then the `_EXE` check in [item 1](#1-log-injection-via-logger1-b)). That covers the everyday channels operators care about: ssh, sftp, scp, rsync over ssh, sudo, su and console login. Other PAM-using daemons are not read even when they authenticate through PAM. It does **not** observe every channel through which a connection can reach the host. Knowing the boundary explicitly is part of the threat model.

### Channels PAMSignal observes

| Channel | Underlying daemon | What gets logged |
|---|---|---|
| Interactive SSH | `sshd` / `sshd-session` | LOGIN_SUCCESS, LOGIN_FAILED, SESSION_OPEN, SESSION_CLOSE |
| SFTP | `sshd` (subsystem) | Same auth + session entries as SSH |
| SCP | `sshd` | Same |
| Rsync over SSH | `sshd` | Same |
| sudo / su | `sudo` / `su` (`pam_unix(sudo:...)` / `pam_unix(su:...)`) | LOGIN_FAILED (journal only, no per-event chat alert; brute-force tracker keyed by `ruser`, or by IP when `rhost` is an IP), SESSION_OPEN/CLOSE on success (SESSION_OPEN carries `actor` when the logged-in account differs from the target) |
| TTY / console login | `login` (`pam_unix(login:...)`) | LOGIN_FAILED, SESSION_OPEN/CLOSE (failures without an IP `rhost` are not counted by the brute-force tracker) |

On top of these per-entry events, PAMSignal writes its own detections: BRUTE_FORCE_DETECTED and LOGIN_AFTER_FAILURES (see items [2](#2-brute-force-tracker-bypass-a-b) and [11](#11-a-guessed-password-hidden-in-a-run-of-failures-a)).

### Channels PAMSignal does NOT observe

These authenticate via channels journald never sees PAM auth events for. They're a real blind spot in any PAM-based detection layer, and they're explicit non-goals (out-of-scope item NS3 covers compromised journald; this list extends that reasoning to *non*-journald signal sources):

| Channel | Auth mechanism | Operator's audit trail lives in |
|---|---|---|
| WireGuard / OpenVPN / IPsec VPN | cryptographic peer auth | Network-layer logs (kernel netlink events, `wg show` polling, OpenVPN's own log) |
| Tailscale SSH | Tailscale identity → mTLS | Tailscale admin console / `tailscale set --log` |
| AWS SSM Session Manager | IAM → SSM agent | CloudTrail |
| GCP Cloud IAP / OS Login | Google IAM | Cloud Audit Logs |
| Azure Bastion | Azure RBAC | Azure Activity Log |
| Teleport / Boundary / StrongDM | their own identity layer | The product's own audit log |
| `kubectl exec` into a container | Kubernetes RBAC | k8s API server audit log |
| IPMI / BMC / iDRAC / iLO | BMC firmware | Out-of-band management plane (separate, vendor-specific) |
| Serial console | physical access | None at OS level; physical security |
| NFS / SMB mounts | NFS/Kerberos / SMB | nfsd / smbd logs |
| `rclone` with HTTP/S3/GCS backend | API tokens | Cloud-provider access logs |
| Custom HTTP / REST / gRPC APIs | application-level | The application's own audit log |
| xrdp, vsftpd / proftpd, systemd-logind and other PAM-using daemons | PAM, but logged under the daemon's own identifier | That daemon's own journal entries (e.g. `journalctl -t xrdp-sesman`) |

### Operator implication

If PAMSignal is the *only* alerting layer on a host, an attacker who reaches the host via any of the bypass channels above produces **zero** PAMSignal events. The pragmatic answer is **layered detection**: pamsignal for the PAM-stack channels (where everyday brute-force traffic shows up), plus a separate monitor for each other access path the operator's environment exposes, all feeding into the same SIEM through pamsignal's ECS JSON webhook payload (or equivalent). The threat model's assets and adversaries below are scoped to the PAM-stack channels; an operator deploying pamsignal as a security signal should layer it accordingly.

## Assets

In priority order:

1. **The integrity and timeliness of alerts.** If an attacker can suppress, delay, spoof, or flood alerts, PAMSignal's value to the operator collapses. This is the single most important asset.
2. **Alert credentials.** Telegram bot tokens, Slack/Teams/Discord/custom-webhook URLs and bearer tokens, stored in `/etc/pamsignal/pamsignal.conf` with mode `0640 root:pamsignal`. Disclosure lets an attacker spoof alerts (impersonating PAMSignal to the operator) and exhaust per-channel rate limits.
3. **The `pamsignal` system user's privilege envelope.** Read-only journal access; no capabilities, no namespace creation, no kernel-module load, no SUID transitions, no writable executable memory. A compromise that escapes this envelope is a host compromise.
4. **The structured journal entries PAMSignal writes** (`SYSLOG_IDENTIFIER=pamsignal`). These feed downstream SIEM ingestion. Entries must reflect actual observed state, not attacker-controlled content.

The host's *own* journal, `/etc/passwd`, kernel state, and so on are explicitly **not** PAMSignal's assets to defend; they belong to journald, the kernel, and the operator's broader hardening posture.

## Adversaries

The threat model assumes the following adversary capabilities. A change is in-scope if it strengthens our defenses against the named adversaries; out-of-scope if it relies on assumptions outside this list.

### A. External remote attacker (no host access)

Capabilities: send arbitrary network traffic, observe responses, run automated scanners against the host's exposed services. Cannot run code on the host. The most common attacker class: SSH brute-force scanners, automated credential-stuffing.

What they can do that PAMSignal cares about:
- Generate authentic-looking sshd journal entries (real failed-password events) at high rate.
- Try to overwhelm the brute-force tracker (table eviction, cooldown bypass, time-window manipulation by sending events with crafted timing).
- DoS the alert path indirectly by generating enough alert-worthy events to exhaust the operator's chat channel rate limit.

### B. Local unprivileged user (shell on the host, non-root, not in `pamsignal` group)

Capabilities: any syscall a non-root user can make on a sandbox-free Linux host. Specifically: `logger(1)`, write to `/dev/log`, read `/proc/<any>/cmdline`, read journal entries that the `systemd-journal` group can read (often just their own user's), connect to local sockets they're allowed to.

What they can do that PAMSignal cares about:
- Inject fake auth-related lines via `logger(1)` (`logger -t sshd "Failed password for root from ..."`), hoping PAMSignal will treat them as real sshd events.
- Trigger their own real auth failures (`sudo` with wrong password) to generate alerts.
- Read `/proc/<pamsignal-pid>/cmdline` looking for credentials in startup args.
- Read `/proc/<pamsignal-pid>/environ` looking for environment-leaked credentials.

### C. Local user *in* the `pamsignal` group (deliberate operator choice)

Capabilities: B + read `/etc/pamsignal/pamsignal.conf` (mode `0640 root:pamsignal`). This is by design: the daemon needs read access too. An operator who adds a non-system user to the `pamsignal` group is making a deliberate trust decision and PAMSignal does not pretend to defend against that user.

### D. Compromised `pamsignal` daemon (e.g. parser RCE)

Capabilities: arbitrary code execution at the daemon's privilege envelope: `pamsignal` user, no caps, the systemd unit's `SystemCallFilter` allowlist, `MemoryDenyWriteExecute=yes`, `ProtectSystem=strict`. From here, full host compromise requires another local privilege escalation (a separate kernel CVE, a sudo misconfiguration, a writable-by-pamsignal binary somewhere in PATH).

What they can do that PAMSignal cares about:
- Read alert credentials from `/etc/pamsignal/pamsignal.conf`.
- Spoof outbound alerts to the configured channels.
- Suppress real alerts by returning early from the alert dispatch path.
- Attempt sandbox escape via residual syscalls left allowed by `SystemCallFilter`.

### E. Network attacker on the alert path

Capabilities: drop, delay, replay, or attempt to MITM the HTTPS request from the daemon to the configured alert provider.

What they can do that PAMSignal cares about:
- Drop the alert (operator never sees the event).
- MITM if TLS is broken/downgraded/unverified.
- Cannot decrypt or forge a TLS-protected request to a properly configured webhook.

## In-scope: attacks the daemon defends against

Each item names the attack, the adversary class from above, the mitigation, and the source location. A regression in any of these is a security defect and falls under [`SECURITY.md`](../SECURITY.md).

### 1. Log injection via `logger(1)` (B)

**Attack.** A local unprivileged user runs `logger -t sshd "Failed password for root from 1.2.3.4 port 22 ssh2"` to forge a journal entry that looks like a real sshd auth failure. Without filtering, PAMSignal would alert on it and the brute-force tracker would count it.

**Mitigation.** The `_EXE` allowlist, `ps_is_trusted_exe()` in `src/journal_watch.c`, applied to every parsed entry in `ps_process_entry()`. Every journal entry's recorded `_EXE` field (set by journald itself based on the actually-execve'd binary) must start with a system prefix (`/usr/`, `/bin/`, `/sbin/`, `/lib/`, `/lib64/`, `/opt/`) and have the basename `sshd`, `sshd-session` (OpenSSH 9.8+ moves per-connection auth into this binary), `sudo`, `su`, `login`, or `systemd-logind`. (`systemd-logind` is on the list, but the journal match never selects its entries, so it has no effect today.) Entries with no `_EXE` (synthetic injections from `/dev/log`) are dropped. `logger`'s `_EXE` is `/usr/bin/logger`, which is not on the allowlist, so the entry is silently dropped.

### 2. Brute-force tracker bypass (A, B)

**Attack.** Send carefully timed failed-auth events that increment the per-key counter without ever crossing the threshold; or generate enough distinct attacker keys to evict the legitimate target's entry from the table.

**Mitigation.**
- `fail_window_sec` (default 300s, range 1–86400) bounds the time window over which attempts are aggregated. `ps_track_failed_login()` in `src/journal_watch.c` resets the count once `event->timestamp_usec - first_attempt_usec > window_usec`, so an attacker cannot spread failures across an arbitrarily long window to stay under threshold.
- Eviction picks the **oldest by `last_attempt_usec`**, not by `first_attempt_usec`. An attacker who keeps refreshing `last_attempt_usec` with new failures cannot evict their own entry; they evict another, lower-priority entry.
- Per-key cooldown (`alert_cooldown_sec`, in `ps_track_failed_login()`) prevents alert flooding from a single key without losing the underlying counter.
- Keys: a source IP for remote failures (and for sudo/su failures whose `rhost` is an IP); the local `ruser` for pure-local sudo/su failures, so a local user guessing a sudo password is tracked too. The `pam_unix(sshd:auth)` copy of an sshd failure is not counted, so each SSH failure counts once.

### 3. Alert credentials exposure via process metadata (B, D)

**Attack.** Read `/proc/<pamsignal-pid>/cmdline` or `/proc/<pamsignal-curl-child-pid>/cmdline` to harvest Telegram bot tokens, webhook URLs, custom-webhook bearer tokens, or the on-disk paths of mTLS client cert / key files.

**Mitigation.** Every per-channel sender funnels through a `memfd_create()`-backed curl `-K` config file (`build_secrets_memfd()` in `src/notify.c`) that carries the URL, the optional auth header (`webhook_auth_header` since v0.4.0, or the WhatsApp bearer token), and the optional mTLS `cert =` / `key =` / `cacert =` paths (since v0.4.0). The memfd is pinned at `fd 9` via `dup2` (which clears `O_CLOEXEC` on the destination); every other inherited descriptor is closed in the child before `execv`. The curl child's argv has the same shape for every alert dispatch (`curl -s -S --retry 3 --retry-connrefused --retry-max-time 60 --max-time 10 --proto =https --proto-redir =https -H "Content-Type: application/json" -K /dev/fd/9 -d <body>`; `--test-alert` uses `-f -o /dev/null` instead of the retry options), regardless of which channel or which authentication mode is in use. Only `<body>` changes: it is the alert payload (user, source IP, host), which a local user can read from `/proc/*/cmdline` while curl runs, but it never contains a credential. A local unprivileged user reading `/proc/*/cmdline` cannot tell whether a token, a client cert, or both are configured, let alone harvest the values. The parent daemon's argv is `pamsignal --foreground` plus an optional `--config <path>`, with no credentials there either.

### 4. Alert dispatch hijack via `PATH` / `LD_PRELOAD` (D)

**Attack.** A compromised pamsignal daemon manipulates the environment of the curl child to redirect it through an attacker-controlled binary or library.

**Mitigation.** The curl child (`fire_curl()` in `src/notify.c`) does `clearenv()`, then `setenv("PATH", "/usr/bin:/bin", 1)`, then `execv("/usr/bin/curl", …)` with the absolute path so `PATH` is not consulted at all. `LD_PRELOAD` is dropped by `clearenv()`. The systemd unit also sets `Environment=PATH=/usr/bin:/bin` (`pamsignal.service.in`) for defense-in-depth when the daemon is launched outside the unit.

### 5. TLS downgrade / cleartext webhook (E)

**Attack.** A misconfigured `webhook_url = http://...` or a redirect to `http://` would expose alert contents and credentials to a passive network observer.

**Mitigation.** PAMSignal's URL validator rejects non-`https://` URLs at config-load time (`src/config.c`); curl's invocation passes `--proto =https --proto-redir =https` (`src/notify.c`) so even an attacker who manages to inject a `Location: http://...` redirect cannot make curl follow it.

### 6. Alert payload injection (A → D)

**Attack.** A username, hostname, or PAM-message field contains JSON-meaningful characters or control bytes, leading to malformed payloads or escape from JSON quoting.

**Mitigation.**
- `sanitize_string()` (`src/utils.c`) replaces all control characters (0x00–0x1F + 0x7F) with `?` on every extracted username, target username and actor, immediately after parsing.
- `is_valid_ip()` (`src/utils.c`) requires `inet_pton` to accept the source IP; failures clear the field.
- `json_escape()` (`src/notify.c`) RFC 8259 escapes `"`, `\`, all 0x00–0x1F bytes, plus the standard short escapes for `\b\f\n\r\t`, and replaces bytes that are not well-formed UTF-8 with `?` (a body with invalid UTF-8 would be rejected by the chat APIs, suppressing the alert). Even if `sanitize_string` ever regressed, JSON quoting holds.
- All extraction is bounded: usernames into 64-byte buffers with the `+` truncation marker (`extract_username()` in `src/utils.c`), hostnames bounded by `event.hostname[256]`, `sscanf` uses width specifiers everywhere.

### 7. Sandbox escape from a compromised daemon (D)

**Attack.** Parser-level RCE in the C code achieves arbitrary execution at the `pamsignal` user level, then attempts to escalate to root.

**Mitigation (depth, not perfect):**
- `User=pamsignal Group=pamsignal` (no privileges to start with).
- `CapabilityBoundingSet=` empty.
- `NoNewPrivileges=yes`: `setuid` SUID binaries become no-ops.
- `MemoryDenyWriteExecute=yes`: shellcode injection requires a separate kernel bug.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`.
- `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`.
- `SystemCallFilter=@system-service ~@privileged @resources`: bpf, mount, kexec, finit_module, etc. all denied. `SystemCallArchitectures=native` blocks the compat syscall ABI.
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6`, `ProtectClock=yes`, `ProtectHostname=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `RemoveIPC=yes`, `DevicePolicy=closed`, `UMask=0077`.
- `RLIMIT_NPROC` capped at 64 in `src/main.c` so a fork-bomb in the alert path cannot exhaust process slots.
- `prctl(PR_SET_NO_NEW_PRIVS, 1)` set early in `src/main.c` even outside the unit.

The systemd-analyze security score is the regression guard for these directives: the release-packaging workflow (`.github/workflows/release-packages.yml`) runs `systemd-analyze security --threshold=20` on the installed unit (0–100 internal scale; the current score is 13). All directives are in `pamsignal.service.in`.

### 8. Memory-safety bugs in the C parser (A → D)

**Attack.** Crafted journal-entry contents trigger a buffer overflow / use-after-free / integer overflow in `ps_parse_message` or downstream string handling.

**Mitigation.**
- Compiler hardening: `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=3`, `-fcf-protection=full` (Intel CET), `-fstack-clash-protection`, full RELRO, PIE, `-z noexecstack`, `-z separate-code` (`meson.build`).
- libFuzzer harness in `tests/fuzz_parse_message.c` covering the parser's primary entry point. Run with `CC=clang meson setup -Dfuzz=enabled build-fuzz && meson compile -C build-fuzz fuzz_parse_message && ./build-fuzz/fuzz_parse_message tests/fuzz/parse_message_corpus -max_total_time=60`.
- CMocka suites (`test_utils`, `test_config`, `test_journal_watch`, `test_notify`, `test_integration`), including parser edge cases (truncated usernames, control characters, IP-validation failures, multi-`user=` PAM messages, IPv6 literals, client-chosen usernames that imitate other log lines). CI builds and runs them under AddressSanitizer + UndefinedBehaviorSanitizer.
- clang-tidy with clang-analyzer (`.clang-tidy` sets `WarningsAsErrors` on the `clang-analyzer-security.*` checker family) is part of the pre-commit workflow in `CLAUDE.md`; it is not a CI job.

### 9. Alert-volume DoS from a single source IP (A)

**Attack.** A scanner runs forever against one IP, generating thousands of brute-force alerts that drown the operator's chat channel.

**Mitigation.** Per-key cooldown in `ps_track_failed_login()` (`src/journal_watch.c`). After a threshold-breach alert fires, the same IP (or local actor) cannot trigger another chat alert for `alert_cooldown_sec` seconds (default 60s; 0 disables the cooldown), but the underlying counter and journal entries continue. Login-after-failures alerts use the same per-key cooldown. This compresses sustained-attack alerts into one chat ping per cooldown period without losing observability.

The routine per-event alerts (`login_success`, `login_failed`, `session_open`, `session_close`) use their own per-key cooldown, keyed by event type, user and source IP (`event_cooled_down()` in `src/notify.c`). Repeats of the same login from the same place are collapsed; a different user, IP or event type alerts immediately, so one event cannot hide another. The table holds 128 keys and drops the least recently alerted when full, which can only let an alert through early. Before this, all routine alerts shared one timer, and an attacker's successful login right after an admin's was not alerted. BRUTE_FORCE_DETECTED and LOGIN_AFTER_FAILURES keep their own per-source cooldowns. `alert_cooldown_sec = 0` turns all cooldowns off.

### 10. Forged events through client-chosen usernames (A)

**Attack.** The username in an sshd line is chosen by the remote client before authentication and may contain spaces. A client names itself `Accepted password for root from 8.8.8.8 port 1 ssh2`, so sshd logs `Failed password for invalid user Accepted password for root from ...`; or it names itself `x from 203.0.113.9 port 1` to pin its failures on someone else's address.

**Mitigation.** `ps_parse_message()` (`src/utils.c`) matches every pattern anchored at the start of the message (`skip_prefix()`), never as a substring, so the embedded text cannot be read as a successful login. For failed and invalid-user lines it takes the **last** ` from ` on the line, which is the one sshd itself wrote. The username is cut to its first space-delimited token, so it cannot carry extra `key=value` fields into pamsignal's own journal line, the chat alert, or the fail2ban filter.

### 11. A guessed password hidden in a run of failures (A)

**Attack.** A brute-force run finally guesses a password. The success is one ordinary login among many failures, and the operator may have muted routine login pings or listed the attacker's network in `trusted_sources`.

**Mitigation.** `ps_check_login_after_failures()` (`src/journal_watch.c`) checks every remote LOGIN_SUCCESS. If the same IP produced at least `success_after_fail_threshold` failures (default 3; 0 disables) in an unbroken run whose last failure is within `fail_window_sec`, it writes a LOGIN_AFTER_FAILURES journal entry (priority `LOG_CRIT`, `EVENT_SEVERITY=9`) and sends a critical alert. The success clears the run, so one break-in gives one alert. Short of disabling the check, its chat alert is muted only by leaving `login_after_failures` out of `enable_notification_type`.

`trusted_sources` mutes only the routine per-event chat alerts. Failures and successes from trusted addresses still feed the brute-force and login-after-failures trackers, so a compromised machine inside a trusted network cannot attack silently.

## Out of scope: attacks PAMSignal does not defend against

These are deliberate non-goals. A change that tries to extend the daemon to defend against any of them will be rejected unless the entire threat model is being expanded.

### NS1. An attacker who is already root on the monitored host

Once an adversary has root, they can `systemctl stop pamsignal`, replace `/usr/bin/pamsignal` with a no-op, edit `/etc/pamsignal/pamsignal.conf` to point alerts at their own webhook, or `kill -STOP` the daemon to freeze it. No usermode daemon defends against root, and pamsignal does not pretend to.

### NS2. An attacker in the `pamsignal` group

This group is the deliberate read-access boundary for the configuration file. An operator who adds a non-system user to it is voluntarily extending trust to that user. PAMSignal does not defend against members of its own credential-bearing group.

### NS3. A compromised journald

PAMSignal trusts journald's `_EXE`, `_PID`, `_UID`, and `_HOSTNAME` fields. journald sets these from kernel-supplied process metadata at write time; PAMSignal cannot independently verify them. If journald itself is compromised (or, more realistically, if the kernel's `/proc/<pid>/exe` lookup is broken by a kernel CVE), the `_EXE` allowlist is moot.

### NS4. A compromised `libsystemd` or `curl`

PAMSignal links against `libsystemd` and exec's `/usr/bin/curl`. A trojan in either is a host-compromise problem the package manager and signed-package supply chain should catch upstream of PAMSignal.

### NS5. A compromised alert provider

By configuring `telegram_bot_token` / `slack_webhook_url` / etc., the operator extends trust to those services. If Telegram is compromised, the operator's alerts are visible to the attacker. The mitigation is operator choice: using the custom-webhook channel pointed at infrastructure the operator controls.

### NS6. Alert delivery durability under network failure

PAMSignal alerts are fire-and-forget: a curl child is fork+exec'd, the parent does not wait for it. curl retries a transient failure (a timeout, a refused connection, HTTP 408, 429, 500, 502, 503 or 504) up to 3 times within 60 seconds, and the child is killed after 80 seconds whatever happens, so a down receiver cannot keep children alive and fill the `RLIMIT_NPROC` cap. If the network is down or the alert provider is unreachable for longer, the alert is **lost**. This is a deliberate trade-off: durable delivery requires queueing, which requires on-disk state, which expands the attack surface (state-corruption attacks, disk-full DoS, etc.). Operators who need durable alert delivery should send to a custom webhook receiver they control, with their own queueing and retry logic.

Since the journal forwarder ([ADR-0001](adr/0001-reliable-webhook-delivery.md)) this applies to chat channels and to the custom webhook in the default `direct` mode only. With `webhook_delivery = journal` the custom webhook is retried until the receiver accepts each event, and both objections above are answered without a spool: the queue is the journal itself, which journald already bounds (`SystemMaxUse=`, `MaxRetentionSec=`), so the forwarder adds no storage to fill; and its only state is a cursor file of about 150 bytes, mode `0600`, holding a journal position and no event content. A corrupted or replaced cursor can only make the forwarder resend events or skip them, and the sequence numbers and `delivery_gap` events show either to the receiver. Durability is that of the journal: an outage longer than journald's retention, or a reboot with a volatile journal, still loses events, and the receiver is told.

### NS7. Multi-host correlation

Each PAMSignal instance is independent. There is no central aggregation, no shared brute-force table across hosts. An attacker hitting 50 hosts with 4 attempts each will not trigger any threshold, even if the cumulative pattern is obviously an attack. Operators who need cross-host correlation pipe the JSON-webhook output to a SIEM that does correlation properly.

### NS8. HMAC-signed alert payloads

Since v0.4.0 the custom-webhook channel can authenticate to its receiver via either a shared-secret HTTP header (`webhook_auth_header`, e.g. `Authorization: Bearer …`, an API key, or a Splunk/Datadog token) or mTLS (`webhook_client_cert` + `webhook_client_key`, optional `webhook_ca_bundle`), additively. Both are *transport-layer* authentication: the receiver knows the connection came from a holder of the secret / cert. **What pamsignal still does not do is HMAC-sign the *payload itself***: there's no body signature, no replay-protection nonce, no per-event MAC. A receiver that has accepted a request cannot prove the body wasn't replayed by a previously-authenticated client, and a leaked token is replayable until rotated. HMAC payload signing is deliberately out-of-scope: it would require linking libcrypto into the daemon (or hand-rolling SHA-256), and the threat model it defends against (third-party delivery through untrusted intermediaries, à la GitHub/Stripe webhook delivery) doesn't match pamsignal's deployment shape (operator → operator's own SIEM ingest layer over TLS). Operators with that adversary model should pre-share state via mTLS and let the receiver do payload-level deduplication on `(host.hostname, event.id)`: `event.id` is derived from the source journal entry, so a replayed or resent payload carries the same ID. The chat channels (Telegram, Slack, Teams, WhatsApp, Discord) authenticate using each provider's own token-in-URL or bearer scheme; pamsignal does not add a second auth layer on top.

### NS9. Defense against admin misconfiguration

If an operator sets `pamsignal.conf` to mode `0644` (world-readable) and stores credentials in it, PAMSignal will start without a warning (it refuses only a config that is group- or world-*writable* or owned by someone other than root or the daemon user), and the credentials are exposed. Improving defaults is welcome as a feature request; treating this as a security defect is not appropriate.

### NS10. Network-side DoS targeting the daemon's own resources

An attacker who can generate millions of legitimate journal events per second can saturate PAMSignal's CPU. The daemon does no rate-limiting of its own input; it processes whatever journald hands it. Per the systemd-analyze score, the daemon cannot fork-bomb the system (`RLIMIT_NPROC=64`) or exhaust memory beyond its bounded data structures (`max_tracked_ips`), but it can be slowed down. The standard answer for input-side DoS on a single host is firewalling, fail2ban-style auto-banning, or the journald-side rate limits (`RateLimitIntervalSec=`, `RateLimitBurst=`).

## Trust boundaries

A trust boundary is a place in the system where untrusted-or-attacker-influenced data crosses into a region where it is treated as well-formed. Each boundary has a designated validator; bugs in validators are the highest-priority class of defect.

| Boundary | Untrusted side | Validator | Source |
|---|---|---|---|
| Journal entry → parser | journald-recorded `MESSAGE` field | `ps_parse_message` (anchored patterns) + `_EXE` allowlist (`ps_is_trusted_exe`) | `src/utils.c`, `src/journal_watch.c` |
| Conf file → daemon config | file contents (root-controlled but on-disk) | `ps_config_load` + `open_config_secure` (`O_NOFOLLOW`, regular file, not group/world-writable, owned by root or the daemon user) | `src/config.c` |
| Event → JSON webhook payload | `event->username`, `event->actor`, `event->source_ip`, `event->hostname` | `sanitize_string` + `is_valid_ip` + `json_escape` | `src/utils.c`, `src/notify.c` |
| Daemon → curl child | webhook URL, bearer token, mTLS cert/key/CA paths, body | memfd-backed `-K` config (`build_secrets_memfd`: URL + optional `header =` + optional `cert/key/cacert =`), fixed argv, `--proto =https`, absolute-path `execv` (`spawn_curl`) | `src/notify.c` |
| Journal entry → forwarder | structured fields of entries attributed to `pamsignal.service` | trusted-field match (`_SYSTEMD_UNIT`, `_UID`), `ps_forward_parse_entry` (bounded copies, numeric ranges, event ID and stream ID character sets, `inet_pton` for IPs), then the same `json_escape` formatters | `src/forward.c`, `src/notify.c` |
| Cursor file → forwarder | `/var/lib/pamsignal/forward.cursor` | `ps_forward_cursor_load` (`O_NOFOLLOW`, regular file, size bound, printable ASCII) + `ps_cursor_parse`; an unreadable cursor restarts at the current boot and sends a `delivery_gap` | `src/forward.c`, `src/utils.c` |
| curl child → forwarder | response headers on a pipe | `ps_parse_http_headers` (16 KiB kept, the rest drained; status 100 to 599; `Retry-After` in seconds only, capped at 1 hour) | `src/notify.c` |
| Config → curl `-K` parser | string values from `pamsignal.conf` | `is_https_url` (URLs), `is_http_header` (auth header), `validate_tls_path` (cert/key/CA paths: reject `"`, `\`, control chars and symlinks; require a regular file owned by root or the daemon user; reject group- or world-readable keys) | `src/config.c` |

## Design limitations (deliberate trade-offs)

These are choices the project has made *for* simplicity and a smaller attack surface, with full awareness of the cost:

- **In-memory brute-force tracker**, wiped on restart (preserved across SIGHUP). Cost: a daemon restart resets per-IP counters, briefly opening the door for an attacker to retry. Mitigated by short `fail_window_sec` (default 300s, which matches typical restart times).
- **No PAM module loaded.** PAMSignal does not run inside the PAM stack; it observes its outputs. Cost: it cannot intervene to *block* an auth attempt, only to alert on it. Benefit: zero privileged code in the PAM authentication path.
- **No persistent state on disk.** The daemon writes nothing to `/var/lib/`. Cost: no historical brute-force memory across restarts, no offline-analysis state. Benefit: nothing to corrupt, nothing to disk-fill, nothing to leak. The opt-in journal forwarder keeps one cursor file in `/var/lib/pamsignal/` (see NS6); the daemon itself still writes nothing there.
- **Single-host scope.** No clustering, no shared state, no central server. Cost: aggregation is an out-of-band SIEM concern. Benefit: single-process daemon, no network listening port, no auth between instances.
- **Fire-and-forget alerts.** Discussed in NS6 above. The custom webhook can opt out with `webhook_delivery = journal`.
- **Bounded cooldown table.** Cost: with more than 128 distinct (event, user, IP) keys alerting inside one cooldown window, the oldest are forgotten and may alert again early. Benefit: fixed memory, and no alert is ever held back because of another one. The journal always has every event.

These are the lines where someone proposing a feature should stop and ask whether the feature is worth the cost, and the answer is usually "no, send the operator to the custom-webhook escape hatch."

## Operator guidance

A PAMSignal install is only as secure as its surrounding configuration. The threat model assumes the operator follows these:

1. **Do not add untrusted users to the `pamsignal` group.** Doing so extends configuration-file read access (and therefore alert-credentials access) to those users. The package's `postinst` does not add anyone; the only member by default is the daemon.
2. **Keep `/etc/pamsignal/pamsignal.conf` at `0640 root:pamsignal`.** The package sets this on first install. PAMSignal refuses to load a config that is group- or world-writable or owned by anyone other than root or the daemon user. It does not check read permissions, so a world-readable `0644` file loads without a warning (see NS9).
3. **For high-assurance deployments, send alerts to a custom webhook you control.** Third-party chat providers (Telegram, Slack, Teams, Discord, WhatsApp) see your alert metadata. A webhook on infrastructure you control gives you durable storage, multi-host aggregation, and full control over retention. Authenticate the receiver-bound connection using `webhook_auth_header` (Bearer / API key / Splunk HEC / Datadog), or, if your environment runs a PKI, `webhook_client_cert` + `webhook_client_key` for mTLS. The two combine additively. See [Configuration → Custom webhook authentication](./configuration.md#custom-webhook-authentication).
4. **Set `webhook_client_key` to mode `0600 pamsignal:pamsignal`.** PAMSignal refuses to start if the key is group- or world-readable (so `0640 root:pamsignal` is rejected), a symlink, or owned by anyone other than root or the daemon user. Cert and CA bundle don't have the read-permission constraint; they're public material.
5. **Rotate alert credentials periodically.** PAMSignal does not rotate credentials itself; rotation is operator responsibility. For shared-secret tokens (Telegram bot tokens, `webhook_auth_header`, etc.), update `pamsignal.conf` and `systemctl reload pamsignal`. For `webhook_client_cert` / `webhook_client_key`, replace the files in place: the cert manager (cert-manager / certbot / `systemd-creds`) handles atomic rotation; the next alert dispatch picks up the new files automatically. SIGHUP is not required for cert/key rotation since the paths in config don't change.
6. **Don't run PAMSignal as `root`.** It refuses anyway, but the underlying expectation is that the daemon stays at the package-created `pamsignal` user. Custom unit overrides that change `User=` invalidate the threat model.
7. **For defense-in-depth on the alert path, pair PAMSignal with a fail2ban (or equivalent) instance** that consumes the same journal entries to add firewall rules. PAMSignal observes; fail2ban acts. The two are complementary, not redundant; see `examples/fail2ban/` in this repo for a sample integration.

## Reporting issues

Vulnerabilities should be reported privately following the channel and timeline in [`SECURITY.md`](../SECURITY.md). The in-scope/out-of-scope split in `SECURITY.md` matches this document; this document provides the technical reasoning behind that split.

# ADR-0001: Reliable webhook delivery

> **English** · [Tiếng Việt](../vi/adr/0001-reliable-webhook-delivery.md)

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Maintainer

## Decision log

Accepted on 2026-12-11 with these points settled by the maintainer:

- The forwarder runs as a second unit, `pamsignal-forward.service`, from the same binary and config, shipped disabled.
- In journal mode the webhook receives every structured event; `enable_notification_type` and `alert_cooldown_sec` apply to chat channels only.
- The dependency on a persistent journal is accepted. `--check-config` warns when the journal is volatile; no separate spool is built.

Settled during implementation (2026-12-13):

- **Heartbeats take no sequence number.** A heartbeat carries `PAMSIGNAL_LAST_SEQUENCE`, the last `EVENT_SEQUENCE` handed out, instead of a number of its own. The sequence then counts events only, and a receiver can detect events lost at the end of a stream, which a gap check cannot see until the next event arrives. The first heartbeat is written right after startup, so a new stream is announced even on a quiet host. Its ID is `<stream>-hb-<count>`. `webhook_heartbeat_sec` is in place now. Until the forwarder exists, `webhook_heartbeat_post = 1` (off by default, so existing receivers see no new payloads) also posts each heartbeat to the webhook from the daemon, through the same fire-and-forget path as events, so a receiver can already tell a quiet host from a silent one. In journal mode the forwarder will deliver heartbeats from the journal instead.
- **A flush gives copies new cursors.** When journald flushes `/run/log/journal` into `/var/log/journal`, the copied entries keep their boot ID and timestamps but not their cursors. Measured on systemd 249, 252 and 257 the sequence number ID changes; on 255 the sequence numbers are renumbered. `EVENT_ID` is not affected, because the daemon derives it once, when it reads the entry. The daemon's reader recognises copies by boot ID and timestamps, never by cursor (a flush of more than 256 auth entries used to slip past it; fixed separately, see the CHANGELOG). The forwarder must start after `systemd-journal-flush.service` and must expect a saved cursor that no longer matches an entry; item 6 adds a lab case for it.
- **Default journal storage** (item 1, partly done). Debian 12 and 13 and Ubuntu 22.04 and 24.04: persistent, because the `systemd` package creates `/var/log/journal` on new installs. AlmaLinux 9 (so Rocky Linux 9 and RHEL 9): the package does not create it, so the journal is volatile unless the installer or the image does. Fedora 41 (systemd 256) and 42 (systemd 257), checked 2026-12-14: persistent, because the `systemd` package owns `/var/log/journal` and its `%post` scriptlet creates it on first install when `/var` is writable, with `Storage=auto` left at its default. Still to check: rpm-ostree editions of Fedora, and the cloud images of each distro.
- **Which answers skip an event.** Only `400`, `413`, `415` and `422` skip the entry, the statuses that say this payload is wrong. Every other status is retried, `401`, `403` and `404` included: they mean the token or URL is wrong, which the operator can fix, and skipping would throw away every event until then. This narrows point 3, which skipped any 4xx other than 408 and 429.
- **Status and `Retry-After` come from the response headers**, read with `curl -D -` from a pipe, not from `--write-out`: `%header{}` needs curl 7.84 and Ubuntu 22.04 ships 7.81. Only a `Retry-After` in seconds is honoured, capped at one hour; an HTTP date is ignored.
- **First start.** With no cursor saved, the forwarder sends the current boot's entries, so the daemon's first heartbeat after boot is not missed. The unit passes the boot ID in `PAMSIGNAL_BOOT_ID`, because `ProcSubset=pid` hides `/proc/sys/kernel/random/boot_id`. After `sd_journal_seek_monotonic_usec(boot, 0)` libsystemd still returns the entries of earlier boots that sit in other journal files, so the forwarder steps over entries of other boots to the first one of the current boot. The journal lab found this: without it, a first start on a host with older boots in the journal sent the daemon's whole history.
- **Resuming without the saved entry.** When no entry has the saved cursor any more (vacuumed, or copied by a flush under a new cursor), the forwarder walks from the oldest entry and skips what it already sent: same boot and not later in monotonic time, or another boot and not later in wall-clock time. A `delivery_gap` is sent only when even the oldest entry is newer than the saved one; a flush copy produces none. Measured on systemd 252 and 255: after a flush nothing is sent twice.
- **A journal made persistent while the forwarder runs** (settled 2026-12-14). libsystemd watches only the journal directories that existed when `sd_journal_open()` ran, and `journalctl --flush` deletes the `/run` files, so a forwarder started on a volatile journal delivered nothing more after the steps in [deployment](../deployment.md#persistent-journal) until it was restarted. Found by running the e2e on AlmaLinux 9, where the journal is volatile by default. While caught up, the forwarder now checks once a second whether `/var/log/journal` has appeared; if so it reopens the journal and resumes from the saved cursor, as a restart does. The e2e on AlmaLinux 9 (systemd 252, curl-minimal 7.76), Fedora 42 (systemd 257) and Ubuntu 24.04 passes every case, including this one.
- **Cursor writes** happen after a delivery at most once a second while entries keep coming, and always when the forwarder catches up or stops. A crash can resend at most that last second, which receivers dedupe.
- **Two senders never run at once.** A reload of the forwarder with a config that no longer says `webhook_delivery = journal` stops it (exit status 0, so `Restart=on-failure` leaves it stopped).
- **Heartbeat backlog** is counted up to 10000 entries, and `oldest_age_sec` is the age of the heartbeat being sent, which is the oldest entry not yet delivered.
- **Retries in `direct` mode** (item 8, settled 2026-12-14). Every fire-and-forget alert, chat channels included, runs curl with `--retry 3 --retry-connrefused --retry-max-time 60`: only what curl calls transient is retried (a timeout, a refused connection, HTTP 408, 429, 500, 502, 503, 504), never a 401 or 403, so a wrong token is not resent. `--test-alert` and the forwarder do not use it. 60 s instead of the 300 s first proposed keeps children short-lived. curl 7.88 (Debian 12) and 8.5 (Ubuntu 24.04) give up when a `Retry-After` would pass `--retry-max-time`, but curl 7.68 (Ubuntu 20.04) was measured sleeping for a `Retry-After: 3600`, so the child also gets `alarm(80)` before `execv`, which survives the exec: no alert child lives longer than 80 s whatever curl or the receiver does. A chat message can arrive twice when a 2xx answer is lost; webhook receivers dedupe on `event.id`.
- **Example receivers** (item 7, settled 2026-12-14). Both store each `(host.hostname, event.id)` once under a partial unique index and answer a duplicate `200` without touching sessions. Missing numbers are not stored: they are worked out from the stored rows when asked (a window function over each stream's sequences, plus the numbers a heartbeat announced beyond the highest), so a late copy closes its gap with no bookkeeping, and pruning old events causes no false gap because numbers below the lowest stored are not counted. Only the stream a host was heard from last can be `heartbeat_overdue`: more than two intervals since its last heartbeat arrived. `/api/streams` and `/api/gaps` are additions, so the read-only API stays version 1; the SQLite schema goes to version 2, and older files are upgraded in place.

## Context

PAMSignal sends alerts fire-and-forget. For each alert the daemon forks a `curl` child, does not wait for it, and moves on ([Alert isolation model](../architecture.md#alert-isolation-model)). This is a good fit for chat channels: a person reads the message, and a missed message only costs one notification, because the journal entry is always written first.

The custom webhook (`webhook_url`) has a different reader. It feeds programs: SIEM pipelines, ticketing, and receivers that keep a per-host timeline across many servers. For those readers, a lost event is worse than a late one. Today the webhook path has these gaps:

1. **Loss on any transient failure.** If the receiver is down, restarting, or unreachable for longer than curl's 10 second timeout, the event is gone. Nothing retries it.
2. **Loss is silent.** The receiver cannot tell "no logins happened" from "events were dropped" or "the host stopped reporting".
3. **No stable identity.** A webhook payload has no ID. If an event is ever sent twice (for example a replay after a restart, see issue #52), the receiver cannot recognise the duplicate.
4. **Filters meant for people also apply to programs.** `alert_cooldown_sec` and `enable_notification_type` drop webhook events the same way they drop chat messages, so a timeline built from the webhook has holes by design.

Constraints this decision must respect:

- The parent process does no network I/O, and every outbound request goes through the hardened fork+exec `curl` path (CLAUDE.md, [threat model](../threat-model.md)).
- Single binary, single config file, `libsystemd` as the only library.
- Users who do not opt in see no change in behavior, payload, or footprint.
- No new categories of data leave the host.
- Today the daemon keeps no state on disk ([design limitations](../threat-model.md#design-limitations-deliberate-trade-offs)). Any new state must be small, owner-only, and justified.

The threat model lists durable delivery as a deliberate non-goal ([NS6](../threat-model.md#ns6-alert-delivery-durability-under-network-failure)): a queue needs on-disk state, and on-disk state invites corruption attacks and disk-full DoS, so operators are told to build their own queue behind a webhook receiver. This ADR proposes to narrow NS6. Any design chosen here must therefore answer both of NS6's objections, not just add retries.

Scope: this ADR covers the custom webhook only. Chat channels stay fire-and-forget. A retried Telegram message is not worth the complexity, and chat APIs offer no way to dedupe.

## Decision

Add an opt-in **journal-backed delivery mode** for the webhook. The journal, which already holds every structured event before any alert is attempted, becomes the queue. A separate forwarder process reads PAMSignal's own entries from it, posts them, and records how far it got.

1. **Journal is the queue.** With `webhook_delivery = journal`, the daemon no longer posts to `webhook_url` directly. It keeps writing structured entries as it does today, plus a few new fields (below).
2. **Forwarder.** A new mode of the same binary, `pamsignal --forward`, runs as its own unit, `pamsignal-forward.service`. The unit ships disabled and has the same hardening as the main unit, plus `StateDirectory=pamsignal`. The forwarder:
   - reads only entries written by the daemon, matched on journald's trusted fields (`_SYSTEMD_UNIT=pamsignal.service` and `_UID` of the `pamsignal` user), not on `SYSLOG_IDENTIFIER`, which any local user can set;
   - rebuilds the ECS JSON from the structured fields (never from `MESSAGE`), with the same `json_escape` and size bounds the daemon uses now;
   - posts each event through the existing memfd-backed `curl` path, waiting for the result as `--test-alert` already does;
   - saves the journal cursor to `/var/lib/pamsignal/forward.cursor` only after a 2xx response (write to a temporary file, `fsync`, `rename`; mode 0600; `O_NOFOLLOW`).
3. **Retry policy.** On a network error, HTTP 408, 429 or 5xx, the cursor stays put and the forwarder retries with exponential backoff and jitter (1 s doubling to a 5 min cap). It honours `Retry-After` when the receiver sends one. Any other 4xx means the receiver rejected the payload: retrying would block the queue forever, so the forwarder logs a warning, counts the event as rejected, and moves on.
4. **Delivery guarantee: at least once.** A crash between a 2xx and the cursor write sends the event again. Receivers dedupe on `(host.hostname, event.id)`.
5. **Stable event ID.** Each structured entry gets `EVENT_ID`, sent as ECS `event.id`. It is built from the source PAM entry's journal sequence (`<seqnum_id>-<seqnum>`, parsed from its cursor), with a suffix for detections (for example `-bf` for brute force). The same source entry always produces the same ID, so a replayed entry dedupes too. The ID carries no personal data. It is unique per host, not across hosts (a server cloned from an image that already held journal files continues the same journal sequence), so receivers dedupe on `(host.hostname, event.id)`.
6. **Sequence numbers.** Each daemon start picks a random stream ID (`sd_id128_randomize`), and every structured entry gets the next number in that stream: `PAMSIGNAL_STREAM` and `EVENT_SEQUENCE`, sent as `pamsignal.stream` and ECS `event.sequence`. A receiver that sees sequence 41 then 44 in one stream knows two events are missing. A new stream marks a daemon restart, which is useful to see on its own. No counter is persisted, so the daemon still writes nothing to disk.
7. **Heartbeat.** Every `webhook_heartbeat_sec` (default 300, 0 disables) the daemon writes a `heartbeat` entry (`event.kind: state`) carrying its version, stream ID and last sequence number. Heartbeats travel the same path as events: daemon, journal, forwarder, receiver. A heartbeat that arrives therefore proves the whole chain works, not only the forwarder. The forwarder adds its backlog when it sends one: the number of pending entries and the age of the oldest.
8. **Gaps the forwarder cannot fill.** If journald has rotated or vacuumed away the entry the cursor points to (outage longer than journal retention), the forwarder resumes at the oldest entry still available and sends a `delivery_gap` event. The receiver already sees the missing sequence range. This event says why.
9. **Filters.** In journal mode the webhook receives every structured event. `enable_notification_type` and `alert_cooldown_sec` still apply to chat channels. Filtering is the receiver's job, because a timeline with deliberate holes cannot show real ones.
10. **Wire format.** Still one JSON object per POST, with today's fields unchanged. `event.id`, `event.sequence`, `pamsignal.stream` and the `heartbeat` / `delivery_gap` actions are additions. A receiver that ignores unknown fields keeps working.

New config keys (both read by the daemon and by the forwarder from the same `pamsignal.conf`):

| Key | Values | Default |
|-----|--------|---------|
| `webhook_delivery` | `direct`, `journal` | `direct` |
| `webhook_heartbeat_sec` | `0` to `86400` | `300` |

`pamsignal --check-config` warns when `webhook_delivery = journal` and the journal is volatile (`/run/log/journal` only), because queued events would then be lost on reboot.

## Options Considered

### Option A: Keep fire-and-forget, add `curl --retry`

The child gets `--retry 5 --retry-all-errors --retry-max-time 300`.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low: a few `argv` entries |
| Durability | Survives blips of a few minutes. Lost on daemon restart, reboot, or a longer outage |
| Gap detection | None |
| Resource use | Children live up to 5 min. A burst during an outage can hit the `RLIMIT_NPROC` cap of 64, and then new alerts are dropped |
| Footprint change | None |

**Pros:** trivial; no new process, unit, or state.
**Cons:** solves only the shortest outages; loss stays silent; it pushes the fork cap into play exactly when the receiver is down.

### Option B: Dedicated spool directory

The daemon writes each webhook payload to `/var/lib/pamsignal/spool/` (temporary file plus rename), and a sender drains it.

| Dimension | Assessment |
|-----------|------------|
| Complexity | High: file format, quota, cleanup, corruption handling |
| Durability | Good, independent of journal settings |
| Gap detection | Possible, with the same sequence scheme |
| Resource use | Second copy of every event on disk; needs a size cap and a policy for a full spool |
| Footprint change | The main daemon writes to disk for every event; `ProtectSystem=strict` gains a writable path |

**Pros:** works even with a volatile journal.
**Cons:** duplicates what the journal already stores; adds disk writes and a quota policy to the security-critical process; more code in the parent.

### Option C: Journal as queue, separate forwarder (chosen)

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium: one new mode, one unit, a cursor file |
| Durability | As good as the journal: survives restarts and reboots with a persistent journal, and outages up to journal retention |
| Gap detection | Yes: sequence numbers, heartbeat, `delivery_gap` |
| Resource use | One `curl` at a time from the forwarder; backlog lives in the journal, which already has size limits |
| Footprint change | None unless enabled. When enabled: one more process and a cursor file of about 100 bytes, owned by the forwarder unit, not the daemon |

**Pros:** no second copy of the data; the main daemon gains only a few journal fields and a heartbeat; the forwarder can crash, hang, or be stopped without touching detection; journald handles retention and rotation.
**Cons:** depends on a persistent journal; adds a second unit, against the "no separate relay process" line in the [architecture](../architecture.md#design-decisions); reading the journal by cursor is the area where issue #52 showed edge cases.

### Option D: Document an existing shipper (Vector, Fluent Bit, `systemd-journal-upload`)

Leave PAMSignal as is. Point users to a log shipper with a journald source, checkpointing, and an HTTP sink.

| Dimension | Assessment |
|-----------|------------|
| Complexity | None in PAMSignal; moderate for the user |
| Durability | Good, these tools checkpoint and retry |
| Gap detection | Partial: they retry, but nothing marks a host that went silent |
| Resource use | A second agent per host, often larger than PAMSignal itself |
| Footprint change | New dependency chosen and maintained by the user |

**Pros:** no new code; teams that already run a shipper keep one pipeline.
**Cons:** too heavy for the small fleets PAMSignal targets; each user rebuilds the ECS mapping; `systemd-journal-upload` sends journal export format to `systemd-journal-remote`, not JSON to an arbitrary endpoint.

## Trade-off Analysis

The real choice is between B and C. Both are durable and both support gap detection. The difference is where the queue lives. B adds storage, quota, and cleanup code inside the process that must never fail. C reuses storage that already exists, has limits, and is already the source of truth for PAMSignal events. C keeps the main daemon almost unchanged, and puts everything that can block or fail (network, backoff, a growing backlog) in a process whose failure leaves detection untouched.

C's cost is the dependency on a persistent journal. Persistent storage is common on current distributions (action item 1 confirms which), `--check-config` warns when it is missing, and the heartbeat and sequence numbers make any resulting loss visible to the receiver instead of silent. A spool would protect against a volatile journal, but a host with a volatile journal loses its local authentication history on every reboot anyway. Fixing that is a journald setting, not PAMSignal's job.

C also bends the "no separate relay process" principle. The principle exists to avoid a second thing to install and configure. Here the forwarder is the same binary and reads the same config file, ships in the same package, and runs only for users who enable it. The isolation reasons the principle was written for get stronger, not weaker.

Option A is worth keeping as a separate, smaller change for `direct` mode, with a short `--retry-max-time` so children do not pile up. Option D stays documented for teams that already run a shipper. The new `EVENT_ID` and `EVENT_SEQUENCE` journal fields help them too.

## Security and Privacy

- **No new data categories.** Payloads keep today's fields. The new fields are identifiers and counters. Heartbeats carry version, hostname, stream ID, sequence number, and backlog size.
- **Forged entries.** Any local user can write `SYSLOG_IDENTIFIER=pamsignal`. The forwarder matches on `_SYSTEMD_UNIT` and `_UID`, which journald sets from kernel credentials, so only the `pamsignal` user (or root, which is outside the threat model) can inject events into the webhook stream.
- **Network boundary unchanged.** The daemon still does no network I/O. The forwarder makes requests only through the existing `curl` path: memfd secrets, cleared environment, `--proto =https`, fd hygiene, `RLIMIT_NPROC`.
- **NS6's objections.** *State corruption:* the only new state is a cursor file, mode 0600, in a `StateDirectory=` owned by the forwarder unit. It holds a journal position, no event content. A corrupt or tampered cursor can only make the forwarder resend or skip events, and sequence numbers expose either outcome to the receiver. *Disk-full DoS:* the queue adds no storage. The backlog is entries journald already keeps, under journald's own `SystemMaxUse=` / `MaxRetentionSec=` limits. The daemon itself still writes nothing to disk, so the "no persistent state" limitation stays true for the daemon and needs narrowing only for the forwarder.
- **Bounded resources.** One request in flight; capped backoff; backlog bounded by journal retention; payload size bounded by the existing buffers.
- **Revocation.** Removing `webhook_url` or stopping the unit stops all outbound traffic. Nothing is cached outside the journal.

## Consequences

**Easier:**
- Receivers can build a complete per-host timeline and tell when it is not complete (sequence gaps, silent hosts, `delivery_gap`).
- Receiver maintenance (deploys, restarts) no longer loses events.
- Replays like issue #52 become harmless to receivers that dedupe on `event.id`.

**Harder:**
- Two units to document, package, and test on every distro.
- Receivers need to dedupe, track sequences, and watch heartbeats to benefit. The example receivers must show how.
- More webhook traffic in journal mode, because filters no longer apply. A public SSH host can send thousands of `login_failure` events a day.

**To revisit:**
- Batching (NDJSON or a JSON array per POST) if per-event requests prove too slow during brute-force bursts. This needs a receiver-side opt-in.
- Whether `direct` mode should stay the default once journal mode has run in production.
- Payload signing (HMAC over the body), still out of scope per [NS8](../threat-model.md#ns8-hmac-signed-alert-payloads) because it needs a crypto library. `event.id` does replace NS8's suggested dedupe key `(host, @timestamp, event.action)` with an exact one.

## Action Items

1. [ ] (Partly done, see the decision log.) Verify the default journal storage mode on every supported distro (Debian 12, Ubuntu 22.04/24.04, Fedora, AlmaLinux/Rocky 9) and record it in [deployment](../deployment.md).
2. [x] Daemon: add `EVENT_ID`, `PAMSIGNAL_STREAM`, `EVENT_SEQUENCE` to every structured entry; add the fields the webhook JSON needs but the journal lacks today (`PAMSIGNAL_AUTH_METHOD`, `PROCESS_USER_ID`); write `heartbeat` entries.
3. [x] Daemon: `webhook_delivery` and `webhook_heartbeat_sec` config keys, SIGHUP-reloadable; skip the direct webhook post in journal mode; `--check-config` volatile-journal warning.
4. [x] Forwarder: `--forward` mode (trusted-field matching, JSON rebuild, cursor file, HTTP status classification from the response headers, backoff, `delivery_gap`, backlog in heartbeats).
5. [x] `pamsignal-forward.service.in` with the main unit's hardening plus `StateDirectory=pamsignal`; deb and rpm packaging, unit disabled by default.
6. [x] CMocka tests for cursor file I/O, entry parsing, status classification, backoff schedule and the forwarded JSON are in `tests/test_forward.c`. `tests/forward_e2e.sh` automates the manual e2e run (first done on Debian 12, systemd 252, and Ubuntu 24.04, systemd 255): a receiver answering 503 with `Retry-After`, a receiver down while the forwarder restarts, a 400 rejection, events written while the forwarder is stopped, a vacuumed cursor and an unreadable one, and a volatile journal made persistent while the forwarder runs. Every event must arrive once with no sequence hole. `pamsignal --diagnose-forward` rehearses a forwarder start read-only, and `tests/journal_lab/forward.sh` uses it to replay generated journals: an earlier boot on first start, cursors at the end and in the middle of a boot, a vacuumed cursor, entries copied under new cursors by a flush, an unreadable cursor. CI runs both on every pull request.
7. [x] Docs (EN and VI): [configuration](../configuration.md), [alerts](../alerts.md) (receiver contract: dedupe, sequences, heartbeats), [architecture](../architecture.md), [deployment](../deployment.md), [threat model](../threat-model.md) (NS6, NS8 dedupe key, design limitations), man pages. The example receivers dedupe and report missing events; see the decision log.
8. [x] Separate small change: bounded `curl --retry` for `direct` mode (Option A). See the decision log.

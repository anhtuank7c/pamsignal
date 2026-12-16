# Deployment

> **English** · [Tiếng Việt](vi/deployment.md)

## Install

The recommended path is the published `.deb` or `.rpm` from the project repo (the same one-liners in the [README quick start](../README.md#1-install)). The packages create the `pamsignal` system user, add it to the `systemd-journal` group, and set the config-file permissions to `root:pamsignal 0640`. The `.deb` also enables and starts the unit; on Fedora / RHEL the unit follows the distribution's preset policy, so run the commands in [Start the service](#start-the-service). When you install via `apt` or `dnf` you can skip straight to [Configure](#configure).

If you build from source, you do those steps yourself; see the "Source build" subsection below.

### Debian / Ubuntu (apt)

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://anhtuank7c.github.io/pamsignal/key.asc \
  | sudo gpg --dearmor -o /etc/apt/keyrings/pamsignal.gpg
echo "deb [signed-by=/etc/apt/keyrings/pamsignal.gpg] https://anhtuank7c.github.io/pamsignal stable main" \
  | sudo tee /etc/apt/sources.list.d/pamsignal.list
# Refresh only the PamSignal repo, so an unrelated broken repo can't block the install
sudo apt update -o Dir::Etc::sourcelist="sources.list.d/pamsignal.list" \
  -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
sudo apt install pamsignal
```

The scoped `apt update` refreshes only `pamsignal.list`. If an unrelated third-party repo on the box is broken (e.g. an expired `NO_PUBKEY`), a plain `apt update && apt install` would exit non-zero and never reach the install; the `-o Dir::Etc::*` flags sidestep that by reading only PamSignal's source. Drop the flags if you'd rather run a full `apt update`.

`/etc/apt/keyrings` is the standard location for system-administrator-installed APT signing keys (per `sources.list(5)`); the `install -d` line is idempotent and safe to re-run on systems where the directory already exists.

The package installs `/usr/bin/pamsignal`, `/usr/lib/systemd/system/pamsignal.service`, `/etc/pamsignal/pamsignal.conf`, `/usr/share/man/man8/pamsignal.8.gz`, and `/usr/share/man/man5/pamsignal.conf.5.gz`. The `pamsignal` user and `systemd-journal` group membership are created in `postinst`. Continue at [Configure](#configure).

### Ubuntu 20.04 (Focal)

There is no apt repository for Focal. Each release attaches a signed Focal build (`pamsignal_<version>-1_focal_amd64.deb` plus a detached `.asc`) to the [GitHub release](https://github.com/anhtuank7c/pamsignal/releases):

```bash
VERSION=0.11.0
curl -fLO "https://github.com/anhtuank7c/pamsignal/releases/download/v${VERSION}/pamsignal_${VERSION}-1_focal_amd64.deb"
sudo apt install "./pamsignal_${VERSION}-1_focal_amd64.deb"
```

See [Supported distributions](./distros.md) for the Focal caveats.

### Fedora / RHEL / AlmaLinux / Rocky (dnf)

```bash
# Fedora
sudo dnf config-manager addrepo \
  --from-repofile=https://anhtuank7c.github.io/pamsignal/rpm/fedora/pamsignal.repo

# RHEL 9 / AlmaLinux 9 / Rocky Linux 9
sudo dnf config-manager --add-repo \
  https://anhtuank7c.github.io/pamsignal/rpm/el9/pamsignal.repo

sudo dnf install pamsignal
```

Same layout as the deb (`/usr/bin`, `/usr/lib/systemd/system`, `/etc/pamsignal`, the `pamsignal(8)` and `pamsignal.conf(5)` man pages); `/etc/pamsignal` itself is `root:pamsignal 0750`. The `pamsignal` user and group are created by the spec's `%pre` block. Continue at [Configure](#configure).

### Source build (`meson install`)

```bash
# Build
meson setup build
meson compile -C build

# Install binary, service file, example config, and man pages
sudo meson install -C build
```

With the default `--prefix=/usr/local` you get:

- `/usr/local/bin/pamsignal`: the binary (modern systemd-era convention: admin-oriented daemons share `/usr/bin` with everything else, matching `journalctl`, `systemctl`, `podman`, `containerd`)
- `/usr/local/lib/systemd/system/pamsignal.service`: the systemd unit (vendor unit search path)
- `/usr/local/etc/pamsignal/pamsignal.conf`: the example config (from `pamsignal.conf.example`)
- `/usr/local/share/man/man8/pamsignal.8` and `/usr/local/share/man/man5/pamsignal.conf.5`: the man pages

For a system-wide install that mirrors the packaged layout (`/usr/bin`, `/usr/lib/systemd/system`, `/etc/pamsignal`), reconfigure with `meson setup build --prefix=/usr --sysconfdir=/etc`.

A source build does **not** create the `pamsignal` system user or lock down the config-file permissions. Do those steps yourself before starting the service:

```bash
sudo useradd -r -s /usr/sbin/nologin pamsignal
sudo usermod -aG systemd-journal pamsignal

# Locks down the example config so its credentials are readable by the
# daemon (group=pamsignal) but not world-readable. The deb/rpm postinst
# scripts do this for you on packaged installs.
sudo chown root:pamsignal /usr/local/etc/pamsignal/pamsignal.conf
sudo chmod 0640 /usr/local/etc/pamsignal/pamsignal.conf
```

## Configure

Edit the config file. The path depends on how you installed:

- Packaged install (deb/rpm) or source build with `--prefix=/usr --sysconfdir=/etc`: `/etc/pamsignal/pamsignal.conf`
- Source build with default `--prefix=/usr/local`: `/usr/local/etc/pamsignal/pamsignal.conf`

```bash
sudo editor /etc/pamsignal/pamsignal.conf
```

All values are optional; defaults are sane. To enable alerts, add your channel credentials (e.g. Telegram, Slack):

```ini
telegram_bot_token = <bot_token>
telegram_chat_id = <chat_id>
```

See [Configuration](./configuration.md) for all options.

Check the file and send a test message before you apply it. Both commands refuse to run as root; run them as the service user so the file-ownership checks match what the daemon sees:

```bash
sudo -u pamsignal pamsignal --check-config   # validate, list enabled channels, exit 0 if OK
sudo -u pamsignal pamsignal --test-alert     # send a test message to every configured channel
```

### Custom webhook authentication

If you point `webhook_url` at your own SIEM or receiver, configure authentication with `webhook_auth_header` (Bearer token, API key, etc.) or, for environments that already run a PKI, `webhook_client_cert` + `webhook_client_key` for mTLS:

```bash
# Place client cert + key under the daemon's config directory.
sudo install -d -o root -g pamsignal -m 0750 /etc/pamsignal
sudo install -o root -g pamsignal -m 0644 webhook-client.crt /etc/pamsignal/
sudo install -o pamsignal -g pamsignal -m 0600 webhook-client.key /etc/pamsignal/
```

The daemon rejects the config if `webhook_client_key` is group- or world-readable, so a `0640` key (the layout `pamsignal.conf` itself uses) is refused. The key must be owned by root or by the daemon user; since only the owner may read it, use `pamsignal:pamsignal 0600`. The certificate and CA bundle are not secret and may be `0644`. If your cert manager (cert-manager, certbot, `systemd-creds`) deploys keys elsewhere, point `webhook_client_key` at that path; pamsignal opens it with `O_NOFOLLOW` and validates ownership and mode at every config load. See [Configuration → Custom webhook authentication](./configuration.md#custom-webhook-authentication) for the full reference.

## Start the service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pamsignal
```

## Verify

```bash
# Check status
sudo systemctl status pamsignal

# Watch logs
journalctl -u pamsignal -f

# Watch only pamsignal events
journalctl -t pamsignal -f
```

## Reload config

After editing `/etc/pamsignal/pamsignal.conf`:

```bash
sudo systemctl reload pamsignal
```

This sends SIGHUP: no downtime, no restart. The daemon loads the file into a temporary copy and swaps it in only if it is valid; otherwise it logs `pamsignal: config reload failed, keeping current config` and keeps running with the old settings. A successful reload keeps the brute-force failure counters and cooldowns (the table is only trimmed if `max_tracked_ips` shrinks). Run `--check-config` first to see why a file is rejected.

## Reliable webhook delivery

By default the daemon posts to `webhook_url` fire-and-forget: curl retries for at most 60 seconds, so an event is lost when the receiver is unreachable for longer. With `webhook_delivery = journal` a second unit, `pamsignal-forward.service`, reads the daemon's events back from the journal and retries each one until the receiver accepts it ([Configuration → Webhook delivery](configuration.md#webhook-delivery)). The packages install that unit disabled. To turn it on:

```bash
# 1. In /etc/pamsignal/pamsignal.conf, next to webhook_url:
#      webhook_delivery = journal
sudo -u pamsignal pamsignal --check-config
sudo systemctl reload pamsignal
sudo systemctl enable --now pamsignal-forward

# Status and logs of the forwarder
sudo systemctl status pamsignal-forward
journalctl -u pamsignal-forward -f
```

The forwarder logs a warning for every failed attempt (`webhook delivery failed (HTTP 503), retrying event ... in 8 s`), one notice when the receiver is reachable again, and a warning for every payload the receiver refused. Its position in the journal is the cursor file `/var/lib/pamsignal/forward.cursor` (mode `0600`, owned by `pamsignal`). Deleting the file makes the next start send the current boot's events again; receivers that dedupe on `event.id` drop the copies.

To see what the next start would do, without sending anything, run the rehearsal as the service user:

```bash
sudo -u pamsignal pamsignal --diagnose-forward
```

It prints the saved cursor, where the forwarder would resume (`after_cursor`; `walk_from_oldest` when that entry is no longer in the journal; `current_boot` without a usable cursor), the `delivery_gap` it would send first, if any, and how many entries are waiting (`would_send`). It exits `0`, or `3` when a gap would be reported. It only reads the journal and the cursor file.

### Persistent journal

In this mode the journal is the queue, so it must survive a reboot: journald has to store it in `/var/log/journal`, not only in `/run/log/journal`. `--check-config` warns when `/var/log/journal/<machine-id>` does not exist.

| Distribution | Default journal storage |
|---|---|
| Debian 12, 13; Ubuntu 22.04, 24.04 | Persistent (the `systemd` package creates `/var/log/journal`) |
| AlmaLinux 9, Rocky Linux 9, RHEL 9 | Volatile, unless the image or installer created `/var/log/journal` |
| Fedora 41, 42 | Persistent (the `systemd` package creates `/var/log/journal` on first install). Not checked on rpm-ostree editions (CoreOS, Silverblue), where the package cannot write to `/var` |

To make a volatile journal persistent:

```bash
sudo mkdir -p /var/log/journal
sudo systemd-tmpfiles --create --prefix /var/log/journal
sudo journalctl --flush
```

The daemon and a running forwarder pick up the new directory by themselves; neither needs a restart.

How long an outage the queue can bridge depends on journald's retention (`SystemMaxUse=`, `MaxRetentionSec=`, see [Keep the journal size bounded](#keep-the-journal-size-bounded)). When the entry the forwarder stopped at has been rotated away, it resumes at the oldest entry left and sends a `delivery_gap` event first ([Alerts → Reliable delivery](alerts.md#reliable-delivery-journal-mode)).

## Stop

```bash
sudo systemctl stop pamsignal
```

## Upgrade

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install --only-upgrade pamsignal

# Fedora / RHEL / AlmaLinux / Rocky
sudo dnf upgrade pamsignal
```

Both packages restart the running service after the upgrade. Your edited `/etc/pamsignal/pamsignal.conf` is kept: if the packaged default changed too, `dpkg` asks before replacing your modified conffile, and `rpm` (`%config(noreplace)`) keeps yours and writes the new default next to it as `pamsignal.conf.rpmnew`. On Focal, download the new release's `.deb` and run `sudo apt install ./<file>.deb` again. For a source build, rebuild, run `sudo meson install -C build`, then `sudo systemctl daemon-reload && sudo systemctl restart pamsignal`.

## Uninstall

The right command depends on how you installed pamsignal. If you used the published `.deb` or `.rpm` (the path in the project README), the package manager unwinds everything for you. The manual recipe is only for installs done from source via `meson install`.

### Packaged install (Debian / Ubuntu, via `apt`)

`dpkg` distinguishes two stages of removal:

```bash
# Soft remove: stops the service, removes the binary / unit / man page,
# but KEEPS your /etc/pamsignal/pamsignal.conf so a later reinstall
# preserves your alert credentials and tuning.
sudo apt remove pamsignal

# Hard remove: stops the service AND wipes /etc/pamsignal/. Use this
# when you really want pamsignal off the host.
sudo apt purge pamsignal
```

The debhelper snippets in the package's maintainer scripts stop the unit on removal, run `daemon-reload`, and drop its enablement state on `purge`; on `purge`, `debian/pamsignal.postrm` also deletes `/etc/pamsignal/` including any files you added there. The `pamsignal` system user is **intentionally preserved** across both `remove` and `purge`. If any file on the system was created with that UID (a runtime artifact, an unexpected leftover) and the user were deleted, the file would orphan to a numeric UID the kernel could later reuse for a different user. Drop the user manually only after you have confirmed nothing on the system is owned by it:

```bash
sudo find / -user pamsignal 2>/dev/null
sudo userdel pamsignal     # only if the find above returned nothing
```

### Packaged install (Fedora / RHEL / AlmaLinux / Rocky, via `dnf`)

rpm has a single removal verb:

```bash
sudo dnf remove pamsignal
```

There is no equivalent of `apt purge`: `dnf remove` already deletes everything the package put on disk. One subtlety: if you edited `/etc/pamsignal/pamsignal.conf` since install, `rpm` saves your modified copy as `/etc/pamsignal/pamsignal.conf.rpmsave` rather than deleting it (the `%config(noreplace)` directive in `pamsignal.spec`). Remove the `.rpmsave` file by hand if you no longer need your old configuration.

The spec's `%preun` / `%postun` blocks handle systemd lifecycle. The `pamsignal` user is preserved on uninstall for the same reason explained above.

### Source build (`meson install`)

If you ran `sudo meson install -C build` instead of installing a package, no package-manager database tracks what was placed where, so you have to undo it explicitly:

```bash
sudo systemctl stop pamsignal
sudo systemctl disable pamsignal
sudo rm /usr/local/bin/pamsignal
sudo rm /usr/local/lib/systemd/system/pamsignal.service
sudo rm -f /usr/local/share/man/man8/pamsignal.8
sudo rm -f /usr/local/share/man/man5/pamsignal.conf.5
sudo rm -rf /usr/local/etc/pamsignal
# systemd's ConfigurationDirectory=pamsignal directive auto-creates
# /etc/pamsignal/ on first unit start regardless of --prefix; for a
# dev install with --prefix=/usr/local this directory is empty and
# unused but is left behind unless removed explicitly.
sudo rm -rf /etc/pamsignal
sudo userdel pamsignal
sudo systemctl daemon-reload
```

`/run/pamsignal/` does not need manual cleanup: `RuntimeDirectory=pamsignal` removes it automatically when the service stops.

If you reconfigured the build with `--prefix=/usr --sysconfdir=/etc` to mirror the packaged layout, replace `/usr/local/bin`, `/usr/local/lib/systemd/system`, `/usr/local/share/man/man8`, `/usr/local/share/man/man5`, and `/usr/local/etc/pamsignal` with their `/usr/...` and `/etc/...` counterparts.

## Old alerts after a restart

If a restart sends alerts for logins that happened long ago, if new logins are not alerted, or if the journal shows `pamsignal: skipped N journal entries recorded before startup` with a large `N` on every restart, the cause is usually in the layout of the journal on that host (which files, which boots, what the clocks did), not in the alert config. Up to 0.8.1 the daemon read the whole journal through one libsystemd handle, and on hosts that keep the boot ID across a restart (OpenVZ containers) that handle could replay old entries or skip new ones. The daemon now reads each active journal file on its own (see [Architecture](architecture.md#design-decisions)).

`--diagnose-journal` rehearses a startup without sending or logging anything, and prints which journal files the daemon would read and what its first read returns. With `--follow SECONDS` it then keeps reading for that long and counts the new entries, so you can log in from another terminal and see that the login is read:

```bash
sudo -u pamsignal pamsignal --diagnose-journal --follow 60 > pamsignal-journal.txt
tail -n 1 pamsignal-journal.txt
```

| Verdict | Meaning | Exit status |
|---------|---------|-------------|
| `CLEAN` | The first read returns nothing recorded before startup | `0` |
| `WALK` | The first read returns older entries; the startup check drops all of them | `3` |
| `REPLAY` | Entries recorded before startup pass the startup check and would be alerted again | `3` |

With `--follow`, the `follow.passed_gate` and `follow.events` lines count the new entries that were read and how many of them are auth events. A non-zero `files.not_read_limit` means the host has more user journals than the daemon reads at once (60, with slots kept for `system.journal`); su and sudo events in the rest are missed.

The report holds metadata only: journal file names (with the machine ID masked, also in a `--journal-dir` path), journal cursors (sequence IDs, boot IDs, timestamps; the content hash is left out), PIDs, identifier names from the daemon's own filter and parsed event types. It never prints message text, user names, addresses or host names, so it can be attached to a bug report as is. Two more commands complete the picture. The first lists every journal file with its boot ID, sequence number ID and time range, with the machine ID masked:

```bash
sudo journalctl --header \
  | grep -E '^(File path|Boot ID|Sequential number ID|State|Head sequential number|Tail sequential number|Head realtime timestamp|Tail realtime timestamp|Tail monotonic timestamp|Entry objects):' \
  | sed -E 's#/[0-9a-f]{32}/#/MACHINE-ID/#' > pamsignal-journal-files.txt
{ systemd-detect-virt; cat /proc/uptime; journalctl --list-boots | tail -n 5; } > pamsignal-host.txt 2>&1
```

Attach the three files to the issue. With them the layout can be rebuilt and replayed offline (see the [journal layout lab](development.md#journal-layout-lab)), so a fix is tested against your layout before you are asked to try it.

## Memory usage and journal size

PAMSignal itself is small: its private (anonymous) memory stays under 1 MiB, and most of its RSS is shared libraries. Two other things show up in the service's memory figures (`MemoryCurrent`, the `Memory:` line of `systemctl status pamsignal`):

- **Journal page cache.** The daemon reads the journal through sd-journal, which maps journal files into memory. The kernel charges a page-cache page to the cgroup that reads it first, so when journal files are not already cached, the pages PAMSignal touches are counted against `pamsignal.service` and appear in its RSS as file-backed pages (`RssFile` in `/proc/<pid>/status`). It is cache, not a leak: the kernel reclaims it under memory pressure. The daemon opens only the files journald is writing to, so archived journal files do not count. Up to 0.8.1 it opened every file, and the figure grew with the size of the journal on disk.
- **Alert delivery.** Each alert runs `curl` as a child of the service, so curl and the TLS libraries it loads count toward the service while it runs.

Measured with 0.8.1 on Debian 12 (systemd 252) with a cold page cache:

| Situation | `MemoryCurrent` |
|-----------|-----------------|
| After start, 91 MB of journals | 12.7 MiB |
| Same host after `journalctl --vacuum-size=8M` (24 MB left) | 1.3 MiB |
| Peak while delivering alerts over TLS (up to 20 at once) | 7 to 14 MiB |

A user with about 950 MB of journals saw 53 MiB, which fell to 0.5 MiB after vacuuming.

### Keep the journal size bounded

To cap the persistent journal, add a journald drop-in and vacuum what is already on disk:

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
sudo tee /etc/systemd/journald.conf.d/50-size.conf >/dev/null <<'EOF'
[Journal]
SystemMaxUse=200M
EOF
sudo systemctl restart systemd-journald
sudo journalctl --vacuum-size=200M
journalctl --disk-usage
```

`SystemMaxUse=` limits the persistent journal in `/var/log/journal`; `RuntimeMaxUse=` does the same for the volatile one in `/run/log/journal`. PAMSignal only reads entries written after it starts, so it needs no old history, but the journal is also your record of past logins: choose a size (or `MaxRetentionSec=`) that keeps enough history for an investigation, not the smallest one that lowers the memory figure.

### Memory limits

The shipped unit sets no `MemoryMax=`. If you add one, leave room for the journal page cache and the curl children, or an alert's curl can be killed by the OOM killer and the alert lost. Do not go below 64M, and allow more on hosts with a large journal:

```bash
sudo systemctl edit pamsignal
```

```ini
[Service]
MemoryMax=64M
```

## Security hardening

The shipped unit (`pamsignal.service.in`) sets these service and security directives. `systemd-analyze security pamsignal.service` reports the resulting exposure score; the release workflow fails if it rises above 2.0 (internal threshold 20).

| Directive | Effect |
|-----------|--------|
| `Type=notify`, `NotifyAccess=main` | The unit counts as started only after the daemon sends `READY=1`, once the journal watch is set up |
| `WatchdogSec=30s` | The main loop pings the watchdog; if it stalls for 30 seconds, systemd kills and restarts the daemon |
| `ExecStart=/usr/bin/pamsignal --foreground` | Runs in the foreground under systemd (path follows the install prefix) |
| `Restart=on-failure`, `RestartSec=5` | Restarts 5 seconds after a crash |
| `ExecReload=/bin/kill -HUP $MAINPID` | `systemctl reload` sends SIGHUP |
| `User=pamsignal`, `Group=pamsignal` | Runs as an unprivileged user |
| `SupplementaryGroups=systemd-journal` | Read access to the system journal |
| `Environment=PATH=/usr/bin:/bin` | Minimal `PATH` (curl is still executed by absolute path) |
| `RuntimeDirectory=pamsignal` | Creates `/run/pamsignal/` (PID file), removed on stop |
| `ConfigurationDirectory=pamsignal` | Creates `/etc/pamsignal/` |
| `NoNewPrivileges=yes` | Cannot gain new privileges |
| `ProtectSystem=strict` | Filesystem is read-only |
| `ProtectHome=yes` | Home directories hidden |
| `PrivateTmp=yes` | Private `/tmp` mount |
| `ProtectKernelTunables=yes` | `/proc/sys` and `/sys` read-only |
| `ProtectKernelModules=yes` | Cannot load kernel modules |
| `ProtectKernelLogs=yes` | Cannot read kernel log buffer |
| `ProtectControlGroups=yes` | cgroup hierarchy read-only |
| `MemoryDenyWriteExecute=yes` | No writable+executable memory (W^X) |
| `RestrictNamespaces=yes` | Cannot create namespaces |
| `RestrictRealtime=yes` | Cannot use realtime scheduling |
| `RestrictSUIDSGID=yes` | Cannot set SUID/SGID bits |
| `LockPersonality=yes` | Cannot change execution domain |
| `PrivateDevices=yes` | No access to physical devices |
| `DevicePolicy=closed` | Only the standard pseudo-devices (`null`, `zero`, `random`, ...) |
| `CapabilityBoundingSet=` | All capabilities dropped |
| `SystemCallFilter=@system-service` and `~@privileged @resources` | Only system-service syscalls, minus the privileged and resource-control sets |
| `SystemCallArchitectures=native` | Only the native syscall ABI (no 32-bit compat entry points) |
| `ProtectClock=yes` | Cannot change the system clock |
| `ProtectHostname=yes` | Cannot change the hostname |
| `ProtectProc=invisible`, `ProcSubset=pid` | Other users' processes and non-process `/proc` entries hidden |
| `RemoveIPC=yes` | SysV IPC objects of the service user removed on stop |
| `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` | Only local sockets, netlink, and IPv4/IPv6 (for the curl child) |
| `UMask=0077` | Files the daemon creates are owner-only |

`ProcSubset=pid` also hides `/proc/sys/kernel/random/boot_id`, which the daemon uses to ignore journal entries from earlier boots after a restart. The unit therefore passes the same value as `Environment=PAMSIGNAL_BOOT_ID=%b` (systemd expands `%b` to the current boot ID). If you run pamsignal from your own unit file with `ProcSubset=pid`, add that line too; without it the daemon logs a warning at startup and, on a large journal with several boots, can replay old logins as new alerts after a restart.

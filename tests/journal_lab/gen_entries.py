#!/usr/bin/env python3
"""Write journal export-format entries for one stretch of history.

    gen_entries.py BOOT_ID START_REALTIME_USEC START_MONOTONIC_USEC COUNT \
        [STEP_USEC] [TAG]

Pipe the output into systemd-journal-remote to get a real journal file with
the boot ID and both timestamps of every entry under your control:

    gen_entries.py ... | /lib/systemd/systemd-journal-remote -o out.journal -

Half of the entries match the daemon's filter (sshd logins and noise, one
sudo session line); the rest are cron lines, so matched and unmatched
entries interleave as they do on a real host. All names and addresses are
synthetic (TEST-NET ranges).
"""
import sys


def main() -> None:
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    boot = sys.argv[1]
    realtime, monotonic, count = (int(v) for v in sys.argv[2:5])
    step = int(sys.argv[5]) if len(sys.argv) > 5 else 1_000_000
    tag = sys.argv[6] if len(sys.argv) > 6 else "x"

    out = sys.stdout
    for i in range(count):
        kind = i % 10
        if kind == 0:
            ident, exe, unit = "sshd", "/usr/sbin/sshd", "ssh.service"
            msg = (
                f"Accepted password for user{tag} from 192.0.2.{i % 250 + 1} "
                f"port {40000 + i % 20000} ssh2"
            )
        elif kind in (1, 2, 3):
            ident, exe, unit = "sshd", "/usr/sbin/sshd", "ssh.service"
            msg = (
                "Connection closed by authenticating user root "
                f"198.51.100.{i % 250 + 1} port {50000 + i % 9000} [preauth]"
            )
        elif kind == 4:
            ident, exe, unit = "sudo", "/usr/bin/sudo", "session-1.scope"
            msg = (
                "pam_unix(sudo:session): session opened for user root(uid=0) "
                f"by user{tag}(uid=1000)"
            )
        else:
            ident, exe, unit = "cron", "/usr/sbin/cron", "cron.service"
            msg = f"(root) CMD (job {i})"
        out.write(
            f"__REALTIME_TIMESTAMP={realtime + i * step}\n"
            f"__MONOTONIC_TIMESTAMP={monotonic + i * step}\n"
            f"_BOOT_ID={boot}\n"
            "_MACHINE_ID=11111111111111111111111111111111\n"
            "_HOSTNAME=lab\n"
            "PRIORITY=6\n"
            f"SYSLOG_IDENTIFIER={ident}\n"
            f"_EXE={exe}\n"
            f"_SYSTEMD_UNIT={unit}\n"
            f"_PID={1000 + i}\n"
            "_UID=0\n"
            "_TRANSPORT=syslog\n"
            f"MESSAGE={msg}\n\n"
        )


if __name__ == "__main__":
    main()

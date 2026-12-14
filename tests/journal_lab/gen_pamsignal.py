#!/usr/bin/env python3
"""Write journal export-format entries as the daemon writes them.

    gen_pamsignal.py BOOT_ID START_REALTIME_USEC START_MONOTONIC_USEC COUNT \
        STEP_USEC UID STREAM FIRST_SEQUENCE

Like gen_entries.py, but the entries are the daemon's own structured ones,
which the forwarder reads back: COUNT login_failure events numbered from
FIRST_SEQUENCE, with a heartbeat after every ninth. Each is attributed to
pamsignal.service and UID (the forwarder keeps only its own uid). Next to
each one goes an entry the forwarder must ignore: the same fields from
another uid, under an event ID of its own ("forged-..."), so a broken uid
match shows up in the count. Pipe the output into systemd-journal-remote.

Event IDs are STREAM-<sequence> and STREAM-hb-<count> (16 hex digits), so
a test can tell which entries a run would send. All addresses are
synthetic (TEST-NET ranges).
"""
import sys


def main() -> None:
    if len(sys.argv) != 9:
        sys.exit(__doc__)
    boot = sys.argv[1]
    realtime, monotonic, count, step, uid = (int(v) for v in sys.argv[2:7])
    stream = sys.argv[7]
    seq = int(sys.argv[8])

    out = sys.stdout
    heartbeats = 0
    for i in range(count):
        rt = realtime + i * step
        mono = monotonic + i * step
        if i % 10 == 9:
            heartbeats += 1
            event_id = f"{stream}-hb-{heartbeats:016x}"
            fields = (
                "EVENT_ACTION=heartbeat\n"
                "EVENT_ID={id}\n"
                f"PAMSIGNAL_LAST_SEQUENCE={seq - 1}\n"
                "PAMSIGNAL_HEARTBEAT_SEC=300\n"
                "PAMSIGNAL_VERSION=lab\n"
                "MESSAGE=heartbeat\n"
            )
        else:
            event_id = f"{stream}-{seq:016x}"
            fields = (
                "EVENT_ACTION=login_failure\n"
                "EVENT_ID={id}\n"
                f"EVENT_SEQUENCE={seq}\n"
                "USER_NAME=root\n"
                "SERVICE_NAME=sshd\n"
                f"SOURCE_IP=192.0.2.{i % 250 + 1}\n"
                f"SOURCE_PORT={40000 + i % 20000}\n"
                f"PROCESS_PID={1000 + i}\n"
                "MESSAGE=login failure\n"
            )
            seq += 1
        common = (
            f"PAMSIGNAL_STREAM={stream}\n"
            f"PAMSIGNAL_TIMESTAMP_USEC={rt}\n"
            "HOST_HOSTNAME=lab\n"
            f"_BOOT_ID={boot}\n"
            "_MACHINE_ID=11111111111111111111111111111111\n"
            "_HOSTNAME=lab\n"
            "PRIORITY=6\n"
            "SYSLOG_IDENTIFIER=pamsignal\n"
            "_SYSTEMD_UNIT=pamsignal.service\n"
            "_TRANSPORT=journal\n"
        )
        for who, offset, eid in (
            (uid, 0, event_id),
            (uid + 1, 1, f"forged-{i:016x}"),
        ):
            out.write(
                f"__REALTIME_TIMESTAMP={rt + offset}\n"
                f"__MONOTONIC_TIMESTAMP={mono + offset}\n"
                f"_UID={who}\n" + common + fields.replace("{id}", eid) + "\n"
            )


if __name__ == "__main__":
    main()

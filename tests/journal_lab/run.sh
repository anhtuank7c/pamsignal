#!/bin/sh
# tests/journal_lab/run.sh: replay generated journal layouts through
# `pamsignal --diagnose-journal`.
#
# The daemon's startup depends on how libsystemd orders entries across
# journal files, and that depends on the layout of the journal on the host:
# how many files, which boots, which sequence number IDs, what the clocks
# did. A layout that misbehaves on a reporter's machine can be rebuilt here
# from metadata alone (boot IDs, sequence IDs and time ranges, all visible in
# `journalctl --header` and in a --diagnose-journal report), then replayed
# as often as needed with no access to that machine.
#
# Usage: tests/journal_lab/run.sh [--strict] [PAMSIGNAL_BINARY]
#
#   --strict   also fail when a layout marked "known" is not CLEAN. Use it
#              while working on a fix for that layout.
#
# Requires: python3, systemd-journal-remote. Run as a regular user
# (pamsignal refuses to run as root). Exit 77 = skipped.

set -eu

STRICT=0
if [ "${1:-}" = "--strict" ]; then
    STRICT=1
    shift
fi

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-"$HERE/../../build/pamsignal"}
GEN="$HERE/gen_entries.py"
CHAIN="$HERE/chain.py"

JR=""
for candidate in /lib/systemd/systemd-journal-remote \
    /usr/lib/systemd/systemd-journal-remote; do
    if [ -x "$candidate" ]; then
        JR=$candidate
        break
    fi
done

skip() {
    echo "journal_lab: skipped: $1"
    exit 77
}

[ -n "$JR" ] || skip "systemd-journal-remote not installed"
command -v python3 >/dev/null 2>&1 || skip "python3 not installed"
[ -x "$BIN" ] || skip "no pamsignal binary at $BIN"
[ "$(id -u)" -ne 0 ] || skip "run as a regular user, not root"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

OLD_BOOT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
BOOT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
SYSTEM_CHAIN=5555555555555555aaaaaaaaaaaaaaaa
DAY=86400000000
NOW=1796920000000000
UPTIME=$((20 * DAY))
FAILED=0

# write FILE: stdin (export format) -> journal file
write() {
    "$JR" -o "$1" - >/dev/null 2>&1
}

# entries BOOT START_REALTIME START_MONOTONIC COUNT SPAN TAG
entries() {
    python3 "$GEN" "$1" "$2" "$3" "$4" $(($5 / $4)) "$6"
}

# check NAME DIR EXPECT: EXPECT is "clean" (must be CLEAN) or "known" (a
# layout known to misbehave; reported, and fatal only with --strict).
check() {
    name=$1
    dir=$2
    expect=$3
    rc=0
    report=$("$BIN" --diagnose-journal --journal-dir "$dir" --boot-id "$BOOT" \
        --start-monotonic $((UPTIME + 60000000))) || rc=$?
    verdict=$(printf '%s\n' "$report" | sed -n 's/^verdict: \([A-Z]*\).*/\1/p')
    walked=$(printf '%s\n' "$report" | sed -n 's/^walk.entries: //p')
    replayed=$(printf '%s\n' "$report" |
        sed -n 's/^walk.passed_gate_would_alert_again: //p')
    status=ok
    if [ "$verdict" != "CLEAN" ]; then
        if [ "$expect" = "clean" ] || [ "$STRICT" -eq 1 ]; then
            status=FAIL
            FAILED=1
        else
            status=known
        fi
    fi
    printf '%-7s %-34s verdict=%-6s walked=%-6s would_alert_again=%s\n' \
        "$status" "$name" "${verdict:-none(rc=$rc)}" "${walked:-?}" \
        "${replayed:-?}"
}

# --- Layout: two real boots --------------------------------------------
# The earlier boot ran 49 days, the current one 20. One file per boot,
# separate sequence IDs.
D="$WORK/two-boots"
mkdir -p "$D"
entries $OLD_BOOT $((NOW - 70 * DAY)) 1000000 2000 $((49 * DAY)) a |
    write "$D/system@old.journal"
entries $BOOT $((NOW - UPTIME)) 1000000 2000 $UPTIME b | write "$D/system.journal"
check "two real boots" "$D" clean

# --- Layout: one chain across a real reboot, plus a user journal -------
D="$WORK/reboot-chain"
mkdir -p "$D"
entries $OLD_BOOT $((NOW - 60 * DAY)) 1000000 2000 $((40 * DAY)) a |
    write "$D/system@old.journal"
entries $BOOT $((NOW - UPTIME)) 1000000 3000 $UPTIME b | write "$D/system.journal"
python3 "$CHAIN" "$D/system@old.journal" $SYSTEM_CHAIN
python3 "$CHAIN" "$D/system.journal" $SYSTEM_CHAIN 2000
entries $OLD_BOOT $((NOW - 60 * DAY + 7)) 1000007 350 $((35 * DAY)) u |
    write "$D/user-1000.journal"
check "one chain across a real reboot" "$D" clean

# --- Layout: boot ID kept across a restart (issue #52) ------------------
# Same shape as the previous layout, but the restart did not change the
# boot ID while the monotonic clock started again from zero, as happens on
# platforms that restart a system without booting a kernel. The earlier
# run (40 days) is split over two archived files; the user journal was
# last written 35 days into it. libsystemd then orders by sequence number
# inside the system chain and by monotonic time against the user journal,
# and the two disagree, so the result depends on the order in which the
# directory lists the files. The three name sets below gave three different
# outcomes on ext4.
reused() {
    D="$WORK/$1"
    mkdir -p "$D"
    entries $BOOT $((NOW - 60 * DAY)) 1000000 2000 $((20 * DAY)) r2a |
        write "$D/$2"
    entries $BOOT $((NOW - 40 * DAY)) $((20 * DAY + 1000000)) 2000 \
        $((20 * DAY)) r2b | write "$D/$3"
    entries $BOOT $((NOW - UPTIME)) 1000000 6000 $UPTIME r3 |
        write "$D/system.journal"
    python3 "$CHAIN" "$D/$2" $SYSTEM_CHAIN
    python3 "$CHAIN" "$D/$3" $SYSTEM_CHAIN 2000
    python3 "$CHAIN" "$D/system.journal" $SYSTEM_CHAIN 4000
    entries $BOOT $((NOW - 60 * DAY + 7)) 1000007 350 $((35 * DAY)) u2 |
        write "$D/$4"
    check "boot ID kept across a restart ($1)" "$D" known
}
reused a system@a.journal system@b.journal user-1000.journal
reused b system@0001.journal system@0002.journal user-1001.journal
reused c system@m1.journal system@m2.journal user-1234.journal

if [ "$FAILED" -ne 0 ]; then
    echo "journal_lab: FAILED"
    exit 1
fi
echo "journal_lab: done"

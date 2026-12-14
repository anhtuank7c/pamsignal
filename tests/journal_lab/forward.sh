#!/bin/sh
# tests/journal_lab/forward.sh: replay forwarder starts through
# `pamsignal --diagnose-forward`.
#
# Where the forwarder resumes depends on the saved cursor and on what the
# journal still holds: an earlier boot, a vacuumed file, entries copied
# under new cursors by a flush from /run to /var. Each case builds that
# journal from generated entries (gen_pamsignal.py, the daemon's own
# structured fields), writes a cursor file, and checks the rehearsal: the
# verdict, the gap reason, how many entries would be sent and which one
# first. Nothing is sent and nothing depends on timing.
#
# Usage: tests/journal_lab/forward.sh [PAMSIGNAL_BINARY]
#
# Requires: python3, systemd-journal-remote, journalctl. Run as a regular
# user (pamsignal refuses to run as root). Exit 77 = skipped.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-"$HERE/../../build/pamsignal"}
GEN_PS="$HERE/gen_pamsignal.py"

JR=""
for candidate in /lib/systemd/systemd-journal-remote \
    /usr/lib/systemd/systemd-journal-remote; do
    if [ -x "$candidate" ]; then
        JR=$candidate
        break
    fi
done

skip() {
    echo "journal_lab/forward: skipped: $1"
    exit 77
}

[ -n "$JR" ] || skip "systemd-journal-remote not installed"
command -v python3 >/dev/null 2>&1 || skip "python3 not installed"
command -v journalctl >/dev/null 2>&1 || skip "journalctl not installed"
[ -x "$BIN" ] || skip "no pamsignal binary at $BIN"
[ "$(id -u)" -ne 0 ] || skip "run as a regular user, not root"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

OLD_BOOT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
BOOT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
DAY=86400000000
NOW=1796920000000000
UPTIME=$((20 * DAY))
FAILED=0

# write FILE: stdin (export format) -> journal file
write() {
    "$JR" -o "$1" - >/dev/null 2>&1
}

# --- Layout --------------------------------------------------------------
# The daemon's own entries (gen_pamsignal.py): 50 from the earlier boot
# (stream S1, sequences 1-45 plus 5 heartbeats) and 50 from the current one
# (stream S2, sequences 46-90 plus 5 heartbeats), each next to an entry
# from another uid that must be ignored. Every case checks the verdict,
# how many entries would be sent and which one goes first.
ME=$(id -u)
S1=c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1
S2=c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2
old_boot_entries() {
    python3 "$GEN_PS" $OLD_BOOT $((NOW - UPTIME - 2 * DAY)) 1000000 50 60000000 \
        "$ME" $S1 1
}
cur_boot_entries() {
    python3 "$GEN_PS" $BOOT $((NOW - UPTIME)) 1000000 50 60000000 \
        "$ME" $S2 46
}
FD="$WORK/fwd"
mkdir -p "$FD"
old_boot_entries | write "$FD/system@old.journal"
cur_boot_entries | write "$FD/system.journal"

# cursor_of DIR EVENT_ID: the journal cursor of that entry.
cursor_of() {
    journalctl --directory "$1" -o export "EVENT_ID=$2" "_UID=$ME" |
        sed -n 's/^__CURSOR=//p' | head -n 1
}

# state CURSOR: a fresh state directory holding CURSOR ("" for none).
state() {
    st=$(mktemp -d "$WORK/state.XXXXXX")
    [ -z "$1" ] || (umask 077 && printf '%s\n' "$1" >"$st/forward.cursor")
    echo "$st"
}

# fwd NAME DIR STATE_DIR EXPECT COUNT FIRST: EXPECT is "clean" or the gap
# reason; COUNT and FIRST are the entries that would be sent.
fwd() {
    rc=0
    report=$("$BIN" --diagnose-forward --journal-dir "$2" --state-dir "$3" \
        --boot-id "$BOOT") || rc=$?
    verdict=$(printf '%s\n' "$report" | sed -n 's/^verdict: \([A-Z]*\).*/\1/p')
    reason=$(printf '%s\n' "$report" | sed -n 's/^gap: \([a-z_]*\).*/\1/p')
    count=$(printf '%s\n' "$report" | sed -n 's/^would_send: \([0-9]*\).*/\1/p')
    first=$(printf '%s\n' "$report" | sed -n 's/^send.first: \([^ ]*\).*/\1/p')
    status=ok
    if [ "$4" = "clean" ]; then
        { [ "$verdict" = "CLEAN" ] && [ "$rc" -eq 0 ]; } || status=FAIL
    else
        { [ "$verdict" = "GAP" ] && [ "$reason" = "$4" ] &&
            [ "$rc" -eq 3 ]; } || status=FAIL
    fi
    [ "$count" = "$5" ] && [ "$first" = "$6" ] || status=FAIL
    [ "$status" = ok ] || FAILED=1
    printf '%-7s %-34s verdict=%-6s gap=%-17s would_send=%s/%s first=%s\n' \
        "$status" "$1" "${verdict:-none(rc=$rc)}" "${reason:-?}" \
        "${count:-?}" "$5" "${first:-none}"
}

# eid STREAM SEQUENCE: the event ID, STREAM-<16 hex digits>.
eid() { printf '%s-%016x' "$1" "$2"; }

# First start: no cursor, so the current boot only.
fwd "forward: first start" "$FD" "$(state "")" clean 50 "$(eid $S2 46)"

# First start before the daemon wrote anything in this boot: entries of
# the earlier boot are not sent.
E="$WORK/fwd-empty-boot"
mkdir -p "$E"
cp "$FD/system@old.journal" "$E/"
fwd "forward: first start, boot empty" "$E" "$(state "")" clean 0 ""

# The last entry of the earlier boot was delivered (a heartbeat).
C=$(cursor_of "$FD" "$S1-hb-0000000000000005")
fwd "forward: cursor at end of a boot" "$FD" "$(state "$C")" clean 50 \
    "$(eid $S2 46)"

# Halfway through the current boot (entry 24 is sequence 68).
C=$(cursor_of "$FD" "$(eid $S2 68)")
fwd "forward: cursor mid-boot" "$FD" "$(state "$C")" clean 25 "$(eid $S2 69)"

# The earlier boot was vacuumed after the forwarder delivered entry 24 of
# it (sequence 23): entries 25-49 are lost, and the gap is reported.
C=$(cursor_of "$FD" "$(eid $S1 23)")
V="$WORK/fwd-vacuumed"
mkdir -p "$V"
cp "$FD/system.journal" "$V/"
fwd "forward: cursor vacuumed" "$V" "$(state "$C")" cursor_vacuumed 50 \
    "$(eid $S2 46)"

# The same entries now sit in a file with another sequence number ID (a
# flush from /run to /var copies them under new cursors): the cursor no
# longer matches, nothing was lost, and nothing is sent twice.
F="$WORK/fwd-flushed"
mkdir -p "$F"
old_boot_entries | write "$F/system@old.journal"
cp "$FD/system.journal" "$F/"
fwd "forward: cursor entry copied" "$F" "$(state "$C")" clean 75 \
    "$(eid $S1 24)"

# A cursor file that does not hold a cursor.
fwd "forward: cursor unreadable" "$FD" "$(state "not a cursor")" \
    cursor_unreadable 50 "$(eid $S2 46)"

if [ "$FAILED" -ne 0 ]; then
    echo "journal_lab/forward: FAILED"
    exit 1
fi
echo "journal_lab/forward: done"

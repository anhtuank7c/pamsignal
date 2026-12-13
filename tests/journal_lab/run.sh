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

# check NAME DIR EXPECT [START_UPTIME]: EXPECT is "clean" (must be CLEAN),
# "safe" (old entries may be walked, but the startup gate must drop them
# all and the read position must not stall) or "known" (a layout known to
# stall; reported, and fatal only with --strict). REPLAY always fails. The daemon "starts" one minute
# after NOW, START_UPTIME (default UPTIME) into the current run.
check() {
    name=$1
    dir=$2
    expect=$3
    up=${4:-$UPTIME}
    rc=0
    report=$("$BIN" --diagnose-journal --journal-dir "$dir" --boot-id "$BOOT" \
        --start-monotonic $((up + 60000000)) \
        --start-realtime $((NOW + 60000000))) || rc=$?
    verdict=$(printf '%s\n' "$report" | sed -n 's/^verdict: \([A-Z]*\).*/\1/p')
    walked=$(printf '%s\n' "$report" | sed -n 's/^walk.entries: //p')
    replayed=$(printf '%s\n' "$report" |
        sed -n 's/^walk.passed_gate_would_alert_again: //p')
    status=ok
    if [ "$expect" = "safe" ] && [ -n "$verdict" ] &&
        [ "$verdict" != "REPLAY" ] && [ "$verdict" != "STALL" ]; then
        :
    elif [ "$verdict" != "CLEAN" ]; then
        if [ "$expect" = "clean" ] || [ "$verdict" = "REPLAY" ] ||
            [ "$STRICT" -eq 1 ]; then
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

# live NAME DIR USER_JOURNAL [START_UPTIME]: start the reader on DIR as
# check does, then write new entries the way journald does while it runs:
# append to system.journal and to USER_JOURNAL ("-" for none), start a new
# user journal, copy entries into a second file, append once more and
# rotate system.journal right after. Every auth entry written (10 per
# batch) must be read exactly once.
live() {
    name=$1
    dir=$2
    user=$3
    up=${4:-$UPTIME}
    out="$WORK/live.out"
    "$BIN" --diagnose-journal --journal-dir "$dir" --boot-id "$BOOT" \
        --start-monotonic $((up + 60000000)) \
        --start-realtime $((NOW + 60000000)) --follow 4 >"$out" 2>&1 &
    pid=$!
    sleep 1
    want=0
    batch system.journal 120 la
    [ "$user" = "-" ] || batch "$user" 140 lb
    batch user-2000.journal 160 lc
    # The same entries in a second file, as journald's flush from /run to
    # /var leaves them: read once.
    batch user-3000.journal 170 lf
    entries $BOOT $((NOW + 170000000)) $((up + 170000000)) 20 20000000 lf |
        write "$dir/system.journal"
    batch system.journal 180 ld
    mv "$dir/system.journal" "$dir/system@rotated.journal"
    batch system.journal 200 le
    wait "$pid" || true
    got=$(sed -n 's/^follow.passed_gate: //p' "$out")
    verdict=$(sed -n 's/^verdict: \([A-Z]*\).*/\1/p' "$out")
    status=ok
    if [ "$got" != "$want" ] || [ "$verdict" != "CLEAN" ]; then
        status=FAIL
        FAILED=1
    fi
    printf '%-7s %-34s verdict=%-6s new_entries_read=%s/%s\n' "$status" \
        "$name" "${verdict:-none}" "${got:-?}" "$want"
}

# batch FILE OFFSET_S TAG: 20 entries (10 auth) OFFSET_S seconds after NOW,
# in the current run, appended to FILE in $dir.
batch() {
    entries $BOOT $((NOW + $2 * 1000000)) $((up + $2 * 1000000)) 20 \
        20000000 "$3" | write "$dir/$1"
    want=$((want + 10))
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
live "two real boots, live" "$D" -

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
live "one chain across a reboot, live" "$D" user-1000.journal

# --- Layout: boot ID kept across a restart (issue #52) ------------------
# Same shape as the previous layout, but the restart did not change the
# boot ID while the monotonic clock started again from zero, as happens on
# platforms that restart a system without booting a kernel. The earlier
# run (40 days) is split over two archived files; the user journal was
# last written 35 days into it. libsystemd then orders by sequence number
# inside the system chain and by monotonic time against the user journal,
# and the two disagree, so the result depends on the order in which the
# directory lists the files. The three name sets below gave three different
# outcomes on ext4. Before the startup gate compared run starts, every name
# set replayed or walked; the gate must now drop all of it.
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
    check "boot ID kept across a restart ($1)" "$D" clean
    live "boot ID kept, live ($1)" "$D" "$4"
}
reused a system@a.journal system@b.journal user-1000.journal
reused b system@0001.journal system@0002.journal user-1001.journal
reused c system@m1.journal system@m2.journal user-1234.journal

# --- Layout: OpenVZ host from issue #52 (third report) ------------------
# Rebuilt from the reporter's `journalctl --header` and --diagnose-journal
# output: one boot ID for two months and four runs (17, 9 and 4 days, then
# the current one, 12 days up). The system chain keeps one sequence ID
# across every run. A user journal keeps another sequence ID across the
# first three runs, and a new one starts in the current run. On the
# reporter's host the read position landed in that older user chain and
# 20874 entries passed the boot ID and monotonic checks.
D="$WORK/openvz"
mkdir -p "$D"
UP=$((12 * DAY))
R1=$((NOW - UP - 32 * DAY))
R2=$((R1 + 17 * DAY + 600000000))
R3=$((R2 + 9 * DAY + 600000000))
R4=$((NOW - UP))
USER_CHAIN=6666666666666666aaaaaaaaaaaaaaaa
entries $BOOT $R1 1000000 1700 $((17 * DAY)) s1 | write "$D/system@s1.journal"
entries $BOOT $R2 1000000 900 $((9 * DAY)) s2 | write "$D/system@s2.journal"
entries $BOOT $R3 1000000 400 $((4 * DAY)) s3 | write "$D/system@s3.journal"
entries $BOOT $R4 1000000 1200 $UP s4 | write "$D/system.journal"
python3 "$CHAIN" "$D/system@s1.journal" $SYSTEM_CHAIN
python3 "$CHAIN" "$D/system@s2.journal" $SYSTEM_CHAIN 1700
python3 "$CHAIN" "$D/system@s3.journal" $SYSTEM_CHAIN 2600
python3 "$CHAIN" "$D/system.journal" $SYSTEM_CHAIN 3000
entries $BOOT $((R1 + 7)) 1000007 340 $((17 * DAY)) u1 |
    write "$D/user-1005@u1.journal"
entries $BOOT $((R2 + 7)) 1000007 180 $((9 * DAY)) u2 |
    write "$D/user-1005@u2.journal"
entries $BOOT $((R3 + 7)) 1000007 80 $((4 * DAY)) u3 |
    write "$D/user-1005@u3.journal"
entries $BOOT $((R4 + 7)) 1000007 240 $UP u4 | write "$D/user-1005.journal"
python3 "$CHAIN" "$D/user-1005@u1.journal" $USER_CHAIN
python3 "$CHAIN" "$D/user-1005@u2.journal" $USER_CHAIN 340
python3 "$CHAIN" "$D/user-1005@u3.journal" $USER_CHAIN 520
check "OpenVZ, four runs on one boot ID" "$D" clean $UP
live "OpenVZ, four runs, live" "$D" user-1005.journal $UP

# --- Layout: more user journals than the reader opens -------------------
# 70 user journals (SplitMode=uid keeps one per UID that ever logged in)
# and system.journal. User journals must not take the slots kept for
# system.journal, also after it rotates, and the refusal is reported.
D="$WORK/crowd"
mkdir -p "$D"
entries $BOOT $((NOW - UPTIME)) 1000000 1000 $UPTIME c |
    write "$D/system.journal"
entries $BOOT $((NOW - UPTIME + 7)) 1000007 20 $UPTIME cu |
    write "$WORK/user.journal"
for uid in $(seq 2000 2069); do
    cp "$WORK/user.journal" "$D/user-$uid.journal"
done
check "70 user journals" "$D" clean
out="$WORK/crowd.out"
up=$UPTIME
"$BIN" --diagnose-journal --journal-dir "$D" --boot-id "$BOOT" \
    --start-monotonic $((up + 60000000)) \
    --start-realtime $((NOW + 60000000)) --follow 4 >"$out" 2>&1 &
pid=$!
sleep 1
dir=$D
want=0
batch system.journal 120 ca
mv "$D/system.journal" "$D/system@rotated.journal"
batch system.journal 140 cb
wait "$pid" || true
got=$(sed -n 's/^follow.passed_gate: //p' "$out")
refused=$(sed -n 's/^files.not_read_limit: //p' "$out")
status=ok
if [ "$got" != "$want" ] || [ "${refused:-0}" -eq 0 ] ||
    ! grep -q '^file: .*/system.journal ' "$out"; then
    status=FAIL
    FAILED=1
fi
printf '%-7s %-34s new_entries_read=%s/%s files_not_read=%s\n' "$status" \
    "70 user journals, live" "${got:-?}" "$want" "${refused:-?}"

# --- Layout: a flush from /run to /var while the daemon runs -----------
# Volatile storage at startup; then persistent storage is enabled and
# journald copies the runtime journal into a new file in /var
# (journalctl --flush) and removes it from /run. The copies keep their
# boot ID and timestamps but get new cursors. More auth entries than the
# ring of recent entries holds were read from /run before the flush: none
# may be read again, and entries written to /var afterwards are new.
P="$WORK/flush-var"
R="$WORK/flush-run"
mkdir -p "$P" "$R"
up=$UPTIME
old() { entries $BOOT $((NOW - UPTIME)) 1000000 200 $UPTIME fo; }
run() { entries $BOOT $((NOW + 120000000)) $((up + 120000000)) 800 80000000 fr; }
old | write "$R/system.journal"
out="$WORK/flush.out"
"$BIN" --diagnose-journal --journal-dir "$P" --runtime-journal-dir "$R" \
    --boot-id "$BOOT" --start-monotonic $((up + 60000000)) \
    --start-realtime $((NOW + 60000000)) --follow 5 >"$out" 2>&1 &
pid=$!
sleep 1
run | write "$R/system.journal"
want=400
sleep 1
{ old; run; } | write "$P/system.journal"
rm "$R/system.journal"
dir=$P
batch system.journal 300 fn
wait "$pid" || true
got=$(sed -n 's/^follow.passed_gate: //p' "$out")
copies=$(sed -n 's/^skipped_flush_copies: //p' "$out")
status=ok
if [ "$got" != "$want" ] || [ "${copies:-0}" -eq 0 ]; then
    status=FAIL
    FAILED=1
fi
printf '%-7s %-34s new_entries_read=%s/%s flush_copies_skipped=%s\n' \
    "$status" "flush from /run to /var, live" "${got:-?}" "$want" \
    "${copies:-?}"

if [ "$FAILED" -ne 0 ]; then
    echo "journal_lab: FAILED"
    exit 1
fi
echo "journal_lab: done"

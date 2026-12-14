#!/usr/bin/env bash
# End-to-end test of reliable webhook delivery (webhook_delivery = journal)
# on a real systemd host: pamsignal.service and pamsignal-forward.service
# against a local HTTPS receiver, with real sshd logins as events.
#
# DESTRUCTIVE: installs pamsignal into /usr/local and its units into
# /etc/systemd/system, writes /etc/pamsignal/pamsignal.conf, creates users,
# enables sshd password logins, and moves the persistent journal aside to
# /var/log/journal.pamsignal-e2e.<pid> (case J). Run it only on a
# throwaway VM or a CI runner, as root, after a build configured with
#     meson setup build --prefix=/usr/local --sysconfdir=/etc \
#         --localstatedir=/var
# then:
#     sudo bash tests/forward_e2e.sh build
#
# Requires: systemd as PID 1, openssh-server, sshpass, openssl, python3,
# setpriv (util-linux).

set -uo pipefail
export LC_ALL=C

BUILD=${1:-build}
PW='E2e-Fwd-Pass-1'
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o PreferredAuthentications=password
    -o PubkeyAuthentication=no -o ConnectTimeout=5)
W=$(mktemp -d /tmp/pamsignal-e2e.XXXXXX)
chmod 755 "$W"
# The units have PrivateTmp=yes: the CA bundle must live outside /tmp.
TLS=/etc/pamsignal-e2e
RX_PID=""
FAILS=0

ok() { printf 'PASS: %s\n' "$*"; }
bad() {
    printf 'FAIL: %s\n' "$*"
    FAILS=$((FAILS + 1))
}

[ "$(id -u)" -eq 0 ] || {
    echo "run as root" >&2
    exit 2
}
[ -x "$BUILD/pamsignal" ] || {
    echo "no pamsignal binary in $BUILD" >&2
    exit 2
}

# wait_for SECONDS COMMAND...: polls until COMMAND succeeds.
wait_for() {
    local limit=$1
    shift
    for _ in $(seq 1 $((limit * 4))); do
        "$@" && return 0
        sleep 0.25
    done
    return 1
}

# as_pamsignal COMMAND...: runs COMMAND as the service user without a PAM
# session (sudo would log one, which the daemon turns into new events).
as_pamsignal() {
    setpriv --reuid=pamsignal --regid=pamsignal --init-groups "$@"
}

# --- Setup --------------------------------------------------------------

install -m 755 "$BUILD/pamsignal" /usr/local/bin/pamsignal
install -m 644 "$BUILD/pamsignal.service" "$BUILD/pamsignal-forward.service" \
    /etc/systemd/system/
id pamsignal >/dev/null 2>&1 ||
    useradd -r -s /usr/sbin/nologin -G systemd-journal pamsignal
id fwdvictim >/dev/null 2>&1 || useradd -m fwdvictim
echo "fwdvictim:$PW" | chpasswd

mkdir -p "$TLS"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TLS/key.pem" \
    -out "$TLS/cert.pem" -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost >/dev/null 2>&1
chmod 644 "$TLS/cert.pem"

mkdir -p /etc/pamsignal
cat >/etc/pamsignal/pamsignal.conf <<EOF
webhook_url = https://localhost:8443/hook
webhook_ca_bundle = $TLS/cert.pem
webhook_delivery = journal
webhook_heartbeat_sec = 3600
EOF
chown root:pamsignal /etc/pamsignal/pamsignal.conf
chmod 640 /etc/pamsignal/pamsignal.conf

# Password logins for sshpass, in a drop-in: sshd_config reads
# sshd_config.d first and the first value wins.
mkdir -p /etc/ssh/sshd_config.d
printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' \
    'UsePAM yes' >/etc/ssh/sshd_config.d/00-pamsignal-e2e.conf
systemctl restart ssh 2>/dev/null || systemctl restart sshd
# grep without -q reads all input: with pipefail, an early exit would
# fail the pipeline on the writer's SIGPIPE.
sshd -T | grep -i '^passwordauthentication yes' >/dev/null || {
    echo "sshd password logins are still off" >&2
    exit 2
}

# The receiver: answers with the status in rx.mode (200 by default; 503
# adds Retry-After: 1), logs every request to rx.all and accepted bodies
# to rx.log.
cat >"$W/rx.py" <<'PY'
import http.server, ssl, sys
W = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            status = int(open(W + "/rx.mode").read().strip())
        except Exception:
            status = 200
        with open(W + "/rx.all", "ab") as f:
            f.write(b"%d " % status + body + b"\n")
        if status == 200:
            with open(W + "/rx.log", "ab") as f:
                f.write(body + b"\n")
        self.send_response(status)
        if status == 503:
            self.send_header("Retry-After", "1")
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass
s = http.server.HTTPServer(("127.0.0.1", 8443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2] + "/cert.pem", sys.argv[2] + "/key.pem")
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
touch "$W/rx.log" "$W/rx.all"

rx_start() {
    python3 "$W/rx.py" "$W" "$TLS" &
    RX_PID=$!
    wait_for 10 bash -c "exec 3<>/dev/tcp/127.0.0.1/8443" 2>/dev/null
}
rx_stop() {
    [ -z "$RX_PID" ] || kill "$RX_PID" 2>/dev/null
    wait "$RX_PID" 2>/dev/null
    RX_PID=""
}
rx_mode() { echo "$1" >"$W/rx.mode"; }

cleanup() {
    rx_stop
    systemctl stop pamsignal-forward.service pamsignal.service 2>/dev/null
    rm -f /etc/ssh/sshd_config.d/00-pamsignal-e2e.conf
    rm -rf "$TLS"
}
trap cleanup EXIT

login_fail() {
    sshpass -p wrong-password ssh "${SSHO[@]}" fwdvictim@127.0.0.1 true \
        2>/dev/null
    return 0
}
login_ok() {
    sshpass -p "$PW" ssh "${SSHO[@]}" fwdvictim@127.0.0.1 true 2>/dev/null
    return 0
}

# count ACTION: accepted payloads with that event.action.
count() { grep -c "\"action\":\"$1\"" "$W/rx.log"; }
# answers STATUS: requests the receiver answered with STATUS.
answers() { grep -c "^$1 " "$W/rx.all"; }
at_least() { [ "$(count "$1")" -ge "$2" ]; }
answered() { [ "$(answers "$1")" -ge "$2" ]; }
fwd_log() {
    journalctl -u pamsignal-forward.service --since "@$T0" -o cat \
        --no-pager 2>/dev/null
}

# no_duplicates LABEL [FROM_LOG FROM_ALL]: every accepted event ID is
# unique, and every sequence number of each stream reached the receiver
# (accepted or not: a rejected event is skipped on purpose). With FROM_LOG
# and FROM_ALL, only the lines after those counts of rx.log and rx.all.
no_duplicates() {
    if python3 - "$W/rx.log" "$W/rx.all" "${2:-0}" "${3:-0}" <<'PY'; then ok "$1"; else bad "$1"; fi
import collections, json, sys
log = [l for l in open(sys.argv[1]) if l.strip()][int(sys.argv[3]):]
rows = [json.loads(l) for l in log]
ids = collections.Counter(r["event"]["id"] for r in rows)
dups = {k: v for k, v in ids.items() if v > 1}
seqs = collections.defaultdict(set)
for line in open(sys.argv[2]).readlines()[int(sys.argv[4]):]:
    r = json.loads(line.split(" ", 1)[1])
    if "sequence" in r["event"]:
        seqs[r["pamsignal"]["stream"]].add(r["event"]["sequence"])
holes = {s: sorted(set(range(min(v), max(v) + 1)) - v)
         for s, v in seqs.items() if len(v) != max(v) - min(v) + 1}
print("  received=%d unique=%d duplicates=%s holes=%s"
      % (len(rows), len(ids), dups, holes))
sys.exit(1 if dups or holes else 0)
PY
}

T0=$(date +%s)
rx_mode 200
rx_start
systemctl daemon-reload
systemctl start pamsignal.service
systemctl start pamsignal-forward.service
if wait_for 20 systemctl is-active --quiet pamsignal-forward.service; then
    ok "forwarder started"
else
    bad "forwarder did not start"
    systemctl status pamsignal-forward.service --no-pager
fi

# --- A: events arrive once, in order -----------------------------------
login_fail
login_fail
login_ok
if wait_for 30 at_least login_failure 2 && wait_for 30 at_least login_success 1; then
    ok "A: login events delivered"
else
    bad "A: login events not delivered (failures=$(count login_failure), successes=$(count login_success))"
fi
if wait_for 10 at_least heartbeat 1 &&
    grep '"action":"heartbeat"' "$W/rx.log" |
    grep '"forwarder":{"backlog":' >/dev/null; then
    ok "A: heartbeat delivered with the forwarder backlog"
else
    bad "A: no heartbeat with pamsignal.forwarder.backlog"
fi
no_duplicates "A: no duplicates, no sequence holes"

# --- B: 503 with Retry-After is retried ---------------------------------
before=$(count login_failure)
rx_mode 503
login_fail
if wait_for 30 answered 503 2; then
    ok "B: receiver answered 503 and the forwarder retried"
else
    bad "B: expected at least two 503 answers, got $(answers 503)"
fi
rx_mode 200
if wait_for 30 at_least login_failure $((before + 1)); then
    ok "B: event delivered once the receiver recovered"
else
    bad "B: event not delivered after 503"
fi

# --- C: receiver down while the forwarder restarts ----------------------
before=$(count login_failure)
rx_stop
login_fail
sleep 2
systemctl restart pamsignal-forward.service
login_fail
sleep 2
rx_start
if wait_for 60 at_least login_failure $((before + 2)); then
    ok "C: both events delivered after the receiver came back"
else
    bad "C: expected $((before + 2)) login failures, got $(count login_failure)"
fi
no_duplicates "C: no duplicates across the restart"

# --- D: a 400 skips the payload -----------------------------------------
before=$(count login_failure)
rx_mode 400
login_fail
if wait_for 30 answered 400 1; then
    ok "D: receiver answered 400"
else
    bad "D: no 400 answer"
fi
rx_mode 200
login_fail
if wait_for 30 at_least login_failure $((before + 1)) &&
    [ "$(answers 400)" -eq 1 ] &&
    wait_for 10 bash -c 'journalctl -u pamsignal-forward.service --since "@'"$T0"'" -o cat --no-pager | grep -q "webhook rejected event"'; then
    ok "D: rejected event skipped and logged, the next one delivered"
else
    bad "D: 400 handling (400 answers=$(answers 400))"
fi

# --- E: events written while the forwarder is stopped -------------------
before=$(count login_failure)
systemctl stop pamsignal-forward.service
login_fail
login_fail
systemctl start pamsignal-forward.service
if wait_for 30 at_least login_failure $((before + 2)); then
    ok "E: events written while stopped delivered after the start"
else
    bad "E: expected $((before + 2)) login failures, got $(count login_failure)"
fi
no_duplicates "E: no duplicates after a stop and start"

# --- F: --diagnose-forward when caught up -------------------------------
sleep 2
report=$(as_pamsignal pamsignal --diagnose-forward)
rc=$?
if [ "$rc" -eq 0 ] && grep -q '^would_send: 0 ' <<<"$report" &&
    grep -q '^cursor: ok' <<<"$report" && grep -q '^verdict: CLEAN' <<<"$report"; then
    ok "F: --diagnose-forward reports nothing pending"
else
    bad "F: --diagnose-forward when caught up (rc=$rc)"
    printf '%s\n' "$report"
fi

# --- G: the saved cursor names an entry the journal no longer holds -----
systemctl stop pamsignal-forward.service
printf '%s\n' 's=0123456789abcdef0123456789abcdef;i=5;b=ffffffffffffffffffffffffffffffff;m=1;t=f4240;x=1' \
    >/var/lib/pamsignal/forward.cursor
report=$(as_pamsignal pamsignal --diagnose-forward)
rc=$?
if [ "$rc" -eq 3 ] && grep -q '^gap: cursor_vacuumed' <<<"$report"; then
    ok "G: --diagnose-forward predicts the vacuumed-cursor gap"
else
    bad "G: --diagnose-forward on a vacuumed cursor (rc=$rc)"
    printf '%s\n' "$report"
fi
systemctl start pamsignal-forward.service
if wait_for 30 bash -c "grep -q '\"reason\":\"cursor_vacuumed\"' '$W/rx.log'"; then
    ok "G: delivery_gap (cursor_vacuumed) delivered"
else
    bad "G: no delivery_gap for the vacuumed cursor"
fi

# --- H: an unreadable cursor --------------------------------------------
systemctl stop pamsignal-forward.service
echo 'not a cursor' >/var/lib/pamsignal/forward.cursor
systemctl start pamsignal-forward.service
if wait_for 30 bash -c "grep -q '\"reason\":\"cursor_unreadable\"' '$W/rx.log'"; then
    ok "H: delivery_gap (cursor_unreadable) delivered"
else
    bad "H: no delivery_gap for the unreadable cursor"
fi
perm=$(stat -c '%a %U' /var/lib/pamsignal/forward.cursor 2>/dev/null)
# shellcheck disable=SC2016 # expanded by the inner bash
if wait_for 10 bash -c '[ "$(stat -c "%a %U" /var/lib/pamsignal/forward.cursor)" = "600 pamsignal" ] && grep -q "^s=" /var/lib/pamsignal/forward.cursor'; then
    ok "H: cursor rewritten, mode 600, owned by pamsignal"
else
    bad "H: cursor file after recovery: $perm"
fi

# --- J: a volatile journal made persistent while the forwarder runs -----
# The default on AlmaLinux and Rocky Linux 9. The persistent journal is
# moved aside (not deleted) so journald starts volatile.
systemctl stop pamsignal-forward.service pamsignal.service
JSAVED=/var/log/journal.pamsignal-e2e.$$
[ -d /var/log/journal ] && mv /var/log/journal "$JSAVED"
systemctl restart systemd-journald.service
rm -f /var/lib/pamsignal/forward.cursor
# H restarted at the current boot and sent it again on purpose: check
# duplicates from here on only.
from_log=$(wc -l <"$W/rx.log")
from_all=$(wc -l <"$W/rx.all")
systemctl start pamsignal.service pamsignal-forward.service
before=$(count login_failure)
login_fail
if wait_for 30 at_least login_failure $((before + 1)); then
    ok "J: event delivered from a volatile journal"
else
    bad "J: no event delivered from a volatile journal"
fi
restarts=$(systemctl show -p NRestarts --value pamsignal-forward.service)
# The steps in docs/deployment.md, "Persistent journal".
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal
journalctl --flush
login_fail
login_fail
if wait_for 30 at_least login_failure $((before + 3)) &&
    [ "$(systemctl show -p NRestarts --value pamsignal-forward.service)" = "$restarts" ]; then
    ok "J: events after the flush delivered without a restart"
else
    bad "J: expected $((before + 3)) login failures without a restart, got $(count login_failure)"
fi
no_duplicates "J: no duplicates across the flush" "$from_log" "$from_all"
[ -d "$JSAVED" ] && echo "  the earlier persistent journal was moved to $JSAVED"

# --- I: reload to direct delivery stops the forwarder -------------------
sed -i 's/^webhook_delivery = journal/webhook_delivery = direct/' \
    /etc/pamsignal/pamsignal.conf
systemctl reload pamsignal-forward.service
if wait_for 20 bash -c '! systemctl is-active --quiet pamsignal-forward.service' &&
    [ "$(systemctl show -p Result --value pamsignal-forward.service)" = success ]; then
    ok "I: reload to direct stopped the forwarder cleanly"
else
    bad "I: forwarder after reload to direct: $(systemctl is-active pamsignal-forward.service)"
fi

if [ "$FAILS" -ne 0 ]; then
    echo "--- forwarder log ---"
    fwd_log | tail -40
    echo "--- receiver log ---"
    tail -20 "$W/rx.all"
    echo "forward_e2e: $FAILS check(s) failed"
    exit 1
fi
echo "forward_e2e: all checks passed"

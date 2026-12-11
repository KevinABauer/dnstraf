#!/usr/bin/env bash
# tests/dnstraf-live.sh: live checks for dnstraf on a DNS server. Run as root.
#   1. the offline suite (tests/dnstraf-test.py)
#   2. live capture: dnstraf --json for a few seconds while dig sends A, AAAA,
#      TXT and MX over UDP and TCP, IPv4 and IPv6, to loopback and this host's
#      public addresses; the summary must count them under the right protocol
#   3. the screen: dnstraf runs on a pseudo-terminal at 80x24 and 120x32 and
#      saves what it drew; the boxes and counters must be there. The saved
#      screens are kept in a fresh private directory, printed at the end.
#   4. F2: pressed on a pseudo-terminal, it saves the screen to --save-dir, also
#      when the terminal's F2 sequence isn't the one TERM promises.
# Needs dig; TCP and response checks need something answering on port 53.
set -uo pipefail
HERE=$(dirname "$(readlink -f "$0")")
TOOL=$(dirname "$HERE")/dnstraf
T=$(mktemp -d /tmp/dnstraf-live.XXXXXX)
SHOTS=$(mktemp -d /tmp/dnstraf-screens.XXXXXX)   # never a fixed /tmp name: we run as root
trap 'rm -rf "$T"' EXIT
pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"; [[ -z ${2:-} ]] || printf '      %s\n' "$2"; }

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
command -v dig >/dev/null || { echo "dig is missing" >&2; exit 2; }

printf '# offline suite\n'
if python3 -I "$HERE/dnstraf-test.py" > "$T/offline.txt" 2>&1; then ok "offline suite: $(tail -1 "$T/offline.txt")"
else bad "offline suite" "$(grep -A2 FAIL "$T/offline.txt" | head -20)"; fi

V4=$(ip -4 -o addr show scope global | awk '{ sub(/\/.*/, "", $4); print $4; exit }')
V6=$(ip -6 -o addr show scope global | awk '{ sub(/\/.*/, "", $4); print $4; exit }')
answering=0
dig +short +time=1 +tries=1 @127.0.0.1 version.bind CH TXT >/dev/null 2>&1 &&
  ss -Hltn 'sport = :53' | grep -q . && answering=1
traffic() {
  local s
  for s in 127.0.0.1 ${V4:+"$V4"}; do
    dig +time=1 +tries=1 @"$s" dnstraf-test.invalid A >/dev/null
    dig +time=1 +tries=1 @"$s" dnstraf-test.invalid TXT >/dev/null
    dig +time=1 +tries=1 +tcp @"$s" dnstraf-test.invalid MX >/dev/null
  done
  for s in ::1 ${V6:+"$V6"}; do
    dig +time=1 +tries=1 @"$s" dnstraf-test.invalid AAAA >/dev/null
    dig +time=1 +tries=1 +tcp @"$s" dnstraf-test.invalid TXT >/dev/null
  done
}

printf '\n# live capture (server answering on 53: %s)\n' "$([[ $answering == 1 ]] && echo yes || echo no)"
"$TOOL" --json --seconds 7 > "$T/live.json" 2> "$T/live.err" &
pid=$!
sleep 1.5
traffic
wait "$pid"
[[ ! -s $T/live.err ]] && ok "no warnings (kernel filter attached)" || bad "no warnings" "$(cat "$T/live.err")"
zonelist=0
{ command -v pdnsutil || command -v named-checkconf; } >/dev/null 2>&1 && zonelist=1
python3 -I - "$T/live.json" "$answering" "${V4:-}" "${V6:-}" "$zonelist" > "$T/check.txt" <<'PY'
import json, sys
path, answering, v4, v6 = sys.argv[1], sys.argv[2] == "1", sys.argv[3], sys.argv[4]
zonelist = sys.argv[5] == "1"
lines = [json.loads(l) for l in open(path) if l.strip()]
s = next(l["summary"] for l in lines if "summary" in l)
ev = [l for l in lines if "summary" not in l and l["qname"] == "dnstraf-test.invalid"]
q = s["queries"]
n4, n6 = 1 + bool(v4), 1 + bool(v6)
def c(t, p): return q.get(t, {}).get(p, 0)
checks = [
    ("UDP4 A queries seen (%d sent)" % n4, c("A", "UDP4") >= n4),
    ("UDP4 TXT queries seen", c("TXT", "UDP4") >= n4),
    ("UDP6 AAAA queries seen (%d sent)" % n6, c("AAAA", "UDP6") >= n6),
    ("loopback packets are not doubled", sum(1 for e in ev if e["qr"] == "Q" and e["dst"] == "127.0.0.1" and e["qtype"] == "A") == 1),
    ("bandwidth: bytes and packets counted towards port 53",
     s["bandwidth"]["to_port"]["bytes"] > 0 and s["bandwidth"]["to_port"]["packets"] >= 2 * (n4 + n6)),
    ("top zones listed", bool(s["top_zones"])),
]
if zonelist:
    checks.append(("served zones read from the local server (%d)" % s["zones_known"], s["zones_known"] > 0))
if answering:
    checks.append(("bandwidth: responses counted from port 53", s["bandwidth"]["from_port"]["bytes"] > 0))
    answered = [e for e in ev if e["qr"] == "R" and e.get("latency_ms") is not None]
    checks.append(("response times measured (%d, p50 %s ms)" % (s["latency"]["answered"], s["latency"]["p50_ms"]),
                   len(answered) >= n4 + n6 and s["latency"]["answered"] >= len(answered)))
    checks.append(("response times are plausible (under a second)", all(0 <= e["latency_ms"] < 1000 for e in answered)))
checks.append(("abuse detection reports (%d active)" % len(s["abuse"]["active"]), "active" in s["abuse"]))
if answering:
    checks += [
        ("TCP4 MX queries seen", c("MX", "TCP4") >= n4),
        ("TCP6 TXT queries seen", c("TXT", "TCP6") >= n6),
        ("TCP connections counted", sum(s["tcp_connections"].values()) >= n4 + n6),
        ("responses seen for UDP and TCP", {e["proto"] for e in ev if e["qr"] == "R"} >= {"UDP4", "UDP6", "TCP4", "TCP6"}),
        ("every query answered", sum(1 for e in ev if e["qr"] == "R") >= sum(1 for e in ev if e["qr"] == "Q")),
    ]
for desc, good in checks:
    print(("ok    " if good else "FAIL  ") + desc)
print("      summary: " + json.dumps({"queries": q, "responses": s["responses"], "tcp": s["tcp_connections"]}))
PY
while IFS= read -r line; do
  case $line in
    "ok    "*) ok "${line#ok    }" ;;
    "FAIL  "*) bad "${line#FAIL  }" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$T/check.txt"

printf '\n# TCP and responses: throwaway responder on loopback port 5354, dnstraf --port 5354\n'
python3 -I - 5354 8 <<'PY' &
import socket, struct, sys, threading, time
port, stop = int(sys.argv[1]), time.time() + float(sys.argv[2])
def answer(q):   # the query back as a REFUSED response
    if len(q) < 12:
        return None
    flags = struct.unpack("!H", q[2:4])[0]
    return q[:2] + struct.pack("!H", 0x8000 | (flags & 0x7900) | 5) + q[4:]
def recvall(c, n):
    b = b""
    while len(b) < n:
        chunk = c.recv(n - len(b))
        if not chunk:
            raise EOFError
        b += chunk
    return b
def udp(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, port)); s.settimeout(0.3)
    while time.time() < stop:
        try:
            q, peer = s.recvfrom(4096)
        except socket.timeout:
            continue
        a = answer(q)
        if a:
            s.sendto(a, peer)
def tcp(fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(8); s.settimeout(0.3)
    while time.time() < stop:
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        with c:
            c.settimeout(2)
            try:
                a = answer(recvall(c, struct.unpack("!H", recvall(c, 2))[0]))
                if a:
                    c.sendall(struct.pack("!H", len(a)) + a)
            except (EOFError, OSError):
                pass
ts = [threading.Thread(target=f, args=a) for f in (udp, tcp)
      for a in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))]
for t in ts: t.start()
for t in ts: t.join()
PY
resp=$!
"$TOOL" --port 5354 --json --seconds 5 > "$T/tcp.json" 2>> "$T/live.err" &
pid=$!
sleep 1.5
dig +time=1 +tries=1 -p 5354 @127.0.0.1 dnstraf-tcp.invalid A >/dev/null
dig +time=1 +tries=1 -p 5354 +tcp @127.0.0.1 dnstraf-tcp.invalid TXT >/dev/null
dig +time=1 +tries=1 -p 5354 @::1 dnstraf-tcp.invalid AAAA >/dev/null
dig +time=1 +tries=1 -p 5354 +tcp @::1 dnstraf-tcp.invalid MX >/dev/null
wait "$pid"
wait "$resp"
python3 -I - "$T/tcp.json" > "$T/check2.txt" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
s = next(l["summary"] for l in lines if "summary" in l)
ev = [l for l in lines if "summary" not in l and l["qname"] == "dnstraf-tcp.invalid"]
q, r = s["queries"], s["responses"].get("REFUSED", {})
checks = [
    ("UDP4 A query and REFUSED response", q.get("A", {}).get("UDP4") == 1 and r.get("UDP4") == 1),
    ("UDP6 AAAA query and REFUSED response", q.get("AAAA", {}).get("UDP6") == 1 and r.get("UDP6") == 1),
    ("TCP4 TXT query and REFUSED response", q.get("TXT", {}).get("TCP4") == 1 and r.get("TCP4") == 1),
    ("TCP6 MX query and REFUSED response", q.get("MX", {}).get("TCP6") == 1 and r.get("TCP6") == 1),
    ("two TCP connections", s["tcp_connections"] == {"TCP4": 1, "TCP6": 1}),
    ("nothing undecoded", not s["undecoded"]),
    ("only port 5354 traffic captured", all(5354 in (e["sport"], e["dport"]) for e in lines if "summary" not in e)),
]
for desc, good in checks:
    print(("ok    " if good else "FAIL  ") + desc)
print("      summary: " + json.dumps({"queries": q, "responses": s["responses"], "tcp": s["tcp_connections"]}))
PY
while IFS= read -r line; do
  case $line in
    "ok    "*) ok "${line#ok    }" ;;
    "FAIL  "*) bad "${line#FAIL  }" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$T/check2.txt"

printf '\n# screen\n'
for shot in 80x24:monitor 120x32:monitor 80x24:stats 120x32:stats 80x24:bytes 120x32:bytes \
            80x24:latency 120x32:latency 80x24:abuse 120x32:abuse; do
  size=${shot%:*} page=${shot#*:}
  python3 -I - "$TOOL" "$T/screen-$size-$page.txt" "${size%x*}" "${size#*x}" "$page" <<'PY' &
import fcntl, os, pty, struct, sys, termios, time
tool, snap, cols, rows, page = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execv(tool, [tool, "--filter", "dnstraf-test", "--page", page, "--snapshot", snap, "--snapshot-after", "5"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
end = time.time() + 15
while time.time() < end:
    try:
        if not os.read(fd, 65536):
            break
    except OSError:
        break
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
PY
  ui=$!
  sleep 1.5
  traffic
  if wait "$ui" && [[ -s $T/screen-$size-$page.txt ]]; then
    scr=$(cat "$T/screen-$size-$page.txt")
    missing=""
    if [[ $page == monitor ]]; then
      for want in "dnstraf" "Live queries and responses" "Query types by protocol" "Responses" \
                  "dnstraf-test.inval" "[filter: dnstraf-test]" "q Quit" "s Stats" "NOERROR" "All"; do
        [[ $scr == *"$want"* ]] || missing+=" [$want]"
      done
      for t in A AAAA TXT; do grep -Eq "^.{0,2}$t +[0-9.]" <<<"$scr" || missing+=" [row $t]"; done
    elif [[ $page == stats ]]; then
      for want in "Bandwidth to and from port 53" "In (to :53)" "Out (from :53)" "Peak second" \
                  "Top 5 requested zones" "Resp bytes" "m Monitor"; do
        [[ $scr == *"$want"* ]] || missing+=" [$want]"
      done
      # the footer: the served-zone count, or (no pdnsutil/named-checkconf here) a hint
      [[ $scr == *"zones served here"* || $scr == *"served zones: --zones"* ]] || missing+=" [zones footer]"
      grep -Eq "Bytes +[0-9.]+ (B|KiB|MiB)" <<<"$scr" || missing+=" [byte totals]"
      grep -Eq "^.{1,2}\*?[a-z0-9.-]+ +[0-9]+ +[0-9.]+ " <<<"$(grep -A6 'Top 5 requested' <<<"$scr")" || missing+=" [a zone row]"
    elif [[ $page == bytes ]]; then
      for want in "Bandwidth by query type since start" "Throughput by query type, last 10 s" \
                  "Bytes in" "Bytes out" "Out/in" "q/s" "Peak" "F2 Save"; do
        [[ $scr == *"$want"* ]] || missing+=" [$want]"
      done
      [[ $scr == *"b Bandwidth"* || $scr == *"b Bytes"* ]] || missing+=" [b key]"
      for t in A AAAA TXT; do grep -Eq "^.$t +[0-9.]+ +[0-9.]+ (B|KiB)" <<<"$scr" || missing+=" [row $t]"; done
      grep -Eq "^.All +[0-9.]+ +[0-9.]+ (B|KiB|MiB)" <<<"$scr" || missing+=" [All row]"
    elif [[ $page == latency ]]; then
      for want in "Response times (query to response" "Answered" "No resp" "p95" "Last 60s" \
                  "Distribution since start" "< 1 ms" "Slowest responses" "l Latency"; do
        [[ $scr == *"$want"* ]] || missing+=" [$want]"
      done
      grep -Eq "^.All +[0-9]+ " <<<"$scr" || missing+=" [All row with answers]"
    else
      for want in "Abuse findings" "Clients by bytes sent to them" "Zones by NXDOMAIN" "Out/in" "a Abuse"; do
        [[ $scr == *"$want"* ]] || missing+=" [$want]"
      done
      [[ $scr == *"nothing suspicious right now"* || $scr =~ (HIGH|MEDIUM|INFO) ]] || missing+=" [findings or all-clear]"
    fi
    [[ -z $missing ]] && ok "$page page at $size draws every panel" || bad "$page page at $size draws every panel" "missing:$missing"
    cp "$T/screen-$size-$page.txt" "$SHOTS/screen-$size-$page.txt"
  else
    bad "$page page at $size" "dnstraf exited badly or saved nothing"
  fi
done

printf '\n# F2 saves the screen\n'
# xterm-256color: curses knows F2 (\eOQ). linux: its F2 is \e[[B, so \eOQ reaches
# dnstraf raw, where a lone Q used to quit.
for term in xterm-256color linux; do
  dir="$T/saved-$term"
  mkdir -m 700 "$dir"
  python3 -I - "$TOOL" "$dir" "$term" <<'PY2'
import fcntl, os, pty, select, struct, sys, termios, time
tool, d, term = sys.argv[1:4]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = term
    os.execv(tool, [tool, "--page", "stats", "--interval", "0.2", "--save-dir", d])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
def pump(sec):
    end = time.time() + sec
    while time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try:
                if not os.read(fd, 65536):
                    return False
            except OSError:
                return False
    return True
pump(2.5)
os.write(fd, b"\x1bOQ")
alive = pump(1.5)
if alive:
    os.write(fd, b"q")
    pump(5)
_, status = os.waitpid(pid, 0)
print("alive" if alive else "quit")
sys.exit(os.waitstatus_to_exitcode(status))
PY2
  rc=$?
  files=("$dir"/dnstraf-stats-*.txt)
  if [[ $rc -eq 0 && ${#files[@]} -eq 1 && -f ${files[0]} ]] &&
     grep -q "Bandwidth to and from port 53" "${files[0]}" && grep -q "F2 Save" "${files[0]}"; then
    ok "F2 with TERM=$term saved the stats page to $(basename "${files[0]}") and kept running"
    cp "${files[0]}" "$SHOTS/f2-$term.txt"
  else
    bad "F2 with TERM=$term" "exit $rc, files: $(ls "$dir" | tr '\n' ' ')"
  fi
done

printf '\nscreens saved in %s\n%d passed, %d failed\n' "$SHOTS" "$pass" "$fail"
((fail == 0))

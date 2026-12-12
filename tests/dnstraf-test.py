#!/usr/bin/env python3
"""Offline tests for dnstraf: crafted packets written as pcap files (Ethernet,
VLAN, Linux cooked v1/v2, raw IP), replayed with --pcap --json and checked; the
BPF filter run through a small classic-BPF interpreter; DNS edge cases. Runs
anywhere Python 3.8+ does, no root and no network needed.

    python3 tests/dnstraf-test.py
"""
import importlib.machinery
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True      # no __pycache__ next to the tool
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "dnstraf")
loader = importlib.machinery.SourceFileLoader("dnstraf", TOOL)
spec = importlib.util.spec_from_loader("dnstraf", loader)
dt = importlib.util.module_from_spec(spec)
loader.exec_module(dt)

passed = failed = 0


def check(desc, expected, actual):
    global passed, failed
    if expected == actual:
        passed += 1
        print("ok    " + desc)
    else:
        failed += 1
        print("FAIL  %s\n      expected %r\n      got      %r" % (desc, expected, actual))


# ------------------------------------------------------------ packet builders

def name(n):
    if n == ".":
        return b"\x00"
    return b"".join(bytes([len(p)]) + p.encode() for p in n.rstrip(".").split(".")) + b"\x00"


def opt(do=False, ext_rcode=0):
    return b"\x00" + struct.pack("!HHIH", 41, 1232, (ext_rcode << 24) | (0x8000 if do else 0), 0)


def query(qname, qtype, qid=1, do=None, opcode=0, rd=False):
    flags = (opcode << 11) | (0x0100 if rd else 0)
    body = name(qname) + struct.pack("!HH", qtype, 1)
    ar = b"" if do is None else opt(do)
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 1 if ar else 0) + body + ar


def response(qname, qtype, rcode=0, answers=(), qid=1, aa=True, tc=False, do=None, ext_rcode=0):
    flags = 0x8000 | (0x0400 if aa else 0) | (0x0200 if tc else 0) | rcode
    body = name(qname) + struct.pack("!HH", qtype, 1)
    for rdata in answers:   # compressed owner name pointing at the question
        body += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, len(rdata)) + rdata
    ar = b"" if do is None else opt(do, ext_rcode)
    return struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 1 if ar else 0) + body + ar


def ip4(src, dst, proto, l4, frag=0):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 7, frag, 64, proto, 0,
                      socket.inet_pton(socket.AF_INET, src), socket.inet_pton(socket.AF_INET, dst))
    return hdr + l4


def ip6(src, dst, proto, l4):
    return struct.pack("!IHBB16s16s", 0x60000000, len(l4), proto, 64,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + l4


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload=b"", flags=0x18, framed=True, seq=1):
    data = (struct.pack("!H", len(payload)) + payload) if (payload and framed) else payload
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 65535, 0, 0) + data


SEQ = {}            # (src, sport, dst, dport) -> next sequence number, so T() builds real streams


def next_seq(key, flags, nbytes):
    seq = SEQ.get(key, 1000) if not flags & 0x02 else 1000
    SEQ[key] = (seq + nbytes + (1 if flags & 0x03 else 0)) & 0xFFFFFFFF   # SYN and FIN take one
    return seq


def is6(a):
    return ":" in a


def U(src, sport, dst, dport, payload):
    l4 = udp(sport, dport, payload)
    return ip6(src, dst, 17, l4) if is6(src) else ip4(src, dst, 17, l4)


def T(src, sport, dst, dport, payload=b"", flags=0x18, framed=True, seq=None):
    n = len(payload) + (2 if payload and framed else 0)
    seq = next_seq((src, sport, dst, dport), flags, n) if seq is None else seq
    l4 = tcp(sport, dport, payload, flags, framed, seq)
    return ip6(src, dst, 6, l4) if is6(src) else ip4(src, dst, 6, l4)


def ether(ippkt, vlan=False):
    et = b"\x86\xdd" if ippkt[0] >> 4 == 6 else b"\x08\x00"
    frame = b"\x02" * 6 + b"\x04" * 6 + (b"\x81\x00\x00\x05" if vlan else b"") + et + ippkt
    return frame + b"\xff" * max(0, 60 - len(frame))      # Ethernet padding


def sll(ippkt):
    et = b"\x86\xdd" if ippkt[0] >> 4 == 6 else b"\x08\x00"
    return struct.pack("!HHH8s", 0, 1, 6, b"\x02" * 6) + et + ippkt


def sll2(ippkt):
    et = b"\x86\xdd" if ippkt[0] >> 4 == 6 else b"\x08\x00"
    return et + b"\x00\x00" + struct.pack("!IHBB8s", 2, 1, 0, 6, b"\x02" * 6) + ippkt


def pcap(linktype, frames, nano=False):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1765280000 + i, 500 * (1000 if nano else 1), len(f), len(f)) + f
    return out


# ------------------------------------------------------------ traffic

S4, C4, S6, C6 = "192.0.2.53", "203.0.113.5", "2001:db8::53", "2001:db8::5"
A_RDATA = socket.inet_pton(socket.AF_INET, "192.0.2.10")

TRAFFIC = [
    # (packet, expected event or None for "not an event")
    (U(C4, 40000, S4, 53, query("ExAmPle.COM", 1, do=True)),
     ("UDP4", "Q", "A", "example.com", None, ["do"])),
    (U(S4, 53, C4, 40000, response("example.com", 1, answers=[A_RDATA], do=True)),
     ("UDP4", "R", "A", "example.com", "NOERROR", ["aa", "do"])),
    (U(C6, 40001, S6, 53, query("www.example.com", 28, rd=True)),
     ("UDP6", "Q", "AAAA", "www.example.com", None, ["rd"])),
    (U(S6, 53, C6, 40001, response("www.example.com", 28, rcode=3)),
     ("UDP6", "R", "AAAA", "www.example.com", "NXDOMAIN", ["aa"])),
    (T(C4, 40002, S4, 53, flags=0x02), None),                                  # SYN
    (T(S4, 53, C4, 40002, flags=0x12), None),                                  # SYN-ACK: not counted
    (T(C4, 40002, S4, 53, query("example.com", 16)),
     ("TCP4", "Q", "TXT", "example.com", None, [])),
    (T(S4, 53, C4, 40002, response("example.com", 16, answers=[b"\x05hello"])),
     ("TCP4", "R", "TXT", "example.com", "NOERROR", ["aa"])),
    (U(C4, 40003, S4, 53, query("example.com", 16)),
     ("UDP4", "Q", "TXT", "example.com", None, [])),
    (T(C6, 40004, S6, 53, query("example.com", 15)),
     ("TCP6", "Q", "MX", "example.com", None, [])),
    (U(S4, 40005, "198.51.100.7", 53, query("example.com", 6, opcode=4)),        # NOTIFY
     ("UDP4", "Q", "NOTIFY", "example.com", None, [])),
    (U(C4, 40006, S4, 123, b"\x00" * 48), None),                               # NTP
    (ip4(C4, S4, 17, b"\x00\x35\x00\x35" + b"\x00" * 30, frag=0x0010), None),  # later fragment
    (T(S4, 53, C4, 40002, b"\x99" * 40, framed=False), None),                  # TCP continuation
    (U(C4, 40007, S4, 53, query(".", 2)),                                       # 59 bytes, padded
     ("UDP4", "Q", "NS", ".", None, [])),
    (U(S4, 53, C4, 40008, response("example.com", 1, rcode=0, do=False, ext_rcode=1)),
     ("UDP4", "R", "A", "example.com", "BADVERS", ["aa"])),
    (U(S4, 53, C4, 40009, response("example.com", 255, rcode=5, aa=False, tc=True)),
     ("UDP4", "R", "ANY", "example.com", "REFUSED", ["tc"])),
]
VLAN_INDEX = 8          # sent with an 802.1Q tag in the Ethernet capture

EXPECTED_EVENTS = [e for _, e in TRAFFIC if e]


def run_tool(path, *extra):
    p = subprocess.run([sys.executable, TOOL, "--pcap", path, "--json"] + list(extra),
                       capture_output=True, text=True)
    lines = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    events = [l for l in lines if "summary" not in l]
    summary = next((l["summary"] for l in lines if "summary" in l), None)
    return p.returncode, events, summary, p.stderr


def simple(ev):
    return (ev["proto"], ev["qr"], ev["qtype"] if ev["opcode"] == "QUERY" else ev["opcode"],
            ev["qname"], ev["rcode"], ev["flags"])


tmp = tempfile.mkdtemp(prefix="dnstraf-test.")
captures = {
    "Ethernet + VLAN": pcap(1, [ether(p, vlan=(i == VLAN_INDEX)) for i, (p, _) in enumerate(TRAFFIC)]),
    "Linux cooked": pcap(113, [sll(p) for p, _ in TRAFFIC]),
    "Linux cooked v2": pcap(276, [sll2(p) for p, _ in TRAFFIC]),
    "raw IP, nanosecond pcap": pcap(101, [p for p, _ in TRAFFIC], nano=True),
}
for desc, blob in captures.items():
    path = os.path.join(tmp, desc.replace(" ", "_").replace(",", "") + ".pcap")
    with open(path, "wb") as f:
        f.write(blob)
    rc, events, summary, err = run_tool(path)
    check("%s: exit 0" % desc, (0, ""), (rc, err.strip()))
    check("%s: every DNS packet decoded" % desc, EXPECTED_EVENTS, [simple(e) for e in events])
    if summary is None:
        check("%s: summary printed" % desc, True, False)
        continue
    check("%s: queries by type and protocol" % desc,
          {"A": {"UDP4": 1}, "AAAA": {"UDP6": 1}, "TXT": {"TCP4": 1, "UDP4": 1},
           "MX": {"TCP6": 1}, "NS": {"UDP4": 1}}, summary["queries"])
    check("%s: responses by rcode and protocol" % desc,
          {"NOERROR": {"UDP4": 1, "TCP4": 1}, "NXDOMAIN": {"UDP6": 1}, "BADVERS": {"UDP4": 1},
           "REFUSED": {"UDP4": 1}}, summary["responses"])
    check("%s: NOTIFY counted as an opcode" % desc, {"NOTIFY": 1}, summary["opcodes"])
    check("%s: one TCP connection (SYN only)" % desc, {"TCP4": 1}, summary["tcp_connections"])
    check("%s: TCP continuation counted as undecoded" % desc, {"TCP4": 1}, summary["undecoded"])
    check("%s: DO bit and TC counted" % desc, (1, 1),
          (summary["dnssec_ok_queries"], summary["truncated_responses"]))
    check("%s: totals" % desc, (7, 5), (summary["total_queries"], summary["total_responses"]))

ev = run_tool(os.path.join(tmp, "Ethernet_+_VLAN.pcap"))[1]
check("padded packet keeps its real DNS size (17 bytes)", 17, ev[[simple(e) for e in ev].index(
    ("UDP4", "Q", "NS", ".", None, []))]["size"])
check("response client is the receiver", ("203.0.113.5", 40000), (ev[1]["dst"], ev[1]["dport"]))

# --count and the text dump
path = os.path.join(tmp, "Linux_cooked.pcap")
p = subprocess.run([sys.executable, TOOL, "--pcap", path, "--dump", "--count", "2"], capture_output=True, text=True)
out = p.stdout.splitlines()
check("--dump --count 2 prints 2 packets plus the summary table",
      (True, True, True), (out[0].split()[1:4] == ["UDP4", "Q", "203.0.113.5#40000"],
                           "NOERROR" in out[1], out[2].startswith("dnstraf %s: 1 queries and 1 responses" % dt.VERSION)))
check("summary table lists A, AAAA and TXT first", ["A", "AAAA", "TXT"],
      [l.split()[0] for l in out[4:7]])

# pcapng and junk are refused cleanly
for desc, blob, msg in (("pcapng", b"\x0a\x0d\x0d\x0a" + b"\x00" * 40, "pcapng"),
                        ("not a pcap", b"hello world, not a capture file", "not a pcap")):
    path = os.path.join(tmp, desc.replace(" ", "_"))
    with open(path, "wb") as f:
        f.write(blob)
    p = subprocess.run([sys.executable, TOOL, "--pcap", path, "--dump"], capture_output=True, text=True)
    check("%s is refused with a message" % desc, (1, True), (p.returncode, msg in p.stderr))

# ------------------------------------------------------------ statistics page data

def expected_wire(packets, port=53):
    """Bytes and packets to and from PORT, worked out independently of dnstraf."""
    out = {"to_port": {"bytes": 0, "packets": 0}, "from_port": {"bytes": 0, "packets": 0}}
    for p in packets:
        if p[0] >> 4 == 4:
            if struct.unpack("!H", p[6:8])[0] & 0x1FFF:
                continue                     # later fragment: no ports to read
            proto, l4 = p[9], p[(p[0] & 0x0F) * 4:]
        else:
            proto, l4 = p[6], p[40:]
        if proto not in (6, 17):
            continue
        sport, dport = struct.unpack("!HH", l4[:4])
        key = "to_port" if dport == port else "from_port" if sport == port else None
        if key:
            out[key]["bytes"] += len(p)
            out[key]["packets"] += 1
    return out


raw = os.path.join(tmp, "raw_IP_nanosecond_pcap.pcap")
eth = os.path.join(tmp, "Ethernet_+_VLAN.pcap")
want = expected_wire([p for p, _ in TRAFFIC])
for desc, path in (("raw IP", raw), ("Ethernet with padding and VLAN", eth)):
    s = run_tool(path, "--zones", "none")[2]["bandwidth"]
    check("bandwidth, %s: IP bytes and packets to and from port 53 (bare ACKs and SYNs included)" % desc,
          want, {"to_port": s["to_port"], "from_port": s["from_port"]})
check("bandwidth: NTP and the later fragment are not counted", 15,
      sum(v["packets"] for v in want.values()))

rc, ev, s, err = run_tool(raw, "--zones", "example.com")
resp_bytes = sum(e["size"] for e in ev if e["qr"] == "R" and e["opcode"] == "QUERY")
check("top zones with --zones example.com: served zone first, then the guessed root",
      [{"zone": "example.com", "served": True, "queries": 5, "response_bytes": resp_bytes,
        "nxdomain": 1, "refused": 1},
       {"zone": ".", "served": False, "queries": 1, "response_bytes": 0, "nxdomain": 0, "refused": 0}],
      s["top_zones"])
check("zones_known reports the list", 1, s["zones_known"])
s = run_tool(raw, "--zones", "none")[2]
check("--zones none: names grouped by their last two labels, not served",
      [("example.com", False, 5), (".", False, 1)], [(z["zone"], z["served"], z["queries"]) for z in s["top_zones"]])
check("largest response and DNS byte totals", (True, True),
      (s["bandwidth"]["largest_response"] == max(e["size"] for e in ev if e["qr"] == "R"),
       s["bandwidth"]["dns_bytes"]["response"] == sum(e["size"] for e in ev if e["qr"] == "R")))

zm = dt.ZoneMap(["Example.com.", "sub.example.com", "212.75.103.in-addr.arpa"])
check("ZoneMap: longest served zone wins", ("sub.example.com", True), zm.zone_of("a.b.sub.example.com"))
check("ZoneMap: the zone apex itself", ("example.com", True), zm.zone_of("example.com"))
check("ZoneMap: reverse zone", ("212.75.103.in-addr.arpa", True), zm.zone_of("5.212.75.103.in-addr.arpa"))
check("ZoneMap: unknown reverse name keeps three labels", ("103.in-addr.arpa", False),
      zm.zone_of("9.9.103.in-addr.arpa"))
check("ZoneMap: unknown name keeps two labels", ("example.org", False), zm.zone_of("www.example.org"))
check("ZoneMap: root", (".", False), zm.zone_of("."))

st = dt.Stats()
for ts, d, n in ((100.2, "in", 100), (100.7, "out", 300), (101.5, "in", 50), (103.1, "out", 10)):
    st.add_wire(ts, "UDP4", d, n)
check("peak second in bit/s (in, out, both)", (800, 2400, 3200), st.peak(104))
check("rate over 4 complete seconds", (300.0, 620.0), st.bandwidth(4, 104))
check("rate over the last complete second only", (800.0, 2400.0), st.bandwidth(1, 101.9))

# ------------------------------------------------------------ bandwidth by type

def expected_by_type(traffic, port=53):
    """IP bytes and packets per message type, worked out independently: each
    decoded packet counts whole under its type; the rest under "(no DNS)"."""
    out, wire = {}, expected_wire([p for p, _ in traffic], port)
    for p, e in traffic:
        if not e:
            continue
        l4 = p[(p[0] & 0x0F) * 4:] if p[0] >> 4 == 4 else p[40:]
        d = "in" if struct.unpack("!H", l4[2:4])[0] == port else "out"
        row = out.setdefault(e[2], {"in_bytes": 0, "out_bytes": 0, "in_packets": 0, "out_packets": 0})
        row[d + "_bytes"] += len(p)
        row[d + "_packets"] += 1
    rest = {"in_bytes": wire["to_port"]["bytes"], "out_bytes": wire["from_port"]["bytes"],
            "in_packets": wire["to_port"]["packets"], "out_packets": wire["from_port"]["packets"]}
    for row in out.values():
        for k in rest:
            rest[k] -= row[k]
    out[dt.NO_DNS] = rest
    return out


want_types = expected_by_type(TRAFFIC)
for desc, path in (("raw IP", raw), ("Ethernet with padding and VLAN", eth)):
    s = run_tool(path, "--zones", "none")[2]
    check("bandwidth by type, %s: IP bytes and packets per type, the rest under (no DNS)" % desc,
          want_types, s["bandwidth"]["by_type"])
check("bandwidth by type: SYN, SYN-ACK and the continuation segment are the (no DNS) part", (1, 2),
      (want_types[dt.NO_DNS]["in_packets"], want_types[dt.NO_DNS]["out_packets"]))
check("bandwidth by type adds up to the port totals", True,
      sum(r["in_bytes"] + r["out_bytes"] for r in s["bandwidth"]["by_type"].values())
      == s["bandwidth"]["to_port"]["bytes"] + s["bandwidth"]["from_port"]["bytes"])
check("bandwidth by type is in the text summary", True,
      "Bandwidth by type: " in subprocess.run([sys.executable, TOOL, "--pcap", raw, "--dump"],
                                               capture_output=True, text=True).stdout)

st = dt.Stats()
for ts, t, d, n in ((100.2, "A", "in", 60), (100.3, "A", "out", 140), (100.9, "TXT", "in", 70),
                    (101.1, "TXT", "out", 1400), (101.4, "A", "in", 60), (102.5, "TXT", "out", 1400)):
    st.add_wire(ts, "UDP4", d, n)
    st.add_type_wire(ts, t, d, n)
st.add_wire(101.6, "TCP4", "in", 52)        # a bare ACK: port traffic with no message
rates = {r[0]: r[1:] for r in st.type_rates(2, 102)}       # seconds 100 and 101
check("type rates over 2 complete seconds: q/s, in and out bit/s, peak second bit/s",
      {"TXT": (0.5, 280.0, 5600.0, 11200), "A": (1.0, 480.0, 560.0, 1600), dt.NO_DNS: (0.0, 208.0, 0.0, None)},
      rates)
check("type rates: busiest type first, (no DNS) last", ["TXT", "A", dt.NO_DNS], [r[0] for r in st.type_rates(2, 102)])
check("type rates: a type idle in the window is left out", ["TXT"], [r[0] for r in st.type_rates(1, 103)])
check("type totals: most bytes first", [("TXT", 70, 2800, 1, 2), ("A", 120, 140, 2, 1), (dt.NO_DNS, 52, 0, 1, 0)],
      st.type_totals())
st.reset()
check("r resets the bandwidth by type", ([], []), (st.type_totals(), st.type_rates(10, 200)))

# ------------------------------------------------------------ F2: saving the screen

check("--page bytes is accepted", "bytes", dt.parse_args(["--page", "bytes"]).page)
check("escape sequences for F2 from xterm, PuTTY/rxvt and the Linux console", ["F2", "F2", "F2", "esc", None],
      [dt.escape_key(s) for s in ("OQ", "[12~", "[[B", "", "OS")])
check("escape sequences end at their final byte", [False, False, True, False, False, True, True],
      [dt.escape_complete(s) for s in ("O", "[1", "[12~", "[[", "[2", "[[B", "[A")])
sd = tempfile.mkdtemp(prefix="dnstraf-save.")
p1 = dt.save_text(sd, "stats", "screen one\n", when=1765280000)
p2 = dt.save_text(sd, "stats", "screen two\n", when=1765280000)
check("the saved screen is named after the page and the time, and a second save the same second "
      "gets its own file", (True, True, "screen one\n", "screen two\n"),
      (os.path.basename(p1).startswith("dnstraf-stats-") and p1.endswith(".txt"), p2.endswith("-2.txt"),
       open(p1, encoding="utf-8").read(), open(p2, encoding="utf-8").read()))
victim = os.path.join(sd, "victim")
with open(victim, "w") as f:
    f.write("keep me")
stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(1765280100))
try:
    os.symlink(victim, os.path.join(sd, "dnstraf-abuse-%s.txt" % stamp))
    linked = True
except (OSError, NotImplementedError):
    linked = False                      # Windows without the symlink privilege
if linked:
    p3 = dt.save_text(sd, "abuse", "screen\n", when=1765280100)
    check("a symlink where the screen would go is neither followed nor overwritten", ("keep me", True),
          (open(victim).read(), p3.endswith("-2.txt") and not os.path.islink(p3)))
p = subprocess.run([sys.executable, TOOL, "--pcap", raw, "--save-dir", os.path.join(sd, "missing")],
                   capture_output=True, text=True)
check("--save-dir must be a directory", (1, True), (p.returncode, "is not a directory" in p.stderr))

st = dt.Stats()
for i in range(120000):          # forged responses, every one a new name, no queries at all
    st.add(dt.Event(1000.0 + i / 1000.0, "UDP4", "192.0.2.53", 53, "198.51.100.7", 4000, True, 0, 1,
                    "x.n%d.org" % i, 3, 60, ()))
check("forged responses can't grow the per-zone tables past the cap", (True, True, 0),
      (len(st.zone_out) <= st.CAP, len(st.zone_rc) <= st.CAP, len(st.zones)))
for i in range(120000):          # a scan: every query a new name
    st.add(dt.Event(2000.0 + i / 1000.0, "UDP4", "198.51.100.%d" % (i % 250), 4000, "192.0.2.53", 53,
                    False, 0, 1, "y.m%d.net" % i, 0, 40, ()))
check("a random-name scan keeps names, clients and zones bounded", True,
      max(len(st.names), len(st.zones), len(st.clients)) <= st.CAP + 5000)

# ------------------------------------------------------------ response times

def pcap_ts(frames):
    """Raw-IP pcap with explicit timestamps: [(seconds, ip packet)]."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    for ts, f in frames:
        sec = int(ts)
        out += struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(f), len(f)) + f
    return out


T0 = 1765400000.0
lat_frames = [
    (T0 + 0.000, U(C4, 41000, S4, 53, query("a.example.com", 1, qid=11))),
    (T0 + 0.002, U(S4, 53, C4, 41000, response("a.example.com", 1, qid=11, answers=[A_RDATA]))),   # 2 ms
    (T0 + 0.010, U(C6, 41001, S6, 53, query("b.example.com", 28, qid=12))),
    (T0 + 0.0105, U(S6, 53, C6, 41001, response("b.example.com", 28, qid=12))),                     # 0.5 ms
    (T0 + 0.020, T(C4, 41002, S4, 53, query("c.example.com", 16, qid=13))),
    (T0 + 0.030, T(S4, 53, C4, 41002, response("c.example.com", 16, qid=13))),                      # 10 ms
    (T0 + 0.040, U(S4, 53, C4, 41003, response("d.example.com", 1, qid=99))),                       # no query seen
    (T0 + 0.050, U(C4, 41004, S4, 53, query("e.example.com", 1, qid=14))),                          # never answered
    (T0 + 1.000, U(C4, 41005, S4, 53, query("f.example.com", 1, qid=15))),                          # retransmitted:
    (T0 + 2.000, U(C4, 41005, S4, 53, query("f.example.com", 1, qid=15))),
    (T0 + 2.0003, U(S4, 53, C4, 41005, response("f.example.com", 1, qid=15))),                      # 0.3 ms
    (T0 + 2.010, U(C4, 41006, S4, 53, query("g.example.com", 1, qid=16))),
    (T0 + 2.011, U(S4, 53, C4, 41006, response("g.example.com", 28, qid=16))),                      # wrong type
    (T0 + 9.000, U(C4, 41007, S4, 53, query("h.example.com", 1, qid=17))),                          # moves time on
]
lp = os.path.join(tmp, "latency.pcap")
with open(lp, "wb") as f:
    f.write(pcap_ts(lat_frames))
rc, ev, s, err = run_tool(lp, "--zones", "none")
got = [(e["qname"], e["latency_ms"]) for e in ev if e["qr"] == "R"]
check("response times on each response, exact to the microsecond",
      [("a.example.com", 2.0), ("b.example.com", 0.5), ("c.example.com", 10.0), ("d.example.com", None),
       ("f.example.com", 0.3), ("g.example.com", None)],
      [(n, None if l is None else round(l, 3)) for n, l in got])
L = s["latency"]
check("answered, unanswered (timed out) and unmatched counts", (4, 2, 2),
      (L["answered"], L["unanswered"], L["unmatched_responses"]))
check("max and mean are exact", (10.0, 3.2), (L["max_ms"], round(L["mean_ms"], 3)))
check("p50 is within one histogram bucket (12%) above the true median", True, 0.5 <= L["p50_ms"] <= 2.0 * 1.13)
check("percentiles never exceed the maximum", True, L["p99_ms"] <= L["max_ms"])
check("by protocol", {"UDP4": 2, "UDP6": 1, "TCP4": 1}, {p: v["answered"] for p, v in L["by_proto"].items() if v["answered"]})
check("slowest first", ["c.example.com", "a.example.com"], [x["qname"] for x in L["slowest"][:2]])
p = subprocess.run([sys.executable, TOOL, "--pcap", lp, "--dump", "--zones", "none"], capture_output=True, text=True)
check("--dump shows the response time on responses", True, p.stdout.splitlines()[1].endswith(" 2.00ms"))
check("response-time units", ("0.21ms", "12.3ms", "456ms", "1.25s"),
      (dt.fmt_ms(0.00021), dt.fmt_ms(0.0123), dt.fmt_ms(0.456), dt.fmt_ms(1.25)))

lat = dt.Latency()                  # the pending table can't grow without bound
lat.MAX_PENDING = 1000
for i in range(5000):
    lat.query(dt.Event(T0, "UDP4", C4, 1000 + i, S4, 53, False, 0, 1, "x.example", 0, 30, (), i))
check("unanswered queries are capped and counted", (1000, 4000), (len(lat.pending), sum(lat.unanswered.values())))

# ------------------------------------------------------------ abuse detection

def scenario():
    """Two minutes of an authoritative server under several kinds of abuse at once."""
    fr, t = [], T0 + 100
    victim, flooder, scanner, normal = "198.51.100.66", "203.0.113.77", "192.0.2.200", "198.51.100.10"
    for i in range(40):                       # ANY queries "from" a spoofed victim, ~40x amplified
        q = query("example.com", 255, qid=i)
        fr += [(t + i * 1.0, U(victim, 5000 + i, S4, 53, q)),
               (t + i * 1.0 + 0.001, U(S4, 53, victim, 5000 + i, response("example.com", 255, qid=i,
                                                                          answers=[b"\x00" * 300] * 4)))]
    for i in range(3600):                     # one address at 60 queries/s for a minute
        fr += [(t + i / 60.0, U(flooder, 6000 + i % 1000, S4, 53, query("www.example.com", 1, qid=i)))]
    for i in range(120):                      # random subdomains of a served zone, all NXDOMAIN
        n = "r%07d.example.com" % (i * 7919)
        fr += [(t + i * 0.4, U(normal, 7000 + i, S4, 53, query(n, 1, qid=i))),
               (t + i * 0.4 + 0.001, U(S4, 53, normal, 7000 + i, response(n, 1, rcode=3, qid=i)))]
    for i in range(30):                       # someone asking for zones we don't serve
        n = "victim%d.example.org" % i
        fr += [(t + i, U(scanner, 8000 + i, S4, 53, query(n, 1, qid=i))),
               (t + i + 0.001, U(S4, 53, scanner, 8000 + i, response(n, 1, rcode=5, aa=False, qid=i)))]
    for i in range(50):                       # an ordinary resolver, ordinary answers
        fr += [(t + i, U("198.51.100.11", 9000 + i, S4, 53, query("mail.example.com", 1, qid=i))),
               (t + i + 0.001, U(S4, 53, "198.51.100.11", 9000 + i, response("mail.example.com", 1, qid=i,
                                                                             answers=[A_RDATA])))]
    return sorted(fr, key=lambda f: f[0])


ap = os.path.join(tmp, "abuse.pcap")
with open(ap, "wb") as f:
    f.write(pcap_ts(scenario()))
abuse_args = ("--zones", "example.com", "--abuse", "amplify_bytes=20000")
rc, ev, s, err = run_tool(ap, *abuse_args)
active = {(f["kind"], f["who"]) for f in s["abuse"]["active"]}
check("abuse: every kind found, with the right culprit",
      {("AMPLIFY", "198.51.100.66"), ("ANY", "198.51.100.66"), ("FLOOD", "203.0.113.77"),
       ("RANDOM", "example.com"), ("SCANNER", "192.0.2.200")}, active)
check("abuse: the ordinary resolver is not flagged", False, any("198.51.100.11" in w for _k, w in active))
check("abuse: severities", {"AMPLIFY": "high", "ANY": "medium", "FLOOD": "high", "RANDOM": "high", "SCANNER": "info"},
      {f["kind"]: f["severity"] for f in s["abuse"]["active"]})
p = subprocess.run([sys.executable, TOOL, "--pcap", ap, "--json", "--zones", "example.com", "--abuse",
                    "amplify_bytes=20000"], capture_output=True, text=True)
alerts = [json.loads(l)["alert"] for l in p.stdout.splitlines() if l.startswith('{"alert"')]
check("abuse: one alert line per finding, as it starts", 5, len(alerts))
check("abuse: --abuse thresholds are applied", 20000, s["abuse"]["limits"]["amplify_bytes"])
s2 = run_tool(ap, "--zones", "example.com")[2]
check("abuse: with the default 100 KiB floor, the 40-query ANY burst is not amplification", False,
      any(f["kind"] == "AMPLIFY" for f in s2["abuse"]["active"]))
p = subprocess.run([sys.executable, TOOL, "--pcap", ap, "--dump", "--abuse", "nope=1"], capture_output=True, text=True)
check("abuse: an unknown --abuse key is refused", (1, True), (p.returncode, "unknown setting" in p.stderr))
check("abuse: a flood gets a block rule for the right address family; amplification gets no block", (True, True, True),
      ("ip6 saddr 2001:db8::66" in dt.Abuse.suggestion({"kind": "FLOOD", "who": "2001:db8::66"}),
       "ip saddr 203.0.113.7 " in dt.Abuse.suggestion({"kind": "FLOOD", "who": "203.0.113.7"}),
       "spoofed" in dt.Abuse.suggestion({"kind": "AMPLIFY", "who": "2001:db8::66"})
       and "nft" not in dt.Abuse.suggestion({"kind": "AMPLIFY", "who": "2001:db8::66"})))

w = dt.Window(10, 1, cap=100)               # running totals age out and the key table is capped
for i in range(300):
    w.add(T0 + i * 0.1, "k%d" % i, 0)
check("abuse window: old seconds age out, keys capped at 100 (+ other)", True,
      len(w.tot) <= 101 and sum(v[0] for v in w.tot.values()) <= 110)

zf = os.path.join(tmp, "zones.txt")
with open(zf, "w") as f:
    f.write("# served here\nexample.com\n\nexample.net  extra words ignored\n")
check("--zones @FILE and comma lists", (["example.com", "example.net"], ["a.example", "b.example"]),
      (dt.load_zones("@" + zf), dt.load_zones("a.example,b.example")))
check("byte and rate units", ("512 B", "1.5 KiB", "2.0 MiB", "999 bit/s", "1.5 kbit/s", "2.5 Mbit/s"),
      (dt.fmt_bytes(512), dt.fmt_bytes(1536), dt.fmt_bytes(2 << 20), dt.fmt_bps(999), dt.fmt_bps(1500),
       dt.fmt_bps(2.5e6)))
p = subprocess.run([sys.executable, TOOL, "--pcap", raw, "--dump", "--zones", "example.com"],
                   capture_output=True, text=True)
lines_ = p.stdout.splitlines()
bw_line = next((l for l in lines_ if l.startswith("Bandwidth: ")), "")
check("text summary has bandwidth and top zones", (True, True),
      (bw_line.startswith("Bandwidth: in %s (%d packets), out " % (dt.fmt_bytes(want["to_port"]["bytes"]),
                                                                    want["to_port"]["packets"])),
       lines_[-1].startswith("Top zones: example.com 5 (83.3%), *. 1")))

# ------------------------------------------------------------ DNS parser edge cases

d = dt.parse_dns(response("a.example", 1, answers=[A_RDATA] * 3, do=True))
check("compressed answers are skipped to reach OPT", ("do" in d["flags"], d["rcode"]), (True, 0))
loop = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
try:
    dt.parse_dns(loop)
    check("a compression loop is rejected", "ValueError", "no error")
except ValueError:
    check("a compression loop is rejected", True, True)
cut = response("example.com", 1, answers=[A_RDATA], do=True)[:-15]
check("a cut-off response still yields the question", ("example.com", 1), (dt.parse_dns(cut)["qname"], dt.parse_dns(cut)["qtype"]))
check("control characters in names are masked", "a?b.example", dt.parse_dns(query("a\x07b.example", 1))["qname"])

# ------------------------------------------------------------ BPF program

def bpf_run(insns, pkt):
    """Minimal classic-BPF interpreter for the opcodes dnstraf uses."""
    A = X = pc = 0
    while True:
        code, jt, jf, k = insns[pc]
        pc += 1
        if code in (0x30, 0x28, 0x48):              # ldb [k], ldh [k], ldh [x+k]
            off = k + (X if code == 0x48 else 0)
            size = 1 if code == 0x30 else 2
            if off + size > len(pkt):
                return 0                            # the kernel drops on out-of-bounds loads
            A = pkt[off] if size == 1 else struct.unpack("!H", pkt[off:off + 2])[0]
        elif code == 0xB1:                          # ldxb 4*([k]&0xf)
            if k >= len(pkt):
                return 0
            X = (pkt[k] & 0x0F) * 4
        elif code == 0x74:                          # rsh #k
            A >>= k
        elif code == 0x15:                          # jeq #k
            pc += jt if A == k else jf
        elif code == 0x45:                          # jset #k
            pc += jt if A & k else jf
        elif code == 0x06:                          # ret #k
            return k
        else:
            raise AssertionError("unexpected BPF opcode %#x" % code)


prog = dt.bpf_assemble(dt.bpf_program(53))
cases = [
    ("UDP/IPv4 query to 53", U(C4, 40000, S4, 53, query("x.example", 1)), True),
    ("UDP/IPv4 response from 53", U(S4, 53, C4, 40000, response("x.example", 1)), True),
    ("UDP/IPv6 query to 53", U(C6, 40000, S6, 53, query("x.example", 28)), True),
    ("TCP/IPv4 segment to 53", T(C4, 40000, S4, 53, query("x.example", 16)), True),
    ("TCP/IPv6 segment from 53", T(S6, 53, C6, 40000, response("x.example", 15)), True),
    ("TCP/IPv4 SYN to 53", T(C4, 40000, S4, 53, flags=0x02), True),
    ("UDP/IPv4 to port 123", U(C4, 40000, S4, 123, b"\x00" * 48), False),
    ("TCP/IPv6 to port 22", T(C6, 40000, S6, 22, b"ssh"), False),
    ("ICMP", ip4(C4, S4, 1, b"\x08\x00" + b"\x00" * 30), False),
    ("IPv4 later fragment", ip4(C4, S4, 17, b"\x00\x35\x00\x35" + b"\x00" * 30, frag=0x0010), False),
    ("IPv4 with options, UDP to 53",
     b"\x46" + ip4(C4, S4, 17, b"")[1:20] + b"\x01\x01\x01\x01" + udp(40000, 53, query("x.example", 1)), True),
    ("ARP-shaped frame", b"\x00\x01\x08\x00\x06\x04" + b"\x00" * 22, False),
    ("runt", b"\x45\x00", False),
]
for desc, pkt, want in cases:
    check("BPF: %s %s" % (desc, "accepted" if want else "dropped"), want, bpf_run(prog, pkt) > 0)
check("BPF: --port 5353 accepts 5353 and drops 53", (True, False),
      (bpf_run(dt.bpf_assemble(dt.bpf_program(5353)), U(C4, 1, S4, 5353, b"x" * 20)) > 0,
       bpf_run(dt.bpf_assemble(dt.bpf_program(5353)), U(C4, 1, S4, 53, b"x" * 20)) > 0))
check("BPF: program fits the kernel limit", True, len(prog) < 4096)

# ------------------------------------------------------------ review fixes (0.5.1)

# M1, L4: --abuse values that would crash the window or switch a check off are refused
for spec, msg in (("window=0", "at least 1 second"), ("window=0.5", "at least 1 second"),
                  ("window=-5", "0 or more"), ("window=inf", "0 or more"), ("qps=nan", "0 or more"),
                  ("amplify=inf", "0 or more"), ("any=-1", "0 or more"), ("qps=abc", "needs a number")):
    p = subprocess.run([sys.executable, TOOL, "--pcap", ap, "--dump", "--abuse", spec], capture_output=True, text=True)
    check("--abuse %s is refused with a message, no traceback" % spec, (1, True, False),
          (p.returncode, msg in p.stderr, "Traceback" in p.stderr))
check("--abuse window=1.5 is accepted (whole seconds)", 1, dt.parse_abuse("window=1.5")["window"])
rc, _ev, s, err = run_tool(ap, "--zones", "example.com", "--abuse", "window=1")
check("--abuse window=1 runs the abuse scenario cleanly", (0, ""), (rc, err.strip()))
ab = dt.Abuse(dict(dt.ABUSE_DEFAULTS, window=0))     # built directly, past parse_abuse()
ab.add(dt.Event(T0, "UDP4", C4, 1000, S4, 53, False, 0, 1, "x.example", 0, 30, (), 1), ("example", False))
check("Abuse with window 0 from another caller still adds without an IndexError", 1, ab.clients.span)

# L1: a TCP data offset under 5 is not DNS, and the header must not be read as a query
seg = bytearray(tcp(40000, 53, query("example.com", 1)))
seg[4:12] = bytes(8)                            # seq and ack 0: read as flags 0 and QDCOUNT 0
seg[12] = 0                                     # data offset 0
bad_tcp = os.path.join(tmp, "tcp-doff0.pcap")
with open(bad_tcp, "wb") as f:
    f.write(pcap(101, [ip4(C4, S4, 6, bytes(seg))]))
rc, ev, s, err = run_tool(bad_tcp)
check("TCP data offset 0: no event, counted as undecoded", (0, [], 0, {"TCP4": 1}),
      (rc, ev, s["total_queries"], s["undecoded"]))

# L2: --seconds counts capture time when replaying a pcap
rc, ev, s, err = run_tool(lp, "--zones", "none", "--seconds", "1")
check("--pcap --seconds 1 stops after the first second of capture time", (0, 8, 8),
      (rc, len(ev), sum(1 for _ts, _f in lat_frames if _ts - lat_frames[0][0] < 1)))
rc, ev, s, err = run_tool(lp, "--zones", "none", "--seconds", "2.0105")
check("--pcap --seconds 2.0105 keeps the packets before that point", 12, len(ev))

# L3: a response with no question section (QDCOUNT 0) still pairs with its query
noq = struct.pack("!HHHHHH", 21, 0x8001, 0, 0, 0, 0)            # FORMERR, header only
nq_frames = [(T0, U(C4, 42000, S4, 53, query("q.example.com", 1, qid=21))),
             (T0 + 0.001, U(S4, 53, C4, 42000, noq)),
             (T0 + 0.010, U(C4, 42001, S4, 53, query("r.example.com", 1, qid=22))),
             (T0 + 0.020, U(S4, 53, C4, 42001, struct.pack("!HHHHHH", 23, 0x8001, 0, 0, 0, 0))),  # other ID
             (T0 + 9.0, U(C4, 42002, S4, 53, query("s.example.com", 1, qid=24)))]
nqp = os.path.join(tmp, "noquestion.pcap")
with open(nqp, "wb") as f:
    f.write(pcap_ts(nq_frames))
rc, ev, s, err = run_tool(nqp, "--zones", "none")
L = s["latency"]
check("a header-only FORMERR pairs on the ID: answered, 1 ms, query's name in the slowest list",
      (1, 1.0, 1, 1, "q.example.com"),
      (L["answered"], L["max_ms"], L["unmatched_responses"], L["unanswered"], (L["slowest"] or [{}])[0].get("qname")))
lat = dt.Latency()
for i in range(3000):
    lat.query(dt.Event(T0 + i * 0.01, "UDP4", C4, 1000 + i % 7, S4, 53, False, 0, 1, "x%d.example" % i, 0, 30, (), i % 50))
check("the ID index stays in step with the pending table as queries time out",
      (len(lat.pending), True), (sum(len(v) for v in lat.by_id.values()), len(lat.by_id) <= len(lat.pending)))

# L5: files that can't be opened give a message, not a traceback
for desc, extra, msg in (("--pcap of a missing file", ["--pcap", os.path.join(tmp, "nope.pcap")], "No such file"),
                         ("--log into a directory", ["--pcap", lp, "--log", tmp], "Is a directory"),
                         ("--log under a missing directory", ["--pcap", lp, "--log", os.path.join(tmp, "no", "x.tsv")],
                          "No such file")):
    p = subprocess.run([sys.executable, TOOL, "--dump"] + extra, capture_output=True, text=True)
    check("%s: exit 1 with a message, no traceback" % desc, (1, True, False),
          (p.returncode, p.stderr.startswith("dnstraf: ") and msg in p.stderr, "Traceback" in p.stderr))

# L6: a reader that stops early (| head -1) ends dnstraf quietly
p = subprocess.run("%s %s --pcap %s --dump | head -1" % (sys.executable, TOOL, ap), shell=True,
                   capture_output=True, text=True)
check("--dump | head -1: one line, nothing on standard error", (1, ""), (len(p.stdout.splitlines()), p.stderr))

# L7: server to server on port 53 at both ends: the QR bit gives the direction
both = [U(S4, 53, "198.51.100.7", 53, query("example.com", 6)),
        U("198.51.100.7", 53, S4, 53, response("example.com", 6)),
        T(S4, 53, "198.51.100.7", 53, query("example.com", 252)),
        T("198.51.100.7", 53, S4, 53, response("example.com", 252))]
check("both ports 53: queries count in, responses out (UDP and TCP)",
      [("UDP4", "in"), ("UDP4", "out"), ("TCP4", "in"), ("TCP4", "out")],
      [dt.wire_info(p_, 53)[:2] for p_ in both])
check("both ports 53, no DNS header to read (bare ACK): in", "in",
      dt.wire_info(T(S4, 53, "198.51.100.7", 53, flags=0x10), 53)[1])
bp = os.path.join(tmp, "both53.pcap")
with open(bp, "wb") as f:
    f.write(pcap(101, both[:2]))
s = run_tool(bp)[2]["bandwidth"]
check("both ports 53: the summary splits the exchange in and out", (1, 1),
      (s["to_port"]["packets"], s["from_port"]["packets"]))

# ------------------------------------------------------------ TCP stream reassembly

def framed(msg):
    return struct.pack("!H", len(msg)) + msg


def S(src, sport, dst, dport, seq, data=b"", flags=0x18):
    """A TCP segment with an explicit sequence number; DATA is sent as is."""
    return T(src, sport, dst, dport, data, flags, framed=False, seq=seq)


def tcp_run(frames, *extra):
    path = os.path.join(tmp, "tcp-%d.pcap" % len(os.listdir(tmp)))
    with open(path, "wb") as f:
        f.write(pcap_ts(frames))
    return run_tool(path, "--zones", "none", *extra)


q1, q2 = framed(query("one.example", 1, qid=31)), framed(query("two.example", 28, qid=32))
big = response("zone.example", 252, qid=33, answers=[b"\x00" * 1200] * 5)        # 6 KiB AXFR answer
bigf = framed(big)
C, Sv = 7000, 90000
frames = [(T0, S(C4, 43000, S4, 53, C, flags=0x02)),                         # SYN
          (T0 + 0.0001, S(S4, 53, C4, 43000, Sv, flags=0x12)),               # SYN-ACK
          (T0 + 0.001, S(C4, 43000, S4, 53, C + 1, q1 + q2)),                # two pipelined queries
          (T0 + 0.002, S(C4, 43000, S4, 53, C + 1, q1 + q2)),                # retransmitted
          (T0 + 0.003, S(C4, 43000, S4, 53, C + 1 + len(q1 + q2), b"\x00")),  # a length prefix split ...
          (T0 + 0.004, S(C4, 43000, S4, 53, C + 2 + len(q1 + q2), framed(query("zone.example", 252, qid=33))[1:])),
          (T0 + 0.005, S(S4, 53, C4, 43000, Sv + 1, framed(response("one.example", 1, qid=31)))),
          (T0 + 0.006, S(S4, 53, C4, 43000, Sv + 1 + len(framed(response("one.example", 1, qid=31))),
                         framed(response("two.example", 28, qid=32))))]
off = Sv + 1 + len(framed(response("one.example", 1, qid=31))) + len(framed(response("two.example", 28, qid=32)))
parts = [bigf[:1400], bigf[1400:2800], bigf[2800:4200], bigf[4200:]]
seqs = [off, off + 1400, off + 2800, off + 4200]
frames += [(T0 + 0.010, S(S4, 53, C4, 43000, seqs[0], parts[0])),          # the AXFR answer, out of order
           (T0 + 0.011, S(S4, 53, C4, 43000, seqs[2], parts[2])),
           (T0 + 0.012, S(S4, 53, C4, 43000, seqs[1], parts[1])),
           (T0 + 0.013, S(S4, 53, C4, 43000, seqs[3], parts[3])),
           (T0 + 0.014, S(C4, 43000, S4, 53, C + 2 + len(q1 + q2) + len(framed(query("zone.example", 252))) - 1,
                          flags=0x11)),                                       # client FIN
           (T0 + 0.015, S(S4, 53, C4, 43000, seqs[3] + len(parts[3]), flags=0x11))]
rc, ev, s, err = tcp_run(frames)
check("TCP: pipelined, split-prefix and out-of-order messages all decode, once each",
      [("Q", "A"), ("Q", "AAAA"), ("Q", "AXFR"), ("R", "A"), ("R", "AAAA"), ("R", "AXFR")],
      [(e["qr"], e["qtype"]) for e in ev])
check("TCP: the 6 KiB answer has its full size and a response time", (len(big), 9.0),
      (ev[5]["size"], round(ev[5]["latency_ms"], 3)))
check("TCP: nothing undecoded, one retransmission, one connection", ({}, {"TCP4": 1}, {"TCP4": 1}),
      (s["undecoded"], s["tcp_retransmitted"], s["tcp_connections"]))
bt = s["bandwidth"]["by_type"]
wire = expected_wire([p for _t, p in frames])
check("TCP: every segment of the AXFR answer counts under AXFR, the split query under AXFR too",
      (4, 1, 2), (bt["AXFR"]["out_packets"], bt["A"]["in_packets"], bt["AXFR"]["in_packets"]))
check("TCP: bandwidth by type still adds up to the port totals", True,
      sum(r["in_bytes"] + r["out_bytes"] for r in bt.values()) == wire["to_port"]["bytes"] + wire["from_port"]["bytes"])

# picked up mid-connection: a continuation can't start a stream, the next message can
mid = [(T0, S(S4, 53, C4, 43001, 5000, bigf[1400:2800])),
       (T0 + 0.01, S(S4, 53, C4, 43001, 6400, framed(response("late.example", 1, qid=40))))]
rc, ev, s, _e = tcp_run(mid)
check("TCP mid-connection: the continuation is undecoded, the next message decodes",
      (["late.example"], {"TCP4": 1}), ([e["qname"] for e in ev], s["undecoded"]))

# a gap that never fills: the partial message is undecoded; after GAP seconds the stream starts over
gap = [(T0, S(C4, 43002, S4, 53, 100, flags=0x02)),
       (T0 + 0.1, S(C4, 43002, S4, 53, 101, bigf[:1000])),
       (T0 + 0.2, S(C4, 43002, S4, 53, 101 + 2000, bigf[2000:3000])),        # 1000 bytes lost before this
       (T0 + 10, S(C4, 43002, S4, 53, 101 + 9000, q1))]
rc, ev, s, _e = tcp_run(gap)
check("TCP gap: the lost message is undecoded, the stream gets back in step", (["one.example"], {"TCP4": 1}),
      ([e["qname"] for e in ev], s["undecoded"]))
rc, ev, s, _e = tcp_run(gap[:3])
check("TCP: a message still incomplete at the end of the capture counts as undecoded", ([], {"TCP4": 1}),
      (ev, s["undecoded"]))

# sequence numbers wrap; RST forgets the stream
wrap = [(T0, S(C4, 43003, S4, 53, 0xFFFFFFF0, flags=0x02)),
        (T0 + 0.1, S(C4, 43003, S4, 53, 0xFFFFFFF1, q1[:10])),
        (T0 + 0.2, S(C4, 43003, S4, 53, (0xFFFFFFF1 + 10) & 0xFFFFFFFF, q1[10:]))]
rc, ev, s, _e = tcp_run(wrap)
check("TCP: a message across the sequence number wrap decodes", (["one.example"], {}),
      ([e["qname"] for e in ev], s["undecoded"]))
rst = [(T0, S(C4, 43004, S4, 53, 100, flags=0x02)), (T0 + 0.1, S(C4, 43004, S4, 53, 101, q1[:10])),
       (T0 + 0.2, S(C4, 43004, S4, 53, 111, flags=0x04))]
rc, ev, s, _e = tcp_run(rst)
check("TCP: RST drops the stream; its partial message is undecoded", ([], {"TCP4": 1}), (ev, s["undecoded"]))

# memory stays bounded however many streams are open or half-sent
ts_ = dt.TcpStreams(53)
ts_.MAX_FLOWS, ts_.MAX_BYTES = 100, 50000
for i in range(1000):
    pkt = S(C4, 20000 + i, S4, 53, 1, bigf[:1000])
    ts_.add(T0 + i * 0.001, dt.decode_l4(pkt), len(pkt))
check("TCP: at most MAX_FLOWS streams and MAX_BYTES buffered", (True, True),
      (len(ts_.flows) <= 100, ts_.bytes <= 50000 and ts_.bytes == sum(f.size() for f in ts_.flows.values())))
ts_.add(T0 + 100, dt.decode_l4(q1 and S(C4, 1, S4, 53, 1, q1)), 60)
check("TCP: streams idle past TIMEOUT are forgotten", 1, len(ts_.flows))
fl = dt.TcpStreams(53)
for i in range(200):                       # out-of-order data past the per-stream cap
    fl.add(T0, dt.decode_l4(S(C4, 1, S4, 53, 1000 + 2000 * (i + 1), b"\x99" * 1000)), 1040)
check("TCP: out-of-order data per stream is capped", True, all(f.ooo_bytes <= fl.MAX_OOO for f in fl.flows.values()))

# ------------------------------------------------------------ Prometheus metrics

import re
import stat
import urllib.error
import urllib.request

mdir = tempfile.mkdtemp(dir=tmp)
mfile = os.path.join(mdir, "dnstraf.prom")
rc, ev, s, err = run_tool(ap, *(abuse_args + ("--metrics-file", mfile)))
text = open(mfile).read()
SAMPLE = re.compile(r'^dnstraf_[a-z_]+(\{([a-z]+="([^"\\]|\\.)*",?)+\})? -?[0-9.e+-]+$')
check("metrics: every line is a comment or a valid sample", [],
      [l for l in text.splitlines() if not l.startswith("# ") and not SAMPLE.match(l)])
fams = re.findall(r"^# TYPE (\S+) (\S+)$", text, re.M)
check("metrics: every family has HELP and TYPE, each once", (True, True),
      (all("# HELP %s " % f in text for f, _k in fams), len(fams) == len(set(fams))))


def mval(text, metric, **labels):
    tot = 0
    for l in text.splitlines():
        m = re.match(r"^(\w+)(?:\{(.*)\})? (\S+)$", l)
        if m and m.group(1) == metric:
            have = dict(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', m.group(2) or ""))
            if all(have.get(k) == v for k, v in labels.items()):
                tot += float(m.group(3))
    return tot


check("metrics: queries and responses add up to the summary",
      tuple(float(sum(sum(v.values()) for v in s[k].values())) for k in ("queries", "responses")),
      (mval(text, "dnstraf_queries_total"), mval(text, "dnstraf_responses_total")))
check("metrics: active abuse findings by kind match the summary",
      sorted(f["kind"] for f in s["abuse"]["active"]),
      sorted(k for k in dt.Abuse.SEVERITY for _ in range(int(mval(text, "dnstraf_abuse_findings", kind=k)))))
check("metrics: response-time count matches answered queries", s["latency"]["answered"],
      mval(text, "dnstraf_response_time_seconds_count"))
check("metrics: no client addresses in the output", False, "203.0.113.77" in text or "198.51.100" in text)
check("metrics: the file is replaced, not left half-written, and readable by others",
      (["dnstraf.prom"], 0o644), (sorted(os.listdir(mdir)), stat.S_IMODE(os.stat(mfile).st_mode)))

odd = [(T0, U(C4, 40001, S4, 53, query("odd.example", 9999, qid=1))),
       (T0 + 0.001, U(S4, 53, C4, 40001, response("odd.example", 9999, rcode=13, qid=1))),
       (T0 + 0.002, U(C4, 40002, S4, 53, query("odd.example", 9998, qid=2)))]
op = os.path.join(tmp, "odd.pcap")
with open(op, "wb") as f:
    f.write(pcap_ts(odd))
rc, ev, s, err = run_tool(op, "--zones", "none", "--metrics-file", mfile)
text = open(mfile).read()
check("metrics: unknown types and rcodes count as \"other\", not one label each",
      (2.0, 1.0, False), (mval(text, "dnstraf_queries_total", type="other"),
                          mval(text, "dnstraf_responses_total", rcode="other"), "TYPE9999" in text))
check("metrics: label values are escaped", 'a\\"b\\\\c\\nd', dt._esc('a"b\\c\nd'))

target = os.path.join(mdir, "target")
with open(target, "w") as f:
    f.write("keep")
link = os.path.join(mdir, "link.prom")
os.symlink(target, link)
dt.write_atomic(link, b"x 1\n")
check("metrics: a symlink at the path is replaced, its target left alone",
      (False, "keep", "x 1\n"), (os.path.islink(link), open(target).read(), open(link).read()))
check("metrics: no temporary files left behind", [], [n for n in os.listdir(mdir) if n.startswith(".")])

rc, ev, s, err = run_tool(op, "--metrics-file", os.path.join(tmp, "missing", "m.prom"))
check("metrics: a file in a missing directory is a clear error at start",
      (1, True, False, []), (rc, err.startswith("dnstraf: --metrics-file "), "Traceback" in err, ev))
for bad in ("abc", "70000", "::1:9100", "host:"):
    rc, ev, s, err = run_tool(op, "--metrics-listen", bad)
    check("metrics: --metrics-listen %s is refused" % bad, (1, True), (rc, err.startswith("dnstraf: --metrics-listen")))
rc, ev, s, err = run_tool(op, "--metrics-interval", "0")
check("metrics: --metrics-interval 0 is refused", (1, True), (rc, "--metrics-interval" in err))
check("metrics: listen specs", [("127.0.0.1", 9100), ("0.0.0.0", 9100), ("::1", 9100), ("192.0.2.1", 80)],
      [dt.parse_listen(x) for x in ("9100", ":9100", "[::1]:9100", "192.0.2.1:80")])

with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
st = dt.Stats()
m = dt.Metrics(listen="127.0.0.1:%d" % port, interval=10)
m.tick(st, time.time(), force=True)
r = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=5)
body = r.read()
check("metrics: the HTTP endpoint serves the text", (200, True, m.body),
      (r.status, r.headers["Content-Type"].startswith("text/plain; version=0.0.4"), body))
try:
    urllib.request.urlopen("http://127.0.0.1:%d/other" % port, timeout=5)
    code = 200
except urllib.error.HTTPError as e:
    code = e.code
check("metrics: other paths get 404", 404, code)
before = m.body
m.tick(st, time.time())
check("metrics: renders only when the interval is up", True, m.body is before)
m.close()
with socket.socket() as probe:
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe.bind(("127.0.0.1", port))      # the port is free again after close()
    probe.listen(1)
    try:
        dt.Metrics(listen="127.0.0.1:%d" % port)
        bound = "no error"
    except SystemExit as e:
        bound = str(e).split(":")[0] + ":" + str(e).split(":")[1]
check("metrics: a port in use is a clear error", "dnstraf: --metrics-listen 127.0.0.1", bound)

# ------------------------------------------------------------ abuse hook and syslog

hook = os.path.join(tmp, "hook.py")
with open(hook, "w") as f:
    f.write("#!%s\nimport json, os, sys\n"
            "with open(sys.argv[1], 'a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv[2:], 'env': {k: v for k, v in os.environ.items()"
            " if k.startswith('DNSTRAF_')}}) + '\\n')\n" % sys.executable)
os.chmod(hook, 0o755)
hlog = os.path.join(tmp, "hook.log")
pwned = os.path.join(tmp, "pwned")
rc, ev, s, err = run_tool(ap, *(abuse_args + ("--on-abuse", "%s %s ; touch %s $(touch %s)" % (hook, hlog, pwned, pwned))))
runs = [json.loads(l) for l in open(hlog)]
check("hook: one run per finding that started", sorted("start " + f["kind"] for f in s["abuse"]["active"]),
      sorted(r["env"]["DNSTRAF_EVENT"] + " " + r["env"]["DNSTRAF_KIND"] for r in runs))
check("hook: no shell: ; and $( ) reach the command as plain words, nothing runs",
      (True, False), (all(r["argv"] == [";", "touch", pwned, "$(touch", pwned + ")"] for r in runs),
                      os.path.exists(pwned)))
fl = next(r["env"] for r in runs if r["env"]["DNSTRAF_KIND"] == "FLOOD")
check("hook: the details are in the environment", ("203.0.113.77", "high", True, "", "0"),
      (fl["DNSTRAF_WHO"], fl["DNSTRAF_SEVERITY"], "queries/s" in fl["DNSTRAF_EVIDENCE"], fl["DNSTRAF_ENDED"],
       fl["DNSTRAF_HELD"]))
check("hook: a clean run says nothing on stderr", "", err)
rc, ev, s, err = run_tool(op, "--on-abuse", "/nonexistent/hook")
check("hook: a command that doesn't exist is a clear error at start", (1, True), (rc, "not found" in err))
rc, ev, s, err = run_tool(op, "--on-abuse", "'unclosed")
check("hook: bad quoting is a clear error", (1, True), (rc, err.startswith("dnstraf: --on-abuse")))
check("hook: control characters and NUL never reach the environment", "a?b?c?d", dt._env_text("a\nb\x00c\x1bd"))


class FakeSyslog:
    LOG_WARNING, LOG_NOTICE, LOG_INFO = 4, 5, 6

    def __init__(self):
        self.lines = []

    def syslog(self, prio, msg):
        self.lines.append((prio, msg))


def finding(kind, who, first, **kw):
    f = {"kind": kind, "who": who, "severity": dt.Abuse.SEVERITY[kind], "first": first, "last": first,
         "evidence": "e", "score": 1}
    f.update(kw)
    return f


n = dt.Notifier()
n.syslog = FakeSyslog()
q = __import__("collections").deque()
f1 = finding("FLOOD", "192.0.2.1", 0)
for t, change in ((0, ("start", f1)), (70, ("end", dict(f1, ended=70))), (100, ("start", finding("FLOOD", "192.0.2.1", 100))),
                  (170, ("end", finding("FLOOD", "192.0.2.1", 100, ended=170))),
                  (110, ("start", finding("SCANNER", "192.0.2.2", 110))),
                  (400, ("start", finding("FLOOD", "192.0.2.1", 400)))):
    q.append(change)
    n.handle(q, t)
check("syslog: repeats of a finding within HOLD seconds are held back, then counted",
      [(4, "abuse start: FLOOD 192.0.2.1 (high): e"), (4, "abuse end: FLOOD 192.0.2.1 (high): e"),
       (6, "abuse start: SCANNER 192.0.2.2 (info): e"),
       (4, "abuse start: FLOOD 192.0.2.1 (high): e [1 repeats not reported]")], n.syslog.lines)

n = dt.Notifier(cmd="%s -c 'import time; time.sleep(5)'" % sys.executable)
n.TIMEOUT = 0.3
q = __import__("collections").deque(("start", finding("FLOOD", "192.0.2.%d" % i, 0)) for i in range(250))
t0 = time.monotonic()
n.handle(q, 0)
spent = time.monotonic() - t0
check("hook: handing over 250 findings doesn't wait for commands", True, spent < 2)
check("hook: at most MAX_RUNNING at once, the queue is bounded, the rest dropped and counted",
      (4, 196, 50), (len(n.running), len(n.queue), n.dropped))
time.sleep(0.5)
n.queue.clear()
n.tick()
check("hook: a command running past TIMEOUT is killed and counted as failed", (0, 4),
      (len(n.running), n.failed))
ab = dt.Abuse()
check("abuse: the list of new findings is bounded when nothing reads it", (1000, 1000),
      (ab.new.maxlen, ab.changes.maxlen))

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)

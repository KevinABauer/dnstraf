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


def tcp(sport, dport, payload=b"", flags=0x18, framed=True):
    data = (struct.pack("!H", len(payload)) + payload) if (payload and framed) else payload
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0) + data


def is6(a):
    return ":" in a


def U(src, sport, dst, dport, payload):
    l4 = udp(sport, dport, payload)
    return ip6(src, dst, 17, l4) if is6(src) else ip4(src, dst, 17, l4)


def T(src, sport, dst, dport, payload=b"", flags=0x18, framed=True):
    l4 = tcp(sport, dport, payload, flags, framed)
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
tail = p.stdout.splitlines()[-2:]
check("text summary ends with bandwidth and top zones", (True, True),
      (tail[0].startswith("Bandwidth: in %s (%d packets), out " % (dt.fmt_bytes(want["to_port"]["bytes"]),
                                                                   want["to_port"]["packets"])),
       tail[1].startswith("Top zones: example.com 5 (83.3%), *. 1")))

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

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)

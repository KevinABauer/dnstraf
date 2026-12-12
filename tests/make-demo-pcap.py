#!/usr/bin/env python3
"""Write a demo capture (classic pcap, raw IP) of an authoritative server's DNS
traffic: a few minutes of queries and responses for example.com, example.net
and a reverse zone, plus the usual background of queries for zones the server
doesn't serve. Only documentation addresses (RFC 5737, RFC 3849) and example
names are used, so the result is safe to publish. It is deterministic.

    python3 tests/make-demo-pcap.py demo.pcap
    dnstraf -r demo.pcap --zones example.com,example.net,2.0.192.in-addr.arpa

The README screenshots are this capture replayed.
"""
import random
import socket
import struct
import sys

SERVER4, SERVER6 = "192.0.2.53", "2001:db8::53"
CLIENTS4 = ["198.51.100.%d" % i for i in (7, 23, 42, 77, 101, 150, 199, 230)] + \
           ["203.0.113.%d" % i for i in (5, 9, 64, 88)]
CLIENTS6 = ["2001:db8:%x::%x" % (i, j) for i, j in ((10, 1), (11, 7), (12, 0x53), (20, 0xbeef))]
TYPES = {"A": 1, "NS": 2, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
         "DS": 43, "DNSKEY": 48, "HTTPS": 65, "CAA": 257, "ANY": 255}
SERVED = {   # name: (types asked for, relative weight)
    "example.com": (["A", "AAAA", "MX", "TXT", "HTTPS", "DNSKEY", "SOA", "CAA"], 30),
    "www.example.com": (["A", "AAAA", "HTTPS"], 40),
    "mail.example.com": (["A", "AAAA"], 12),
    "_dmarc.example.com": (["TXT"], 6),
    "default._domainkey.example.com": (["TXT"], 5),
    "example.net": (["A", "AAAA", "MX", "TXT", "NS"], 14),
    "api.example.net": (["A", "AAAA"], 10),
    "10.2.0.192.in-addr.arpa": (["PTR"], 9),
    "53.2.0.192.in-addr.arpa": (["PTR"], 6),
}
NXDOMAIN = ["old.example.com", "wpad.example.com", "autodiscover.example.net", "x1.example.net"]
FOREIGN = [("example.org", "ANY"), ("example.edu", "A"), ("test", "SOA"), (".", "NS"), ("invalid", "A")]


def wire_name(n):
    if n == ".":
        return b"\x00"
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def opt(do):
    return b"\x00" + struct.pack("!HHIH", 41, 1232, 0x8000 if do else 0, 0)


def query(qid, qname, qtype, do, rd):
    flags = 0x0100 if rd else 0
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 1) + wire_name(qname) + struct.pack("!HH", qtype, 1) + opt(do)


def response(qid, qname, qtype, rcode, n_answers, rdlen, do, rd):
    flags = 0x8000 | (0x0400 if rcode != 5 else 0) | (0x0100 if rd else 0) | rcode
    body = wire_name(qname) + struct.pack("!HH", qtype, 1)
    for _ in range(n_answers):
        body += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 3600, rdlen) + b"\x00" * rdlen
    if do and n_answers:                       # a signature for the answer set
        body += b"\xc0\x0c" + struct.pack("!HHIH", 46, 1, 3600, 92) + b"\x00" * 92
    return struct.pack("!HHHHHH", qid, flags, 1, n_answers + (1 if do and n_answers else 0), 0, 1) + body + opt(do)


def ip(src, dst, proto, l4):
    if ":" in src:
        return struct.pack("!IHBB16s16s", 0x60000000, len(l4), proto, 64,
                           socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + l4
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0x4000, 64, proto, 0,
                       socket.inet_pton(socket.AF_INET, src), socket.inet_pton(socket.AF_INET, dst)) + l4


def udp(src, sport, dst, dport, payload):
    return ip(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)


def tcp(src, sport, dst, dport, payload=b"", flags=0x18, seq=1):
    data = struct.pack("!H", len(payload)) + payload if payload else b""
    return ip(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 65535, 0, 0) + data)


def exchange(rng, t, frames):
    """One query and its answer, at time t."""
    six = rng.random() < 0.3
    client = rng.choice(CLIENTS6 if six else CLIENTS4)
    server = SERVER6 if six else SERVER4
    roll = rng.random()
    if roll < 0.80:
        names = list(SERVED)
        qname = rng.choices(names, weights=[SERVED[n][1] for n in names])[0]
        qtype = rng.choice(SERVED[qname][0])
        rcode, answers = 0, rng.choice((1, 1, 1, 2, 4))
    elif roll < 0.88:
        qname, qtype, rcode, answers = rng.choice(NXDOMAIN), rng.choice(("A", "AAAA", "TXT")), 3, 0
    else:
        qname, qtype = rng.choice(FOREIGN)
        rcode, answers = 5, 0
    rdlen = {"A": 4, "AAAA": 16, "TXT": 180, "DNSKEY": 68, "MX": 20, "HTTPS": 40}.get(qtype, 24)
    do, rd = rng.random() < 0.55, rng.random() < 0.3
    qid, sport = rng.randrange(65536), rng.randrange(1024, 65536)
    q = query(qid, qname, TYPES[qtype], do, rd)
    r = response(qid, qname, TYPES[qtype], rcode, answers, rdlen, do, rd)
    roll = rng.random()                       # mostly sub-millisecond, with a realistic tail
    rtt = (rng.lognormvariate(-8.3, 0.45) if roll < 0.93 else rng.uniform(0.002, 0.02) if roll < 0.99
           else rng.uniform(0.04, 0.15))
    if qtype in ("DNSKEY", "ANY") or rng.random() < 0.04:     # some go over TCP
        c, s = 1000, 5000                     # initial sequence numbers: dnstraf reassembles streams
        frames += [(t, tcp(client, sport, server, 53, flags=0x02, seq=c)),
                   (t + 0.0001, tcp(server, 53, client, sport, flags=0x12, seq=s)),
                   (t + 0.0002, tcp(client, sport, server, 53, flags=0x10, seq=c + 1)),
                   (t + 0.0003, tcp(client, sport, server, 53, q, seq=c + 1)),
                   (t + 0.0003 + rtt, tcp(server, 53, client, sport, r, seq=s + 1)),
                   (t + 0.0004 + rtt, tcp(client, sport, server, 53, flags=0x11, seq=c + 3 + len(q)))]
    else:
        frames += [(t, udp(client, sport, server, 53, q)), (t + rtt, udp(server, 53, client, sport, r))]


def abuse(rng, start, frames):
    """From minute two on: ANY queries 'from' a spoofed victim (amplified about
    30 times) and a random-subdomain attack on example.net."""
    victim = "203.0.113.99"
    for i in range(140):
        t, qid, sport = start + i * 0.45, rng.randrange(65536), rng.randrange(1024, 65536)
        q = query(qid, "example.com", 255, True, False)
        r = response(qid, "example.com", 255, 0, 8, 150, True, False)
        frames += [(t, udp(victim, sport, SERVER4, 53, q)), (t + 0.0004, udp(SERVER4, 53, victim, sport, r))]
    for i in range(110):
        t, qid, sport = start + 2 + i * 0.5, rng.randrange(65536), rng.randrange(1024, 65536)
        name = "%08x.example.net" % rng.randrange(1 << 32)
        client = rng.choice(CLIENTS4[:6])
        frames += [(t, udp(client, sport, SERVER4, 53, query(qid, name, 1, False, True))),
                   (t + 0.0003, udp(SERVER4, 53, client, sport, response(qid, name, 1, 3, 0, 0, False, True)))]


def main(path):
    rng = random.Random(53)
    frames, t, end = [], 1765324800.0, 1765324800.0 + 180      # three minutes
    abuse(random.Random(7), t + 115, frames)
    while t < end:
        busy = 4.0 if 60 <= t - 1765324800.0 < 70 else 1.0     # a ten-second burst
        t += rng.expovariate(9.0 * busy)
        exchange(rng, t, frames)
        if rng.random() < 0.002:                                 # the occasional NOTIFY out
            frames.append((t, udp(SERVER4, rng.randrange(1024, 65536), "198.51.100.230", 53,
                                  struct.pack("!HHHHHH", 7, 4 << 11, 1, 0, 0, 0)
                                  + wire_name("example.com") + struct.pack("!HH", 6, 1))))
    frames.sort(key=lambda f: f[0])
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, pkt in frames:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(pkt), len(pkt)) + pkt)
    print("%s: %d packets over %d seconds" % (path, len(frames), int(frames[-1][0] - frames[0][0])))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "demo.pcap")

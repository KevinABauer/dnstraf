# dnstraf design notes

How dnstraf works, where its limits are, and why it is built the way it is.

## Capture

- **Socket:** a Linux `AF_PACKET`/`SOCK_DGRAM` socket on all interfaces (or one
  with `-i`). With `SOCK_DGRAM` every packet starts at the IP header whatever
  the link type, so Ethernet, VLANs, WireGuard and loopback all look the same.
- **Kernel filter:** a classic BPF program (`bpf_program()`) passes only
  UDP/TCP over IPv4/IPv6 with either port equal to 53 (or `--port`). Later
  IPv4 fragments and IPv6 extension headers are dropped there.
  - The program is assembled by hand from a small label-based form
    (`bpf_assemble()`).
  - The offline tests run it through a minimal classic-BPF interpreter, so the
    jump offsets are checked without a kernel.
  - If the kernel refuses the filter, dnstraf says so and filters in Python
    instead.
- **Loopback:** every packet on `lo` is delivered twice, outgoing and
  incoming, so outgoing copies on `lo` are skipped.
- **Receive buffer:** 8 MiB, so a burst doesn't drop packets while the screen
  is being drawn.

## Decoding

- **UDP:** one datagram is one DNS message.
- **TCP:** streams are reassembled per connection and direction
  (`TcpStreams`), so pipelined messages, length prefixes split from their
  message, and messages spread over many segments (large DNSSEC answers,
  AXFR/IXFR) all decode, and a retransmitted segment counts once.
  - A SYN to the port counts as a new TCP connection. A SYN or SYN-ACK puts
    its direction in step with the sequence numbers.
  - A stream picked up mid-connection (dnstraf started after the handshake)
    gets in step at the first segment that plausibly starts a message: a
    length of 12 or more, a known opcode, at most one question, and a message
    that parses if it is all there. Segments before that count as undecoded.
  - Data ahead of a gap waits for the gap to fill. If it doesn't fill within
    5 seconds, or more than 64 KiB (64 segments) waits, the partial message
    counts as undecoded and the stream gets back in step as above.
  - A segment that only repeats data already seen counts as retransmitted
    (`tcp_retransmitted` in the JSON summary), not as DNS.
  - A message still incomplete when the stream ends (FIN, RST, 60 seconds idle,
    or the end of the capture) counts as undecoded.
  - Bounded memory: at most 20,000 directions and 16 MiB buffered in all;
    past either, the idlest direction goes first.
  - A message's time is when its last byte arrived, so a TCP response time
    runs from the complete query to the complete response.
- **The message:**
  - The header gives QR, opcode, rcode and the `aa` `tc` `rd` flags.
  - The question gives the name and type.
  - dnstraf then walks the answer, authority and additional records to the OPT
    record, for the DO bit and the extended rcode (BADVERS and up).
  - A message cut off mid-record still yields its question.
- **Names:** compression pointers are followed, with a limit against loops.
  Names are lowercased, and bytes outside printable ASCII show as `?`.
- **pcap replay:**
  - Classic pcap only, microsecond or nanosecond, either byte order.
  - Link types: Ethernet (with VLAN tags), Linux cooked v1 and v2, raw IP and
    BSD loopback.
  - pcapng is refused with a hint on converting it.

## Statistics

- **Query counters:** by (type, protocol), and by (rcode, protocol) for
  responses. NOTIFY and UPDATE requests count by opcode, not as query types.
- **Rates:** per-second buckets for the last 120 seconds. "1s" means the last
  *complete* second, so it doesn't flicker while the current second fills up.
- **Bandwidth:** every UDP/TCP packet to or from the port counts with its IP
  length (the IP total-length field, so Ethernet padding isn't included).
  Bare TCP ACKs, handshakes and FINs count too: they're real bandwidth.
  - "In" means towards the DNS port, which on a server is what clients send.
  - "Out" means from the port.
  - When both ports are the DNS port (server-to-server traffic such as
    NOTIFY, forwarding or zone transfers from port 53), the QR bit in the DNS
    header decides: a response is "out", a query "in". A packet with no DNS
    header to read there (a bare ACK, a continuation segment) counts as "in".
  - The peak is the best complete second since the start (or the last reset).
- **Bandwidth by type:** `Engine.feed()` has both the packet's IP length and
  its decoded message, so the whole IP length counts under the message's type
  (or opcode). A packet counts under at most one message, so nothing is counted
  twice. For TCP, the segments that carried a message count under it when the
  segment that completes it arrives; a segment that completes several counts
  under the first.
  - What no message accounts for (handshakes, bare ACKs, retransmissions,
    segments of messages that never completed, undecodable packets) is the
    port total minus the typed rows,
    shown as "(no DNS)". The rows always add up to the statistics page.
  - "Raw" means headers included: a 40-byte A query is a 68-byte IPv4 packet.
    That's what a link and a rate limit see.
  - Per-second buckets keep 70 seconds per type, for the 10-second rates and
    the peak second. The number of types is bounded by the 16-bit type field.
  - A, AAAA and TXT are pinned to the top of the totals, as on the monitor; the
    rest sort by bytes. The 10-second table sorts by throughput only.
- **Zones:**
  - A query name maps to the longest served zone that contains it.
  - The served zones come from `--zones`. By default (`auto`) dnstraf asks
    `pdnsutil list-all-zones` (PowerDNS) or `named-checkconf -l` (BIND), and
    the live display asks again every five minutes.
  - Other names are grouped by their last two labels (three under
    `in-addr.arpa` and `ip6.arpa`) and marked as not served. That's a
    deliberate guess: without the Public Suffix List, `co.uk` names group
    under `co.uk`.
- **Memory:** the top clients, names and zones are trimmed to the 20,000
  busiest entries once they pass 50,000, so a scan of random names can't
  grow them without limit. The per-zone response tables only take new keys
  while there's room, so forged "responses" can't grow them either.

## Response times

- **Pairing:** a query (opcode QUERY) waits in a table keyed on protocol, both
  addresses and ports, message ID, type and name. The response with the
  mirrored key takes it out. A retransmitted query (same key) restarts the
  clock.
  - A response with no question section (some FORMERR answers, some
    firewalls and middleboxes) can't carry the type and name. It is paired on
    protocol, addresses, ports and message ID alone, through a second index
    kept in step with the pending table, with the oldest such query.
- **What it measures:** the time between the two packets at the capture point.
  On a server that's how long the server took to answer (plus the kernel). On
  a client it's the round trip.
- **Unanswered and unmatched:** a query unanswered after 5 seconds counts as
  unanswered. A response whose query wasn't seen (dnstraf started in between,
  or the query took another path) counts as unmatched. At most 200,000
  queries wait at once; beyond that the oldest count as unanswered.
- **Percentiles:**
  - They come from a log histogram, 20 buckets per decade from 1 µs to 10 s,
    kept per protocol and per second for the last two minutes.
  - A percentile reports its bucket's upper edge, so it reads at most about
    12% high and is capped at the exact maximum.
  - Counts, minimum, maximum and mean are exact.
  - Memory doesn't grow with traffic.
- **Slowest responses:** a heap of the ten slowest since the start (or the
  last reset).

## Abuse detection

- **Running totals:** per client (the sender of a query, the receiver of a
  response) and per served zone, over a sliding window (`--abuse window=`,
  60 s by default).
  - Each second's additions are kept apart and subtracted again when they
    age out, so a check costs as much as the number of active keys.
  - Past 50,000 clients (20,000 zones), new keys fold into one "(other)"
    bucket.
- **Unique names:** for the random-subdomain check, each zone remembers up to
  5,000 recently seen NXDOMAIN names.
- **The checks,** run once a second (thresholds in `--abuse`):
  - **AMPLIFY:** the bytes sent to a client are at least `amplify` (15) times
    what it sent, and at least `amplify_bytes` (100 KiB). Legitimate DNSSEC
    answers are routinely 5 to 10 times their query, hence the high ratio.
  - **ANY:** at least `any` (20) ANY queries, and half or more of what that
    client asked.
  - **FLOOD:** more than `qps` (50) queries per second on average over the
    window.
  - **RANDOM:**
    - at least `nxdomain` (50) NXDOMAIN answers in one served zone, spread
      over at least `unique` (30) different names;
    - there's no share-of-traffic test, because a popular zone under attack
      still answers most of its queries.
  - **SCANNER:** at least `refused` (20) REFUSED answers to a client, and 90%
    or more of everything it got. Informational: it's what internet scanners
    look like, and REFUSED is already the right answer.
- **Findings:**
  - A finding starts when its condition first holds. It ends after a whole
    quiet window.
  - New findings are printed as alert lines in `--dump` and `--json`, and the
    live title bar shows how many high and medium ones are active.
- **Advice:**
  - The source address of amplification traffic is usually spoofed: it
    belongs to the victim. Blocking it hurts the victim, so dnstraf suggests
    response rate limiting instead (dnsdist, BIND `rate-limit`, Knot `rrl`).
  - For floods and ANY abuse it suggests an nftables rule, for the right
    address family.
  - These are suggestions to review, not something dnstraf applies.

## Limits

- **IPv6 extension headers and fragments** are dropped by the kernel filter.
  Authoritative servers that keep UDP answers within 1232 bytes (the DNS flag
  day 2020 default) produce neither.
- **IPv4 fragments:** later IPv4 fragments are dropped. The first fragment is
  decoded as far as it goes.
- **TCP:** a stream picked up mid-message, or one that lost a segment at the
  capture point, loses that message (see Decoding). A TCP response time covers
  the complete query to the complete response, not the handshake.
- **Abuse checks are heuristics.** Thresholds suit an authoritative server
  with modest traffic. A large resolver farm (say a public resolver's egress
  addresses) can pass `qps` legitimately: raise it with `--abuse`.
- **Capture point:** packets the kernel drops before `AF_PACKET` sees them
  (an XDP program, for example) are invisible to dnstraf.

## Why it's built this way

- **Python and the standard library only.** A DNS server box usually has
  Python 3 with curses and nothing else worth installing. At the rates a
  single DNS server sees, a pure-Python decoder keeps up, because the kernel
  filter hands it nothing but DNS.
- **One file.** Installing, auditing and copying it to a server are all
  trivial.
- **F2 saves the screen as text.** Text, not an image: a terminal has no pixels
  to grab, text can be pasted into a ticket or diffed, and it needs nothing
  outside the standard library. `w` does the same for terminals that keep F2.
  - dnstraf runs as root, and the save directory may be writable by others,
    so the file is opened with `O_CREAT | O_EXCL | O_NOFOLLOW`: never over an
    existing file, never through a symlink. A second save in the same second
    gets `-2`, `-3`... The directory must exist (checked at start).
  - **Escape sequences:** when TERM doesn't match the terminal, curses passes an
    F-key through raw. F2 from an xterm-like terminal is `ESC O Q`, and read as
    keys the `Q` would quit. dnstraf reads the rest of any sequence after a raw
    `ESC`, maps the usual F2 forms (`ESC O Q`, `ESC [ 1 2 ~`, `ESC [ [ B`) to F2
    and drops anything else. The live test presses F2 with TERM=linux to cover
    it.
- **`--snapshot` (hidden option):** saves the screen as text, for the tests
  and for documentation. `curses.instr()` returns line-drawing cells as `q`,
  `x`, `l`, `k`…, so the snapshot reads each cell with `inch()` and maps
  `A_ALTCHARSET` cells to box-drawing characters.

## Testing traps

- **Live servers get scanned within seconds**, which makes screen tests racy.
  The live test therefore runs with `--filter dnstraf-test`.
- **`dig +tcp` with nothing listening** sends a SYN and no query, so the TCP
  checks need a responder. The live test brings its own on port 5354 rather
  than depending on the local DNS server.

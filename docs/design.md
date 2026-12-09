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
- **TCP:**
  - Each segment that starts with a DNS length prefix is decoded.
  - A SYN to the port counts as a new TCP connection.
  - Segments that continue an earlier message (large AXFRs) count as
    "undecoded". There is no stream reassembly.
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
  - The peak is the best complete second since the start (or the last reset).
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
  grow them without limit.

## Limits

- **IPv6 extension headers and fragments** are dropped by the kernel filter.
  Authoritative servers that keep UDP answers within 1232 bytes (the DNS flag
  day 2020 default) produce neither.
- **IPv4 fragments:** later IPv4 fragments are dropped. The first fragment is
  decoded as far as it goes.
- **TCP:** no stream reassembly (see Decoding).
- **Capture point:** packets the kernel drops before `AF_PACKET` sees them
  (an XDP program, for example) are invisible to dnstraf.

## Why it's built this way

- **Python and the standard library only.** A DNS server box usually has
  Python 3 with curses and nothing else worth installing. At the rates a
  single DNS server sees, a pure-Python decoder keeps up, because the kernel
  filter hands it nothing but DNS.
- **One file.** Installing, auditing and copying it to a server are all
  trivial.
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

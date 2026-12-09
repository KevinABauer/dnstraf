# dnstraf

A live DNS traffic monitor for the terminal, in the spirit of iptraf-ng. Point
it at a DNS server and watch queries and responses as they happen. It also
keeps running totals: query types by protocol, response codes, bandwidth, and
the busiest clients, names and zones.

It's one Python file with no dependencies beyond the standard library. A
kernel BPF filter means Python only ever sees DNS packets.

A replay of the demo capture, with a few table rows trimmed:

```
 dnstraf 0.2.0  DNS traffic on demo.pcap                                                     replay  17:03:06
┌─ Live queries and responses ───────────────────────────────────────────────────────────────────────────────┐
│Time     Prot   Client                           Type    Name                        Rcode     Size Flags   │
│00:02:59 UDP4 Q 198.51.100.23#14704              A       api.example.net                         44 rd,do   │
│00:02:59 UDP4 R 198.51.100.23#14704              A       api.example.net             NOERROR    164 aa,rd,do│
│00:02:59 UDP4 Q 198.51.100.101#9908              TXT     x1.example.net                          43 rd,do   │
│00:02:59 UDP4 R 198.51.100.101#9908              TXT     x1.example.net              NXDOMAIN    43 aa,rd,do│
│00:02:59 UDP6 Q 2001:db8:b::7#10363              TXT     example.com                             40         │
│00:02:59 UDP6 R 2001:db8:b::7#10363              TXT     example.com                 NOERROR    424 aa      │
│00:03:00 UDP4 Q 198.51.100.7#60316               HTTPS   www.example.com                         44 rd,do   │
│00:03:00 UDP4 R 198.51.100.7#60316               HTTPS   www.example.com             NOERROR    356 aa,rd,do│
└────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Query types by protocol ─────────────────────────────────┐┌─ Responses ───────────────────────────────────┐
│Type            UDP4    UDP6    TCP4    TCP6   Total      %││ Rcode         UDP4   UDP6   TCP4   TCP6  Total│
│A                324     125      11       8     468   25.2││ NOERROR        977    416     71     34   1498│
│AAAA             251     123       9       8     391   21.1││ NXDOMAIN       104     44      1      4    153│
│TXT              161      77       4       .     242   13.0││ REFUSED        111     53     27     14    205│
│HTTPS            143      50       6       2     201   10.8││ SERVFAIL         .      .      .      .      0│
│PTR              113      58       9       4     184    9.9││                                               │
│MX                53      24       3       2      82    4.4││ q/s 10s                                    9.2│
│DNSKEY             .       .      28      12      40    2.2││ TCP conns                                  151│
│All             1192     513      99      52    1856       ││ DNSSEC OK                                  57%│
└───────────────────────────────────────────────────────────┘└───────────────────────────────────────────────┘
 q Quit  p Pause  r Reset  t Top  s Stats  / Filter                             1860 queries  1856 responses
```

The statistics page (`s`) adds:
- bandwidth in and out of the DNS port, with current and peak rates;
- the top 5 requested zones, separating zones the server serves from the
  ones it refuses.

See [docs/screenshots](docs/screenshots). Both screens come from
`tests/make-demo-pcap.py`, which uses documentation addresses only.

## Features

- **Live list:**
  - time, protocol (UDP/TCP over IPv4/IPv6), query or response, client;
  - query type (or opcode for NOTIFY/UPDATE), name, response code (EDNS
    extended codes included), size, and the `aa` `tc` `rd` `do` flags.
- **Query types by protocol:** A, AAAA and TXT always first, then by volume.
- **Responses:** by return code and protocol, queries per second over 1, 10
  and 60 s, TCP connections, DNSSEC-OK share, truncated responses, NOTIFY and
  UPDATE counts.
- **Top clients and top names** (`t`).
- **Statistics page** (`s`):
  - **bandwidth:** IP bytes and packets in and out, by protocol, with rates
    over 1/10/60 s and the peak second, plus average message sizes and the
    largest response;
  - **top 5 requested zones:** queries, share, response bytes, NXDOMAIN and
    REFUSED counts. With PowerDNS or BIND, dnstraf asks the server which zones
    it serves; otherwise `--zones` tells it.
- **Filter** the live list (`/`) by name, client, type, protocol or rcode.
  **Pause and scroll** back through the last 5,000 packets.
- **Text and JSON output** (`--dump`, `--json`) for scripts, a tab-separated
  log (`--log`), and **pcap replay** (`-r`) of `tcpdump -w` captures.
- **Low overhead:** a classic BPF program in the kernel passes only port-53
  UDP/TCP, and memory stays bounded under scans.

## Requirements

- Linux, for live capture (it uses an `AF_PACKET` socket). Replaying a pcap
  with `--dump`/`--json` works on any OS.
- Python 3.8 or later with the standard `curses` module (most distributions'
  `python3` has it).
- root, or `CAP_NET_RAW`.
- A terminal of at least 80×24. Wider screens show more columns.

It works with any DNS server software: it watches the wire, not the daemon.
Tested with PowerDNS Authoritative 5.0 on AlmaLinux 10 (Python 3.12).

## Install

It's a single executable file:

```sh
sudo install -m 755 dnstraf /usr/local/sbin/dnstraf
```

or, from a checkout, with the man page:

```sh
sudo make install            # PREFIX=/usr/local by default; DESTDIR works too
```

## Usage

```sh
sudo dnstraf                          # all interfaces, loopback included
sudo dnstraf -i eth0                  # one interface
sudo dnstraf --page stats             # start on the statistics page
sudo dnstraf -f example.com           # live list filtered from the start
sudo dnstraf -P 5353                  # another port
sudo dnstraf --dump                   # one line per packet, totals on Ctrl-C
sudo dnstraf --json -s 60 > dns.json  # JSON lines for a minute, then a JSON summary
sudo dnstraf -l /var/log/dns.tsv      # also log every packet, tab-separated
dnstraf -r capture.pcap               # replay a capture (no root needed)
dnstraf -r capture.pcap --zones example.com,example.net
```

| Key | Action |
|---|---|
| `q` / `x` | quit (the totals are printed to the terminal) |
| `s` | switch between the monitor and the statistics page |
| `t` | lower half: query types and responses, or top clients and names |
| `p` / space | pause or resume the live list (the counters keep running) |
| `↑` `↓` PgUp PgDn | scroll back (pauses) |
| End / Esc | back to live |
| `/` | filter the live list; an empty filter clears it |
| `r` | reset every counter |

`--zones` says which zones are served here, for the top-zones table:
- `auto` (the default) asks `pdnsutil list-all-zones` or `named-checkconf -l`,
  and the live display asks again every 5 minutes;
- `none` turns it off;
- `a.example,b.example` gives a comma-separated list;
- `@FILE` reads one zone per line.

A name outside the served zones is grouped by its last two labels (three under
`in-addr.arpa` and `ip6.arpa`) and marked `*` (not served here).

Full option list: `dnstraf --help`, or `man dnstraf` after `make install`.

## How it works, briefly

- **Capture:** an `AF_PACKET`/`SOCK_DGRAM` socket delivers packets from the IP
  header on, whatever the link type, so Ethernet, VLANs, tunnels and loopback
  all work. A hand-assembled classic BPF program passes only UDP/TCP to or
  from the DNS port.
- **Decoding:** each UDP datagram and each TCP segment that starts a DNS
  message is decoded, walking to the OPT record for the DO bit and the
  extended rcode.
- **Bandwidth:** every UDP/TCP packet to or from the port counts by its IP
  length, including bare TCP ACKs and handshakes.

Details, limits and the design decisions are in [docs/design.md](docs/design.md).

## Tests

```sh
python3 tests/dnstraf-test.py     # offline, any OS, no root: 80 checks
sudo tests/dnstraf-live.sh        # on a Linux box with dig: 26 live checks
```

- **Offline suite:** builds packets by hand (UDP/TCP over IPv4/IPv6, VLANs,
  fragments, TCP continuations, compression, EDNS) and writes them as pcaps in
  four link types. It checks every decoded field and counter, the bandwidth
  sums, the zone mapping, and the BPF program, run through a small
  interpreter.
- **Live suite:** captures real `dig` traffic, and drives both pages on a
  pseudo-terminal at 80×24 and 120×32.

## License

MIT. See [LICENSE](LICENSE).

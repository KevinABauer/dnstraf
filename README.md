# dnstraf

A live DNS traffic monitor for the terminal, in the spirit of iptraf-ng. Point
it at a DNS server and watch queries and responses as they happen. Beside the
live list it keeps running totals:
- query types by protocol, response codes and bandwidth, overall and per
  query type;
- response times;
- the busiest clients, names and zones;
- signs of abuse: amplification, ANY abuse, query floods and random-subdomain
  attacks.

It's one Python file with no dependencies beyond the standard library. A
kernel BPF filter means Python only ever sees DNS packets.

A replay of the demo capture, with a few table rows trimmed:

```
 dnstraf 0.4.0  DNS traffic on demo.pcap   3 ABUSE: press a                                        replay  17:29:49
┌─ Live queries and responses ─────────────────────────────────────────────────────────────────────────────────────┐
│Time     Prot   Client                             Type    Name                    Rcode     Size    Resp Flags   │
│00:02:59 UDP4 Q 203.0.113.88#42634                 TXT     _dmarc.example.com                  47                 │
│00:02:59 UDP4 R 203.0.113.88#42634                 TXT     _dmarc.example.com      NOERROR    239  0.28ms aa      │
│00:02:59 UDP4 Q 203.0.113.88#34206                 SOA     test                                33         do      │
│00:02:59 UDP4 R 203.0.113.88#34206                 SOA     test                    REFUSED     33  0.43ms do      │
│00:03:00 UDP4 Q 198.51.100.7#42146                 HTTPS   www.example.com                     44         do      │
│00:03:00 UDP4 R 198.51.100.7#42146                 HTTPS   www.example.com         NOERROR    356  0.27ms aa,do   │
└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Query types by protocol ───────────────────────────────────────────┐┌─ Responses ───────────────────────────────┐
│Type          UDP/IPv4  UDP/IPv6  TCP/IPv4  TCP/IPv6     Total      %││ NOERROR                               1676│
│A                  435       128         8         4       575   26.5││ NXDOMAIN                               263│
│AAAA               283       120         9         2       414   19.1││ REFUSED                                228│
│TXT                167        89         7         4       267   12.3││ SERVFAIL                                 0│
│HTTPS              137        64         6         1       208    9.6││                                           │
│ANY                140         .        43        12       195    9.0││ q/s 10s                                9.8│
│PTR                120        46         4         6       176    8.1││ resp p95 60s                        0.71ms│
│DNSKEY               .         .        33         7        40    1.8││ DNSSEC OK                              57%│
│All               1474       533       121        39      2167       ││ NOTIFY                                   5│
└─────────────────────────────────────────────────────────────────────┘└───────────────────────────────────────────┘
 q Quit  p Pause  r Reset  t Top talkers  s Stats  b Bytes  l Latency  a Abuse  F2 Save  / Filter          2172q 2167r
```

The abuse page on the same capture:

```
┌─ Abuse findings (last 60s; thresholds: --abuse) ─────────────────────────────────────────────────────────────────┐
│HIGH   AMPLIFY  203.0.113.99                           x36 bytes out/in, 177.2 KiB sent to it, 126 queries  0m34s │
│  203.0.113.99 is probably a spoofed victim: rate-limit responses rather than block it                            │
│HIGH   RANDOM   example.net                            125 NXDOMAIN of 196 queries, 104 different names     0m49s │
│  example.net: rate-limit NXDOMAIN answers (dnsdist, BIND rate-limit, Knot rrl)                                   │
│MEDIUM ANY      203.0.113.99                           126 ANY queries, 100% of its 126                     0m57s │
│  nft add rule inet filter input ip saddr 203.0.113.99 meta l4proto { tcp, udp } th dport 53 drop                 │
```

All five pages are in [docs/screenshots](docs/screenshots). They're replays of
the capture from `tests/make-demo-pcap.py`, which uses documentation addresses
only.

## Features

- **Monitor page:**
  - **Live list:** time, protocol (UDP/TCP over IPv4/IPv6), query or
    response, client, query type (or the opcode for NOTIFY/UPDATE), name,
    response code (EDNS extended codes included), size, response time, and the
    `aa` `tc` `rd` `do` flags.
  - **Query types by protocol:** A, AAAA and TXT always first, then by volume.
  - **Responses:** by return code and protocol, queries per second, p95
    response time, TCP connections, DNSSEC-OK share, truncation, NOTIFY and
    UPDATE counts.
  - **Top clients and top names** (`t`).
- **Statistics page** (`s`):
  - **Bandwidth:** IP bytes and packets in and out of the DNS port, by
    protocol. Rates over 1/10/60 s and the peak second, average message sizes,
    largest response.
  - **Top 5 requested zones:** queries, share, response bytes, NXDOMAIN and
    REFUSED counts. With PowerDNS or BIND, dnstraf asks the server which zones
    it serves; otherwise `--zones` tells it.
- **Bandwidth-by-type page** (`b`):
  - **Since start:** IP bytes and packets in and out of the DNS port for each
    query type (NOTIFY and UPDATE by opcode), its share of all traffic, average
    packet sizes, and bytes out per byte in, which shows which types amplify.
  - **Right now:** queries per second and bit/s in and out per type over the
    last 10 seconds, the best second each type has had, and a bar per type.
  - **Raw:** whole IP packets, headers included. Packets with no DNS question
    (TCP handshakes, bare ACKs, retransmissions) have their own row, so the
    rows add up to the port totals.
- **Response-time page** (`l`):
  - **How it's measured:** each query is paired with its response.
  - **Percentiles:** p50/p95/p99, maximum and mean per protocol, overall and
    over the last 60 and 10 seconds.
  - **Also shown:** a distribution chart, the ten slowest responses, and
    queries that never got an answer.
- **Abuse page** (`a`), over a sliding window (60 s by default):
  - **AMPLIFY:** far more bytes sent to an address than it sent. That's a
    reflection victim, whose address is usually spoofed.
  - **ANY:** an address asking mostly for ANY.
  - **FLOOD:** a high query rate from one address.
  - **RANDOM:** many NXDOMAIN answers for many different names in one zone (a
    random-subdomain, or "water torture", attack).
  - **SCANNER:** an address getting almost only REFUSED (informational).
  - **Advice:** each finding comes with a suggested action: a firewall rule
    where blocking helps, or response rate limiting where the source is
    probably spoofed.
  - **Visibility:** the title bar flags active findings on every page.
- **Save the screen** (`F2`, or `w`): whatever page is showing goes to a text
  file, `dnstraf-PAGE-DATE-TIME.txt`, in the current directory or `--save-dir`.
- **Filter** the live list (`/`) by name, client, type, protocol or rcode.
  **Pause and scroll** back through the last 5,000 packets.
- **Text and JSON output** (`--dump`, `--json`) for scripts:
  - a line per packet, with the response time;
  - an alert line as each abuse finding starts;
  - a summary with every total.
- **Prometheus metrics** (`--metrics-file`, `--metrics-listen`): counters by
  type, protocol and rcode, bandwidth in and out, response-time percentiles,
  unanswered queries and active abuse findings, as a file for the node
  exporter's textfile collector or over HTTP. No client addresses are exported.
- **Abuse notifications** (`--on-abuse`, `--syslog`): run a command, or log
  to syslog, when a finding starts or ends. The command runs without a shell,
  with the details in `DNSTRAF_*` environment variables, and capture never
  waits for it.
- **Logging and replay:** a tab-separated log (`--log`) and **pcap replay**
  (`-r`) of `tcpdump -w` captures.
- **Low overhead:** a classic BPF program in the kernel passes only port-53
  UDP/TCP, and every table stays bounded under scans and floods.

## Requirements

- Linux, for live capture (it uses an `AF_PACKET` socket). Replaying a pcap
  with `--dump`/`--json` works on any OS.
- Python 3.8 or later with the standard `curses` module (most distributions'
  `python3` has it).
- root, or `CAP_NET_RAW`.
- A terminal of at least 72×20 (a smaller one gets a message instead of the
  display). Wider screens show more columns.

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

Packaging for Arch (AUR), Fedora/EPEL (RPM) and Debian/Ubuntu is in
[packaging/](packaging/README.md), with a script that test-builds all of them in
containers.

## Usage

```sh
sudo dnstraf                          # all interfaces, loopback included
sudo dnstraf -i eth0                  # one interface
sudo dnstraf --page abuse             # start on a page: monitor, stats, bytes, latency, abuse
sudo dnstraf --save-dir /root/shots   # where F2 saves the screen (default: here)
sudo dnstraf -f example.com           # live list filtered from the start
sudo dnstraf -P 5353                  # another port
sudo dnstraf --dump                   # one line per packet, totals on Ctrl-C
sudo dnstraf --json -s 60 > dns.json  # JSON lines for a minute, then a JSON summary
sudo dnstraf -l /var/log/dns.tsv      # also log every packet, tab-separated
sudo dnstraf --abuse qps=200,window=30  # other abuse thresholds
sudo dnstraf --metrics-file /var/lib/prometheus/node-exporter/dnstraf.prom
sudo dnstraf --dump --metrics-listen 9353 > /dev/null   # http://127.0.0.1:9353/metrics
sudo dnstraf --dump --syslog --on-abuse "/usr/local/bin/page-oncall --dns" > /dev/null
dnstraf -r capture.pcap               # replay a capture (no root needed)
dnstraf -r capture.pcap --zones example.com,example.net
```

| Key | Action |
|---|---|
| `q` / `x` | quit (the totals are printed to the terminal) |
| `m` `s` `b` `l` `a` | monitor, statistics, bandwidth-by-type, response-time or abuse page (the page's own key goes back to the monitor) |
| `F2` / `w` | save the screen to a text file (`--save-dir`, default the current directory) |
| `t` | lower half of the monitor: query types and responses, or top clients and names |
| `p` / space | pause or resume the live list (the counters keep running) |
| `↑` `↓` PgUp PgDn | scroll back (pauses) |
| End / Esc | back to live |
| `/` | filter the live list; an empty filter clears it |
| `r` | reset every counter |

`--zones` says which zones are served here, for the top-zones table and the
random-subdomain check:
- `auto` (the default) asks `pdnsutil list-all-zones` or `named-checkconf -l`,
  and the live display asks again every 5 minutes;
- `none` turns it off;
- `a.example,b.example` gives a comma-separated list;
- `@FILE` reads one zone per line.

A name outside the served zones is grouped by its last two labels (three under
`in-addr.arpa` and `ip6.arpa`) and marked `*` (not served here).

`--abuse` overrides the detection thresholds. Defaults: `window=60` (seconds),
`amplify=15` (bytes out/in) with `amplify_bytes=102400`, `any=20`, `qps=50`,
`nxdomain=50` with `unique=30`, and `refused=20`. Values must be finite and not
negative, and `window` is whole seconds, at least 1.

`--metrics-file PATH` writes the metrics every `--metrics-interval` seconds
(10 by default), replacing the file in one step so a reader never sees half of
it. `--metrics-listen [ADDR:]PORT` serves them at `/metrics`, on 127.0.0.1
unless an address is given (`:PORT` for every IPv4 address, `[::1]:PORT` for
IPv6). The endpoint has no authentication. Types and rcodes dnstraf has no name
for are counted as `other`, so random values on the wire can't create endless
label sets.

`--on-abuse CMD` is split into words like a shell would, but run without one.
It gets `DNSTRAF_EVENT` (`start` or `end`), `DNSTRAF_KIND`, `DNSTRAF_WHO`,
`DNSTRAF_SEVERITY`, `DNSTRAF_EVIDENCE`, `DNSTRAF_SUGGESTION` and a few more
(see the man page). At most 4 commands run at once and one still running after
30 seconds is killed. A finding that starts again within 5 minutes of its last
report isn't reported again (the next report counts the repeats), and the same
holds for `--syslog`.

Full option list: `dnstraf --help`, or `man dnstraf` after `make install`.

## How it works, briefly

- **Capture:** an `AF_PACKET`/`SOCK_DGRAM` socket delivers packets from the IP
  header on, whatever the link type, so Ethernet, VLANs, tunnels and loopback
  all work. A hand-assembled classic BPF program passes only UDP/TCP to or
  from the DNS port.
- **Decoding:** each UDP datagram is a DNS message; TCP streams are
  reassembled per connection, so pipelined and multi-segment messages (zone
  transfers, large DNSSEC answers) decode and retransmissions count once.
  Each message is walked to the OPT record for the DO bit and the extended
  rcode.
- **Bandwidth:** every UDP/TCP packet to or from the port counts by its IP
  length, including bare TCP ACKs and handshakes.
- **Response times:** a query and its response are paired on protocol,
  addresses, ports, message ID, type and name. They're measured where dnstraf
  captures: on a server, that's the time it took to answer.
- **Abuse:** running totals per client and per zone over the window, checked
  once a second.
- **Metrics and notifications:** the capture loop renders the metrics text on
  its interval; the HTTP endpoint runs on its own thread and only hands out the
  last rendering. Notification commands are started and reaped without waiting,
  so neither can hold up capture.

Details, limits and the design decisions are in [docs/design.md](docs/design.md).

## Tests

```sh
python3 tests/dnstraf-test.py     # offline, any OS, no root: 187 checks
sudo tests/dnstraf-live.sh        # on a Linux box with dig: 37 live checks
```

- **Offline suite:** builds packets by hand (UDP/TCP over IPv4/IPv6, VLANs,
  fragments, TCP streams split, pipelined, out of order and retransmitted,
  compression, EDNS) and writes them as pcaps in four link types. It checks:
  - every decoded field and counter, the bandwidth sums and the zone mapping;
  - response times to the microsecond, and the abuse findings on a crafted
    attack scenario;
  - bandwidth per query type against sums worked out independently, and
    saving a screen (never over an existing file or through a symlink);
  - the memory bounds;
  - the metrics text (format, totals, label limits), the atomic file and the
    HTTP endpoint; the abuse command (no shell, environment, limits, timeout)
    and syslog rate limiting;
  - the BPF program, run through a small interpreter.
- **Live suite:** captures real `dig` traffic, measures real response times,
  drives all five pages on a pseudo-terminal at 80×24 and 120×32, and presses
  F2 under two terminal types.

## Author

Kevin Bauer <kevin@bauer.jp>. Home page: <https://dnstraf.org>.

## License

MIT. See [LICENSE](LICENSE).

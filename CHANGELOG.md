# Changelog

All notable changes to dnstraf. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.2] - 2026-12-13

### Changed
- The man page is now `dnstraf(1)`, and `make install` and the packages put
  the program in `bin` instead of `sbin`: replaying a capture needs no root.
  If you installed an earlier version with `make install`, remove the old
  `sbin/dnstraf` and `man8/dnstraf.8`.
- Release tarballs no longer include `debian/`; Debian takes it from the
  repository.

The program itself is unchanged from 0.5.1.

## [0.5.1] - 2026-12-13

First public release.

### Added
- **TCP stream reassembly:** DNS over TCP is reassembled per connection, so
  several messages in one segment, a message split over several segments
  (zone transfers, large DNSSEC answers) and out-of-order segments all decode.
  Retransmitted segments count once, as "TCP retransmitted" in the summaries.
  Memory stays bounded (20,000 streams, 16 MiB buffered, idle streams
  forgotten after 60 seconds); a stream picked up mid-message resynchronises
  at the next message that looks like one.
- **Prometheus metrics:** `--metrics-file PATH` writes them every
  `--metrics-interval` seconds (default 10), replacing the file in one step,
  for the node exporter's textfile collector; `--metrics-listen [ADDR:]PORT`
  serves them over HTTP at `/metrics` (127.0.0.1 unless an address is given).
  Counters by type, rcode, protocol and direction, bandwidth and query rate,
  response-time percentiles, unanswered queries and active abuse findings by
  kind and severity. Unknown types and rcodes count as `other`; no client
  addresses are exported.
- **Abuse notifications:** `--on-abuse CMD` runs a command when a finding
  starts or ends, without a shell, with the details in `DNSTRAF_*`
  environment variables. Capture never waits for it: at most 4 run at once and
  one running past 30 seconds is killed. `--syslog` logs the same events. A
  finding that restarts within 5 minutes of its last report isn't reported
  again; the next report counts the repeats.

### Fixed
- `--abuse window=0` crashed with a division by zero on the first packet;
  `--abuse` values that are NaN, infinite or negative were accepted and
  silently turned a check off. Both are now refused with a message, before
  anything is opened.
- A TCP header claiming fewer than 20 bytes was decoded from inside the
  header; it now counts as undecoded.
- `--seconds` was ignored with `--pcap`; it now stops after that much capture
  time.
- A response with no question (some FORMERR answers) was never paired with
  its query; it now pairs on addresses, ports and message ID.
- A missing `--pcap` file or an unwritable `--log` file gave a traceback
  instead of a message.
- `--dump | head` ended with a BrokenPipeError traceback; it now exits quietly.
- With source and destination port both 53 (server to server), every packet
  counted as "out"; the QR bit now decides the direction.
- The list of new abuse findings kept for `--dump` grew without limit in the
  live display.

### Changed
- TCP segments that carry no DNS of their own (handshakes, bare ACKs) still
  count as "(no DNS)" bandwidth; the bytes of a message split over several
  segments now count under its type.
- README: the smallest terminal is 72×20, as the code has it.

## [0.4.0] - 2026-12-11

### Added
- **Bandwidth-by-type page** (`b`, or `--page bytes`):
  - since start, for each query type (NOTIFY and UPDATE by opcode): IP bytes
    and packets in and out of the DNS port, share of all traffic, average
    packet sizes, and bytes out per byte in;
  - over the last 10 seconds: queries per second, bit/s in and out, the best
    second for each type, and a bar per type;
  - packets with no DNS question (TCP handshakes, bare ACKs, continuation
    segments) are counted as "(no DNS)", so the rows add up to the port totals.
  - `by_type` in the JSON summary's `bandwidth`, and a "Bandwidth by type" line
    in the text summary.
- **Save the screen** with `F2` (or `w`), on any page: a text file
  `dnstraf-PAGE-DATE-TIME.txt` in the current directory or `--save-dir DIR`. It
  never overwrites a file or follows a symlink. The status bar shows the name.
- Packaging in `packaging/`: an Arch `PKGBUILD` for the AUR, an RPM spec for
  Fedora, EPEL and COPR, and a `debian/` directory for Debian, Ubuntu and PPAs.
  `packaging/test-build.sh` builds, lints, installs and smoke-tests each one in
  a container.

### Changed
- `--page` accepts `bytes`.
- F2 works even when TERM doesn't match the terminal. An unrecognised escape
  sequence is now ignored as a whole, instead of being read as keys (an
  unrecognised `ESC O Q` used to quit).
- The status bar fits its key list to the terminal width, shortening labels
  before dropping any.
- The home page is <https://dnstraf.org>. The author, in the licence, the man
  page and the packages, is Kevin Bauer <kevin@bauer.jp>.

## [0.3.0] - 2026-12-10

### Added
- **Response times:** every query is paired with its response.
  - **Response-time page** (`l`, or `--page latency`): p50/p95/p99, maximum
    and mean per protocol, overall and over the last 60 and 10 seconds; a
    distribution chart; the ten slowest responses; unanswered queries.
  - A response-time column in the live list (120+ columns), and a p95 line in
    the monitor's side panel.
  - `latency_ms` and `id` on JSON events, the time on `--dump` response lines,
    a new last column in the `--log` file, and response times in both
    summaries.
- **Abuse detection** over a sliding window:
  - **Findings:** amplification (AMPLIFY), ANY abuse, query floods (FLOOD),
    random-subdomain attacks on a served zone (RANDOM), and REFUSED scanners
    (SCANNER, informational).
  - **Abuse page** (`a`, or `--page abuse`): findings with a suggested action
    each, top clients by bytes sent to them, and top zones by NXDOMAIN.
  - The title bar shows how many findings are active, on every page.
  - `--dump` and `--json` print an alert line when a finding starts; the
    summaries list them.
  - `--abuse KEY=VALUE,...` sets the thresholds.
- `m` returns to the monitor from any page.

### Changed
- `--page` accepts `latency` and `abuse`.
- The demo capture has a realistic response-time tail and an attack episode.

## [0.2.0] - 2026-12-10

### Added
- **Statistics page** (`s`, or start on it with `--page stats`):
  - **Bandwidth to and from the DNS port**, in IP bytes and packets, in, out
    and total. Bare TCP ACKs and handshakes are included.
  - Rates over 1, 10 and 60 seconds, and the peak second.
  - Totals per protocol (UDP/TCP over IPv4/IPv6), average query and response
    size, and the largest response.
  - **Top 5 requested zones:** queries, share, response bytes, NXDOMAIN and
    REFUSED counts. Zones the server doesn't serve are marked.
- `--zones`: which zones are served here, for the top-zones table.
  - `auto` (the default) asks `pdnsutil` (PowerDNS) or `named-checkconf`
    (BIND), and the live display asks again every 5 minutes.
  - Or a comma-separated list, `@FILE`, or `none`.
- The `--dump` and `--json` summaries include bandwidth and the top zones.
- `tests/make-demo-pcap.py`: a deterministic demo capture made only of
  documentation addresses.

## 0.1.0 - 2026-12-09 (internal, not tagged)

### Added
- First release:
  - live list of DNS queries and responses;
  - query types by protocol (UDP/TCP over IPv4/IPv6);
  - responses by rcode, query rates, TCP connections, DNSSEC-OK share;
  - top clients and names;
  - filter, pause and scroll;
  - `--dump`, `--json`, `--log` and pcap replay;
  - in-kernel classic BPF filter.

[Unreleased]: https://github.com/KevinABauer/dnstraf/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/KevinABauer/dnstraf/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/KevinABauer/dnstraf/compare/v0.4.0...v0.5.1
[0.4.0]: https://github.com/KevinABauer/dnstraf/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/KevinABauer/dnstraf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/KevinABauer/dnstraf/releases/tag/v0.2.0

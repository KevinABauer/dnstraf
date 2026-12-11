# Changelog

All notable changes to dnstraf. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/KevinABauer/dnstraf/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/KevinABauer/dnstraf/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/KevinABauer/dnstraf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/KevinABauer/dnstraf/releases/tag/v0.2.0

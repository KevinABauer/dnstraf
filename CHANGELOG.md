# Changelog

All notable changes to dnstraf. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/KevinABauer/dnstraf/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/KevinABauer/dnstraf/releases/tag/v0.2.0

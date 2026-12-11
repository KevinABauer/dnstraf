# Security policy

dnstraf runs as root and parses packets from the network, so parser bugs
matter. A crash, a hang, a runaway memory use or a terminal escape sequence
reaching the screen from crafted traffic are all security issues.

## Supported versions

Only the latest release (0.4.x) gets fixes.

## Reporting a vulnerability

Report it privately through GitHub: **Security → Report a vulnerability** on
this repository. Please don't open a public issue. Include:
- a capture or packet bytes that reproduce it (classic pcap is ideal);
- the dnstraf version (`dnstraf --version`) and Python version.

You can expect an acknowledgement within a week. After the fix is released,
you'll be credited in the changelog unless you'd rather not be.

## Hardening already in place

- **Kernel filter:** a classic BPF program passes only UDP/TCP to or from the
  DNS port to user space.
- **Bounded parsing:**
  - names: at most 32 compression jumps, and pointers must stay inside the
    message;
  - record walks: bounded by the header counts and the message length;
  - questions: more than one is rejected.
- **Screen safety:** bytes in names outside printable ASCII are shown as `?`,
  so no control characters reach the terminal.
- **Bounded memory:** the per-client, per-name and per-zone counters are
  trimmed under load, and the live list keeps the last 5,000 packets.

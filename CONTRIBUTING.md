# Contributing to dnstraf

Bug reports, captures that decode wrongly, and pull requests are welcome.

## Ground rules

- **One file, standard library only.** dnstraf has to run on a bare server
  with nothing but Python 3. New dependencies won't be accepted.
- **Python 3.8 and later**, Linux for live capture. pcap replay should keep
  working on any OS.
- **dnstraf reads untrusted packets.** Parsing must never crash or hang on
  malformed input: bound every loop, check every length.
- **Keep it cheap per packet.** The hot path is `Engine.feed()`.

## Running the tests

```sh
python3 tests/dnstraf-test.py     # offline: crafted packets, pcaps, the BPF program
sudo tests/dnstraf-live.sh        # Linux, root and dig: live capture and the screens
```

- **Offline suite:** run it before every push (there's no hosted CI: GitHub
  Actions is turned off for this repository). Add a case for every decoding
  bug you fix: build the packet with the helpers at the top of the file and
  check the decoded event and the counters.
- **Live suite:** needs a machine you can capture on (37 checks; all five pages at two sizes, and F2).
- **Screens:** `dnstraf --snapshot FILE --snapshot-after SECONDS` saves the
  screen as text, which is how the live test checks the screens.
  Regenerate `docs/screenshots/` and `site/img/` after a screen change (see
  [site/README.md](site/README.md)).

For a capture you can share without leaking anything:
`python3 tests/make-demo-pcap.py demo.pcap`.

## Reporting a decoding problem

If you can share it, attach a small pcap (`tcpdump -w`, classic pcap) and say
what you expected. Remove anything private first. `editcap` and `tcprewrite`
can cut and anonymise captures.

## Releasing (maintainers)

1. Update `VERSION` and `RELEASED` at the top of `dnstraf`.
2. Move the `[Unreleased]` entries in `CHANGELOG.md` under the new version,
   with the date, and update the compare links at the bottom.
3. Run both test suites.
4. Commit, then `git tag -a vX.Y.Z -m "dnstraf X.Y.Z"` and push the tag.
5. `make dist` builds `dist/dnstraf`, `dist/dnstraf-X.Y.Z.tar.gz` and
   `dist/SHA256SUMS`.
6. `gh release create vX.Y.Z dist/* --title "dnstraf X.Y.Z" --notes-file <(make notes)`.
   `make notes` prints that version's changelog section. Publish it: the
   distro packages download the release tarball, which a draft doesn't serve.
7. Bring `packaging/` up to the new version:
   - `arch/PKGBUILD`: `pkgver`, `pkgrel=1`, and `sha256sums` matching the
     tarball line in `dist/SHA256SUMS`, then regenerate `.SRCINFO`;
   - `rpm/dnstraf.spec`: `Version`, `Release: 1`, and a `%changelog` entry;
   - `debian/changelog`: a new entry (`dch -v X.Y.Z-1`).

   Then run `packaging/test-build.sh dist/dnstraf-X.Y.Z.tar.gz` and commit.
   [packaging/README.md](packaging/README.md) has the per-distribution submission steps.

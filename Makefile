PREFIX  ?= /usr/local
DESTDIR ?=
PYTHON  ?= python3
VERSION := $(shell sed -n 's/^VERSION = "\(.*\)"/\1/p' dnstraf)

.PHONY: all install uninstall test test-live dist notes clean

all:
	@echo "dnstraf $(VERSION): make install | uninstall | test | test-live | dist | notes"

install:
	install -D -m 755 dnstraf $(DESTDIR)$(PREFIX)/sbin/dnstraf
	install -D -m 644 docs/dnstraf.8 $(DESTDIR)$(PREFIX)/share/man/man8/dnstraf.8

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/sbin/dnstraf $(DESTDIR)$(PREFIX)/share/man/man8/dnstraf.8

test:
	$(PYTHON) -I tests/dnstraf-test.py

test-live:
	tests/dnstraf-live.sh

# Release artefacts for the tag v$(VERSION): the single file, a source tarball, checksums.
dist:
	rm -rf dist && mkdir -p dist
	git archive --format=tar.gz --prefix=dnstraf-$(VERSION)/ -o dist/dnstraf-$(VERSION).tar.gz v$(VERSION)
	git show v$(VERSION):dnstraf > dist/dnstraf && chmod 755 dist/dnstraf
	cd dist && sha256sum dnstraf dnstraf-$(VERSION).tar.gz > SHA256SUMS

# The CHANGELOG section for $(VERSION), for the release notes.
notes:
	@awk '/^## \[$(VERSION)\]/{f=1; next} /^## \[/{f=0} f' CHANGELOG.md | sed -e '/./,$$!d'

clean:
	rm -rf dist

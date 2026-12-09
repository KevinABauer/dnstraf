# Packaging dnstraf

Ready-made packaging for the three big families, built from the release tarball
(`dnstraf-X.Y.Z.tar.gz` on the GitHub release, not GitHub's auto-generated
archive, so the checksum is ours):

| Directory | For | Installs as |
|---|---|---|
| `arch/` | Arch Linux: the AUR (`PKGBUILD` + `.SRCINFO`) | `/usr/bin/dnstraf` |
| `rpm/` | Fedora, EPEL (RHEL, Alma, Rocky), openSUSE, COPR (`dnstraf.spec`) | `%{_sbindir}/dnstraf` (`/usr/bin` on Fedora 42+) |
| `debian/` | Debian, Ubuntu, PPAs: copy it to `debian/` in the unpacked tarball | `/usr/sbin/dnstraf` |

Every package:
- runs the offline test suite during the build (`tests/dnstraf-test.py`);
- points the script at the system `/usr/bin/python3`;
- installs the man page, the licence and the docs;
- depends only on Python 3.

## Test-build all of them

```
packaging/test-build.sh dnstraf-0.3.0.tar.gz            # arch debian fedora el10
packaging/test-build.sh dnstraf-0.3.0.tar.gz debian     # just one
```

The script uses podman (or `PODMAN=docker`), with a fresh container per
distribution and memory capped. For each one it:
1. builds the package;
2. runs the linter (namcap, lintian or rpmlint);
3. installs the package;
4. smoke-tests it by replaying the demo capture through the installed `dnstraf`.

Packages and logs land in `./packaging-out/`.

Result for 0.3.0 (2026-12-10): all four built and installed, 101 tests passed in
each build, and the demo replay decoded 4,340 events every time. The lint
output is expected:
- **namcap:** a known false positive about `python3`.
- **lintian:** `initial-upload-closes-no-bugs` (add the ITP bug number) and a
  note about the superficial autopkgtest.
- **rpmlint:** spelling "errors" for *iptraf*, *ng* and *pcap*, which are just
  words missing from its dictionary.

## Before submitting anywhere

1. **Publish the release.** The packages download
   `https://github.com/KevinABauer/dnstraf/releases/download/vX.Y.Z/dnstraf-X.Y.Z.tar.gz`,
   which exists only once the release is published, not while it is a draft.
2. Check the checksums: `sha256sums` in `PKGBUILD` must match the release's
   `SHA256SUMS`.
3. Optional, but reviewers like it: sign the release tags (`git tag -s`).

## Arch: AUR (self-service, same day)

1. Create an account on https://aur.archlinux.org and add your SSH key.
2. Publish:
   ```
   git clone ssh://aur@aur.archlinux.org/dnstraf.git aur-dnstraf
   cp packaging/arch/PKGBUILD packaging/arch/.SRCINFO aur-dnstraf/
   cd aur-dnstraf && git add PKGBUILD .SRCINFO && git commit -m "dnstraf 0.3.0" && git push
   ```
3. Users install it with an AUR helper: `yay -S dnstraf`.

A move into Arch's official `[extra]` repo needs an Arch Package Maintainer to
adopt it, usually after it gains votes in the AUR.

**For a new version:**
1. Set `pkgver` and reset `pkgrel=1`.
2. Run `updpkgsums`, then `makepkg --printsrcinfo > .SRCINFO`.
3. Commit and push.

## Fedora / RHEL / Alma: COPR (self-service, same day)

1. Log in at https://copr.fedorainfracloud.org with a Fedora account (FAS).
2. Create a project named `dnstraf` with the Fedora and EPEL 9/10 chroots.
3. Build from the spec: a "SCM" build pointing at this repo with spec
   `packaging/rpm/dnstraf.spec`, or upload a source RPM made with
   `rpmbuild -bs`.
4. Users install it with:
   ```
   dnf copr enable <your-fas-name>/dnstraf
   dnf install dnstraf
   ```

## Fedora and EPEL proper (weeks)

1. Join the packager group: https://docs.fedoraproject.org/en-US/package-maintainers/
2. Upload the spec and source RPM somewhere public (the COPR build will do).
3. File a **Package Review** request in Red Hat Bugzilla (product Fedora,
   component Package Review) titled `Review Request: dnstraf - Live DNS traffic
   monitor`. Your first package needs a sponsor; say so in the request.
   `fedora-review -b <bug>` runs the automated checks reviewers use.
4. After approval:
   1. Request the repository: `fedpkg request-repo dnstraf <bug>`.
   2. Import the source RPM and build in Koji.
   3. Push updates through Bodhi.
   4. Request `epel9`/`epel10` branches for RHEL and Alma.

## Debian (weeks to months) and Ubuntu

1. File an **ITP** bug: `reportbug wnpp`, choose "ITP". Then add
   `(Closes: #NNNNNN)` to the first `debian/changelog` entry.
2. Build the source package: put `debian/` into the unpacked tarball, rename
   the tarball to `dnstraf_0.3.0.orig.tar.gz`, then `dpkg-buildpackage -S`.
3. Upload it to https://mentors.debian.net.
4. File an **RFS** (request for sponsorship) bug against `sponsorship-requests`.
5. Once a Debian Developer uploads it, it goes through the NEW queue to
   unstable, then testing. Ubuntu syncs it into its development release
   automatically.

**Ubuntu PPA (self-service, same day):**
1. Create a Launchpad account with a GPG key.
2. In `debian/changelog` use the version `0.3.0-1~ppa1` and the series
   (e.g. `noble`).
3. Build with `debuild -S -sa` and upload with `dput ppa:<you>/dnstraf ...`.

## One build for every distribution: openSUSE Build Service

https://build.opensuse.org can build the RPM spec and the Debian directory for
Fedora, openSUSE, Debian, Ubuntu and Arch from one project, and publishes a
repository for each.

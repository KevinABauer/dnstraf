# Packaging dnstraf

**To submit the current release, follow [SUBMIT.md](SUBMIT.md):** filled-in
forms and commands for the AUR, COPR, Fedora, Debian and Ubuntu.

Ready-made packaging for the three big families, built from the release tarball
(`dnstraf-X.Y.Z.tar.gz` on the GitHub release, not GitHub's auto-generated
archive, so the checksum is ours):

| Directory | For | Installs as |
|---|---|---|
| `arch/` | Arch Linux: the AUR (`PKGBUILD` + `.SRCINFO`) | `/usr/bin/dnstraf` |
| `rpm/` | Fedora, EPEL (RHEL, Alma, Rocky), openSUSE, COPR (`dnstraf.spec`) | `%{_bindir}/dnstraf` |
| `../debian/` | Debian, Ubuntu, PPAs: at the top of the repository; copy it to `debian/` in the unpacked tarball | `/usr/bin/dnstraf` |

Every package:
- runs the offline test suite during the build (`tests/dnstraf-test.py`);
- points the script at the system `/usr/bin/python3`;
- installs the man page, the licence and the docs;
- depends only on Python 3.

## Test-build all of them

```
packaging/test-build.sh dnstraf-0.5.2.tar.gz            # arch debian fedora el10
packaging/test-build.sh dnstraf-0.5.2.tar.gz debian     # just one
```

The script uses podman (or `PODMAN=docker`), with a fresh container per
distribution and memory capped. For each one it:
1. builds the package;
2. runs the linter (namcap, lintian or rpmlint);
3. installs the package;
4. smoke-tests it by replaying the demo capture through the installed `dnstraf`
   (Debian: also runs the package's autopkgtest).

Packages and logs land in `./packaging-out/`.

Result for 0.4.0 (2026-12-11, on Arch, Debian trixie, Fedora 45 and AlmaLinux
10): all four built and installed, 117 tests passed in each build, the demo
replay decoded 4,340 events every time, and the Debian autopkgtest passed. The
lint output is expected:
- **namcap:** a known false positive about `python3`.
- **lintian:** only `initial-upload-closes-no-bugs` (add the ITP bug number).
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

1. Create an account on https://aur.archlinux.org and add an SSH key.
2. Publish with `packaging/arch/aur-publish.sh`. It checks the checksum
   against the published release, then clones the AUR repository, commits
   `PKGBUILD` and `.SRCINFO` and pushes.
3. Users install it with an AUR helper: `yay -S dnstraf`.

A move into Arch's official `[extra]` repo needs an Arch Package Maintainer to
adopt it, usually after it gains votes in the AUR.

**For a new version:**
1. Set `pkgver` and reset `pkgrel=1`.
2. Run `updpkgsums`, then `makepkg --printsrcinfo > .SRCINFO`.
3. Commit and push.

## Fedora / RHEL / Alma: COPR (self-service, same day)

1. Log in at https://copr.fedorainfracloud.org with a Fedora account (FAS).
2. Create a project named `dnstraf` with the chroots to build for.
3. Build from the spec: `copr-cli build dnstraf packaging/rpm/dnstraf.spec`
   (Copr fetches the release tarball), or a "SCM" build pointing at this
   repo with the same spec.
4. Users install it with:
   ```
   dnf copr enable kevinabauer/dnstraf
   dnf install dnstraf
   ```

## Fedora and EPEL proper (weeks)

1. Join the packager group: https://docs.fedoraproject.org/en-US/package-maintainers/
2. Upload the spec and source RPM somewhere public (the COPR build will do).
3. File a **Package Review** request in Red Hat Bugzilla (product Fedora,
   component Package Review) titled `Review Request: dnstraf - Live DNS traffic
   monitor`. A first package needs a sponsor; say so in the request.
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
   the tarball to `dnstraf_X.Y.Z.orig.tar.gz`, then `dpkg-buildpackage -S`.
3. Upload it to https://mentors.debian.net.
4. File an **RFS** (request for sponsorship) bug against `sponsorship-requests`.
5. Once a Debian Developer uploads it, it goes through the NEW queue to
   unstable, then testing. Ubuntu syncs it into its development release
   automatically.

**Ubuntu PPA (self-service, same day):**
1. Needs a Launchpad account with the signing key's public key on it.
2. In `debian/changelog` use the version `X.Y.Z-1~ppa1` and the series
   (e.g. `noble`).
3. Build with `debuild -S -sa` and upload with `dput ppa:<launchpad-id>/dnstraf ...`.

## One build for every distribution: openSUSE Build Service

https://build.opensuse.org can build the RPM spec and the Debian directory for
Fedora, openSUSE, Debian, Ubuntu and Arch from one project, and publishes a
repository for each.

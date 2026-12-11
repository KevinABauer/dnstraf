# Submitting dnstraf 0.4.0

The filled-in forms and commands for each repository, for release v0.4.0. The
general process, and what each step means, is in [README.md](README.md).

Checked on 2026-12-11: the name `dnstraf` is free in the AUR, Debian (no
package, no WNPP bug) and Fedora (no dist-git repository, no review request).

| Where | Who can do it | How long | Status |
|---|---|---|---|
| AUR (Arch) | anyone with an AUR account | same day | ready: run `aur-publish.sh` |
| COPR (Fedora, EPEL, Alma) | anyone with a Fedora account | same day | ready |
| Ubuntu PPA | anyone with a Launchpad account and a GPG key | same day | ready |
| Fedora and EPEL | a sponsored Fedora packager | weeks | review request below |
| Debian, then Ubuntu | a Debian Developer uploads it for you | weeks to months | ITP and RFS below |

Accounts and keys are yours: none of this can be done for you. The emails
below are drafts to send from kevin@bauer.jp.

## 1. AUR

1. Create an account at https://aur.archlinux.org/register and add your SSH
   public key under *My Account*.
2. From the repository root:
   ```
   packaging/arch/aur-publish.sh --check   # optional: the checks alone
   packaging/arch/aur-publish.sh
   ```
   It checks the checksum against the published release before pushing, then
   prints the package URL. Users then install with `yay -S dnstraf` or
   `paru -S dnstraf`.

## 2. COPR (Fedora, EPEL 9/10)

1. Log in at https://copr.fedorainfracloud.org with a Fedora account
   (https://accounts.fedoraproject.org), and save the API token from
   *API* into `~/.config/copr`.
2. Create the project and build the source RPM from the release:
   ```
   copr-cli create dnstraf --chroot fedora-rawhide-x86_64 --chroot fedora-45-x86_64 --chroot fedora-44-x86_64 \
       --chroot epel-9-x86_64 --chroot epel-10-x86_64 \
       --description "Live DNS traffic monitor in the style of iptraf-ng" \
       --instructions "dnf copr enable YOUR-FAS-NAME/dnstraf && dnf install dnstraf"
   copr-cli build dnstraf https://github.com/KevinABauer/dnstraf/releases/download/v0.4.0/dnstraf-0.4.0-1.fc45.src.rpm
   ```
   It's noarch, so one architecture per release is enough. Adjust the Fedora
   chroots to the releases current on the day (`copr-cli list-chroots`).

## 3. Fedora and EPEL proper

1. Create a Fedora account, sign the contributor agreement, and join the
   `packager` group process: https://docs.fedoraproject.org/en-US/package-maintainers/Joining_the_Package_Maintainers/
2. File the review request at
   https://bugzilla.redhat.com/enter_bug.cgi?product=Fedora&component=Package%20Review
   with:

   **Summary:** `Review Request: dnstraf - Live DNS traffic monitor in the style of iptraf-ng`

   **Description:**
   ```
   Spec URL: https://raw.githubusercontent.com/KevinABauer/dnstraf/v0.4.0/packaging/rpm/dnstraf.spec
   SRPM URL: https://github.com/KevinABauer/dnstraf/releases/download/v0.4.0/dnstraf-0.4.0-1.fc45.src.rpm
   Description:
   dnstraf shows DNS traffic on a full-screen terminal display in the style of
   iptraf-ng: a live list of queries and responses, query types by protocol
   (UDP and TCP over IPv4 and IPv6), response codes, response times, bandwidth
   overall and per query type, the busiest clients, names and zones, and signs
   of abuse such as amplification, query floods and random-subdomain attacks.
   It is a single Python 3 script with no dependencies beyond the standard
   library.
   Fedora Account System Username: YOUR-FAS-NAME

   This is my first package and I need a sponsor. I am the upstream author.
   The package builds and passes rpmlint on Fedora and AlmaLinux 10; %check
   runs the upstream offline test suite (117 checks).
   COPR builds: https://copr.fedorainfracloud.org/coprs/YOUR-FAS-NAME/dnstraf/
   ```
3. Doing a couple of informal reviews of other people's requests helps find a
   sponsor (https://fedoraproject.org/PackageReviewStatus/).
4. After approval: `fedpkg request-repo dnstraf BUG`, import the SRPM, build in
   Koji, submit the update in Bodhi, then `fedpkg request-branch epel9` and
   `epel10` for RHEL, Alma and Rocky.

## 4. Debian (Ubuntu follows automatically)

### 4.1 ITP: send this email

To `submit@bugs.debian.org`, from kevin@bauer.jp, plain text:

```
Subject: ITP: dnstraf -- live DNS traffic monitor in the style of iptraf-ng

Package: wnpp
Severity: wishlist
Owner: Kevin Bauer <kevin@bauer.jp>
X-Debbugs-Cc: debian-devel@lists.debian.org

* Package name    : dnstraf
  Version         : 0.4.0
  Upstream Contact: Kevin Bauer <kevin@bauer.jp>
* URL             : https://dnstraf.org
* License         : Expat
  Programming Lang: Python
  Description     : live DNS traffic monitor in the style of iptraf-ng

dnstraf shows DNS traffic on a full-screen terminal display in the style of
iptraf-ng: a live list of queries and responses, query types by protocol
(UDP and TCP over IPv4 and IPv6), response codes, response times, bandwidth
overall and per query type, the busiest clients, names and zones, and signs
of abuse such as amplification, query floods and random-subdomain attacks.
Any page can be saved to a text file with one key.

It captures with a raw packet socket and an in-kernel BPF filter, and can
also replay pcap files or print packets as text or JSON. It is a single
Python 3 script with no dependencies beyond the standard library.

Why it is useful: dnstop (in Debian) counts queries by source and name;
dnstraf adds the live list, response times paired query to response, abuse
detection with suggested actions, and bandwidth per query type, for operators
of authoritative and recursive servers. It watches the wire, so it works with
any DNS server software.

I am the upstream author and will maintain the package. I need a sponsor.
The packaging is at
https://github.com/KevinABauer/dnstraf/tree/master/packaging/debian
```

The reply gives the bug number. Then change the first line of
`packaging/debian/changelog` to `* Initial release. (Closes: #NNNNNNN)` and
commit (this also clears lintian's `initial-upload-closes-no-bugs`).

### 4.2 Build and upload the source package to mentors

On a Debian or Ubuntu machine with your GPG key:

```
sudo apt install devscripts debhelper dh-python dput-ng lintian
git clone https://github.com/KevinABauer/dnstraf.git          # packaging/debian from master
curl -LO https://github.com/KevinABauer/dnstraf/releases/download/v0.4.0/dnstraf-0.4.0.tar.gz
cp dnstraf-0.4.0.tar.gz dnstraf_0.4.0.orig.tar.gz
tar xzf dnstraf_0.4.0.orig.tar.gz
cp -r dnstraf/packaging/debian dnstraf-0.4.0/debian   # master, with the Closes: line in
cd dnstraf-0.4.0
debuild -S -sa -k<your-key-id>
cd .. && lintian -I --pedantic dnstraf_0.4.0-1_source.changes
dput mentors dnstraf_0.4.0-1_source.changes
```

Take `debian/` from master, not from the tarball: master has the ITP number
and a fixed autopkgtest (the tarball's copy pipes into `grep -q`, which fails
on the broken pipe). Register at https://mentors.debian.net first and upload
your GPG key there.
The page it gives you lists the package and its lintian results.

### 4.3 RFS: ask for a sponsor

`reportbug sponsorship-requests`, or email `submit@bugs.debian.org`:

```
Subject: RFS: dnstraf/0.4.0-1 [ITP] -- live DNS traffic monitor in the style of iptraf-ng

Package: sponsorship-requests
Severity: wishlist

Dear mentors,

I am looking for a sponsor for my package "dnstraf":

 * Package name     : dnstraf
   Version          : 0.4.0-1
   Upstream contact : Kevin Bauer <kevin@bauer.jp>
 * URL              : https://dnstraf.org
 * License          : Expat
 * Vcs              : https://github.com/KevinABauer/dnstraf
   Section          : net

The source builds the following binary packages:

  dnstraf - live DNS traffic monitor in the style of iptraf-ng

To access further information about this package, please visit:
https://mentors.debian.net/package/dnstraf/

Alternatively, you can download the package with 'dget' using this command:
  dget -x https://mentors.debian.net/debian/pool/main/d/dnstraf/dnstraf_0.4.0-1.dsc

Changes for the initial release:

 dnstraf (0.4.0-1) unstable; urgency=medium
 .
   * Initial release. (Closes: #NNNNNNN)

The package runs the upstream offline test suite at build time and has an
autopkgtest that replays a demo capture through the installed binary.

Regards,
--
  Kevin Bauer
```

Once a Debian Developer uploads it, it waits in the NEW queue, then reaches
unstable and testing. Ubuntu imports it into its development release
automatically.

## 5. Ubuntu PPA (now, for current Ubuntu releases)

1. Create a Launchpad account, upload your GPG key, and create a PPA named
   `dnstraf`.
2. For each Ubuntu series (e.g. `noble`, `questing`), in the unpacked source
   from step 4.2:
   ```
   dch -v 0.4.0-1~ppa1~noble1 -D noble "PPA build for noble."
   debuild -S -sa -k<your-key-id>
   dput ppa:YOUR-LAUNCHPAD-NAME/dnstraf ../dnstraf_0.4.0-1~ppa1~noble1_source.changes
   ```
   Users then: `sudo add-apt-repository ppa:YOUR-LAUNCHPAD-NAME/dnstraf && sudo apt install dnstraf`.

## For the next release

Bump `packaging/` as described in [CONTRIBUTING.md](../CONTRIBUTING.md), run
`packaging/test-build.sh`, then `aur-publish.sh` again and a new COPR build.
Debian and Fedora get the new version from their maintainers (you, once
sponsored) through their own tools: `uscan` for Debian, `fedpkg` for Fedora.

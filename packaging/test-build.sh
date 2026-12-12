#!/usr/bin/env bash
# packaging/test-build.sh: build, lint and install-test the Arch, Debian and
# RPM packages in throwaway containers.
#
#   packaging/test-build.sh RELEASE-TARBALL [arch|debian|fedora|el10 ...]
#
# Needs podman (or docker as PODMAN=docker). Every container is removed
# afterwards, memory is capped so a build can't starve the host, and the
# inputs are mounted read-only. Each
# installed package replays the demo capture as a smoke test. Built packages
# and lint output land in ./packaging-out/.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TARBALL=$(readlink -f "${1:?usage: test-build.sh dnstraf-X.Y.Z.tar.gz [distro...]}")
shift
DISTROS=("${@:-arch debian fedora el10}")
read -ra DISTROS <<<"${DISTROS[*]}"
PODMAN=${PODMAN:-podman}
VERSION=$(basename "$TARBALL" .tar.gz); VERSION=${VERSION#dnstraf-}
W=$(mktemp -d)          # mode 0700: nobody else can swap inputs or outputs
OUT=$PWD/packaging-out
mkdir -p "$OUT" "$W/in" "$W/out"
cp -r "$HERE" "$W/in/packaging"
cp -r "$HERE/../debian" "$W/in/debian"
cp "$TARBALL" "$W/in/"
trap 'rm -rf "$W"' EXIT

# The smoke test every installed package runs: build the demo capture with the
# tarball's generator, replay it through the installed dnstraf, count events.
SMOKE='
set -e
dnstraf --version
printf "first line: "; head -1 "$(command -v dnstraf)"
tar -xzf /w/dnstraf-*.tar.gz -C /tmp
python3 /tmp/dnstraf-*/tests/make-demo-pcap.py /tmp/demo.pcap >/dev/null
n=$(dnstraf --pcap /tmp/demo.pcap --json | grep -c "\"proto\"")
echo "demo replay: $n DNS events decoded"
[ "$n" -gt 100 ]
'

run() { # IMAGE SCRIPT
  "$PODMAN" run --rm --memory=600m --memory-swap=2g -e V="$VERSION" -e SMOKE="$SMOKE" \
    -v "$W/in":/w:ro,Z -v "$W/out":/out:Z "$1" bash -c "$2"
}

build_arch() {
  run docker.io/library/archlinux:latest '
set -e
pacman -Syu --noconfirm --needed base-devel namcap python >/dev/null 2>&1 ||
  pacman --disable-sandbox -Syu --noconfirm --needed base-devel namcap python >/dev/null
useradd -m b && mkdir /home/b/p
cp /w/packaging/arch/PKGBUILD /w/dnstraf-$V.tar.gz /home/b/p/ && chown -R b /home/b/p
cd /home/b/p
su b -c "makepkg --printsrcinfo > .SRCINFO && makepkg -f --noconfirm" > /out/arch-build.log 2>&1 || { tail -30 /out/arch-build.log; exit 1; }
grep -E "passed|failed" /out/arch-build.log | tail -1
cp .SRCINFO /out/arch.SRCINFO && cp *.pkg.tar.zst /out/
echo "--- namcap"; { namcap PKGBUILD; namcap *.pkg.tar.zst; } | tee /out/arch-lint.txt
echo "--- files"; pacman -Qlp *.pkg.tar.zst | awk "{print \$2}" | grep -v "/$"
pacman -U --noconfirm *.pkg.tar.zst >/dev/null
bash -c "$SMOKE"'
}

build_debian() {
  run docker.io/library/debian:sid '
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq --no-install-recommends \
  build-essential debhelper dh-python python3 lintian devscripts libwww-perl man-db >/dev/null
mkdir /b && cd /b
cp /w/dnstraf-$V.tar.gz dnstraf_$V.orig.tar.gz && tar -xzf dnstraf_$V.orig.tar.gz
cp -r /w/debian dnstraf-$V/debian
cd dnstraf-$V
dpkg-buildpackage -us -uc > /out/debian-build.log 2>&1 || { tail -30 /out/debian-build.log; exit 1; }
grep -E "passed|failed" /out/debian-build.log | tail -1
cd /b && cp *.deb *.dsc *.debian.tar.* /out/
echo "--- lintian"; lintian -I --pedantic --profile debian *.changes | tee /out/debian-lint.txt
echo "--- uscan"; (cd dnstraf-$V && uscan --report-status --no-download 2>&1 | tail -3)
echo "--- files"; dpkg -c dnstraf_*_all.deb | awk "{print \$6}" | grep -v "/$"
apt-get install -y -qq ./dnstraf_*_all.deb >/dev/null
bash -c "$SMOKE"
echo "--- autopkgtest"
apt-get install -y -qq --no-install-recommends autopkgtest >/dev/null
cd /b && autopkgtest ./dnstraf_*_all.deb ./dnstraf-$V -- null > /out/debian-autopkgtest.log 2>&1 ||
  { tail -30 /out/debian-autopkgtest.log; exit 1; }
grep -E "^(replay|demo replay)" /out/debian-autopkgtest.log'
}

build_rpm() { # IMAGE LABEL
  run "$1" '
set -e
dnf -y -q install rpm-build python3-devel man-db >/dev/null 2>&1
dnf -y -q install rpmlint >/dev/null 2>&1 || true
mkdir -p /b/SOURCES && cp /w/dnstraf-$V.tar.gz /b/SOURCES/
rpmbuild -ba --define "_topdir /b" /w/packaging/rpm/dnstraf.spec > /out/'"$2"'-build.log 2>&1 || { tail -30 /out/'"$2"'-build.log; exit 1; }
grep -E "passed|failed" /out/'"$2"'-build.log | tail -1
cp /b/RPMS/noarch/*.rpm /b/SRPMS/*.rpm /out/
if command -v rpmlint >/dev/null; then echo "--- rpmlint"; rpmlint /w/packaging/rpm/dnstraf.spec /b/RPMS/noarch/*.rpm /b/SRPMS/*.rpm | tee /out/'"$2"'-lint.txt; fi
echo "--- requires"; rpm -qp --requires /b/RPMS/noarch/*.rpm | grep -v rpmlib
echo "--- files"; rpm -qlp /b/RPMS/noarch/*.rpm
dnf -y -q install /b/RPMS/noarch/*.rpm >/dev/null 2>&1
bash -c "$SMOKE"'
}

status=0
for d in "${DISTROS[@]}"; do
  printf '\n===== %s =====\n' "$d"
  case $d in
    arch) build_arch ;;
    debian) build_debian ;;
    fedora) build_rpm registry.fedoraproject.org/fedora:latest fedora ;;
    el10) build_rpm docker.io/library/almalinux:10 el10 ;;
    *) echo "unknown distro $d"; false ;;
  esac
  rc=$?
  ((rc == 0)) && echo "== $d: OK" || { echo "== $d: FAILED ($rc)"; status=1; }
done
cp -r "$W/out/." "$OUT/"
printf '\npackages and logs: %s\n' "$OUT"
exit "$status"

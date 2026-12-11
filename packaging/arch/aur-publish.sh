#!/usr/bin/env bash
# packaging/arch/aur-publish.sh: push packaging/arch to the AUR as the dnstraf package.
#
#   packaging/arch/aur-publish.sh            # from the repository root
#   packaging/arch/aur-publish.sh --check    # only the checks, no AUR access needed
#
# Needs an AUR account with your SSH public key added (My Account -> SSH Public
# Key) and git. Before anything is pushed it checks that:
#   - PKGBUILD and .SRCINFO agree on pkgver and sha256sums;
#   - the checksum matches SHA256SUMS on the published GitHub release;
#   - the release tarball downloads and hashes to the same value.
# The first push creates the package; later pushes update it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
pkgver=$(sed -n "s/^pkgver=//p" "$HERE/PKGBUILD")
sum=$(sed -n "s/^sha256sums=('\([0-9a-f]\{64\}\)').*/\1/p" "$HERE/PKGBUILD")
rel=https://github.com/KevinABauer/dnstraf/releases/download/v$pkgver
[[ -n $sum ]] || { echo "PKGBUILD has no pinned sha256sums" >&2; exit 1; }
grep -qx "	pkgver = $pkgver" "$HERE/.SRCINFO" || { echo ".SRCINFO is not at $pkgver" >&2; exit 1; }
grep -qx "	sha256sums = $sum" "$HERE/.SRCINFO" || { echo ".SRCINFO checksum differs from PKGBUILD" >&2; exit 1; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
curl -fsSL "$rel/SHA256SUMS" -o "$W/SHA256SUMS"
grep -q "^$sum  dnstraf-$pkgver.tar.gz$" "$W/SHA256SUMS" ||
  { echo "the release's SHA256SUMS doesn't list $sum for dnstraf-$pkgver.tar.gz" >&2; exit 1; }
curl -fsSL "$rel/dnstraf-$pkgver.tar.gz" -o "$W/dnstraf-$pkgver.tar.gz"
echo "$sum  $W/dnstraf-$pkgver.tar.gz" | sha256sum -c --quiet
echo "release v$pkgver: checksum verified"
[[ ${1:-} != --check ]] || exit 0

git clone -q ssh://aur@aur.archlinux.org/dnstraf.git "$W/aur"
cp "$HERE/PKGBUILD" "$HERE/.SRCINFO" "$W/aur/"
cd "$W/aur"
git add PKGBUILD .SRCINFO
if git diff --cached --quiet; then
  echo "the AUR already has this version"
  exit 0
fi
git -c user.name="Kevin Bauer" -c user.email="kevin@bauer.jp" commit -q -m "dnstraf $pkgver"
git push -q origin HEAD:master
echo "pushed: https://aur.archlinux.org/packages/dnstraf"

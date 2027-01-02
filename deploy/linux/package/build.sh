#!/bin/sh
# Puts the package together (SPEC-043 §Operational §8), in the recipe's container:
#
#   sh build.sh <cg-agent> <copyright> <directory>
#
# It leaves cyberguard-agent_<version>_amd64.deb in the directory, and its copyright beside it, as
# cyberguard-agent-<version>-amd64-third-party-notices.txt, which a release publishes too. What it
# reads from the environment says what it is built from:
#
#   SOURCE_DATE_EPOCH    the date of the commit, in seconds (git show -s --format=%ct);
#   CG_RELEASE_VERSION   a release's X.Y.Z; or, for one that is no release,
#   CG_COMMIT            the commit's whole SHA. Its version is 0.0.0~<the date>.<the SHA>, which apt
#                        takes as older than any release and than any later commit.
#
# The same files and the same three give the same bytes.
set -eu
umask 022
here=$(dirname "$0")
agent=$1 copyright=$2 directory=$3

refuse() {
  echo "build.sh: $*" >&2
  exit 1
}
# One line, and all of it.
is() { [ "$(printf '%s\n' "$2" | wc -l)" -eq 1 ] && printf '%s\n' "$2" | grep -Eqx "$1"; }

SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-}
release=${CG_RELEASE_VERSION:-}
commit=${CG_COMMIT:-}
is '[1-9][0-9]*' "$SOURCE_DATE_EPOCH" || refuse "SOURCE_DATE_EPOCH is not the commit's date in seconds"
export SOURCE_DATE_EPOCH
if [ -n "$release" ]; then
  [ -z "$commit" ] || refuse "CG_RELEASE_VERSION and CG_COMMIT are both set"
  is '(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}' "$release" || refuse "CG_RELEASE_VERSION is not X.Y.Z"
  version=$release
else
  is '[0-9a-f]{40}' "$commit" || refuse "neither a CG_RELEASE_VERSION nor the whole SHA of CG_COMMIT"
  version="0.0.0~$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M%S).$commit"
fi

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"

# SPEC-043 §Data contracts §1. The folder of the configuration is the package's, and its files are
# the operator's.
install -D -m 0755 "$agent" "$root/usr/bin/cg-agent"
install -d -m 0755 "$root/etc/cyberguard"
install -D -m 0644 "$here/cg-agent.service" "$root/usr/lib/systemd/system/cg-agent.service"
install -D -m 0644 "$here/cyberguard-agent.conf" "$root/usr/lib/sysusers.d/cyberguard-agent.conf"
install -D -m 0644 "$here/agent.toml" "$root/usr/share/cyberguard-agent/agent.toml"
install -D -m 0644 "$copyright" "$root/usr/share/doc/cyberguard-agent/copyright"
size=$(find "$root" -type f -printf '%s\n' | awk '{ bytes += $1 } END { print int((bytes + 1023) / 1024) }')

install -d -m 0755 "$root/DEBIAN"
for script in postinst prerm postrm; do
  install -m 0755 "$here/$script" "$root/DEBIAN/$script"
done
cat > "$root/DEBIAN/control" <<CONTROL
Package: cyberguard-agent
Version: $version
Architecture: amd64
Maintainer: The CyberGuard Authors
Installed-Size: $size
Depends: systemd (>= 255.4)
Section: admin
Priority: optional
Homepage: https://github.com/AlmanInDaHouse/CyberGuard_Enterprise
Description: CyberGuard agent for Linux servers
 A service that says that its server is alive, and tells CyberGuard who enters
 by SSH and who uses sudo. It has an account of its own and no capability.
 .
 It starts nothing until the server is configured and enrolled.
CONTROL

find "$root" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +
# One thread: with more, the bytes depend on the machine.
dpkg-deb --root-owner-group --threads-max=1 --uniform-compression -Zxz \
  --build "$root" "$directory/cyberguard-agent_${version}_amd64.deb"
install -m 0644 "$copyright" "$directory/cyberguard-agent-$version-amd64-third-party-notices.txt"

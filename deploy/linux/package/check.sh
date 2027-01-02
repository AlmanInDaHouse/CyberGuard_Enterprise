#!/bin/sh
# What a release publishes of the agent for Linux, read before it is attested (SPEC-043 §Operational
# §10, point 5): sh check.sh <directory> <version>
#
# The directory has the package of that version and its notices, and nothing else. It installs
# nothing. What the package does when it is installed is for the tests of package-ci.
set -eu
directory=$1 version=$2
deb=cyberguard-agent_${version}_amd64.deb
notices=cyberguard-agent-$version-amd64-third-party-notices.txt

refuse() {
  echo "check.sh: $*" >&2
  exit 1
}

there=$(ls -A "$directory" | LC_ALL=C sort | tr '\n' ' ')
[ "$there" = "$notices $deb " ] || refuse "the directory has $there"

for field in Package=cyberguard-agent "Version=$version" Architecture=amd64 'Depends=systemd (>= 255.4)'; do
  said=$(dpkg-deb --field "$directory/$deb" "${field%%=*}")
  [ "$said" = "${field#*=}" ] || refuse "the package's ${field%%=*} is $said"
done

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
dpkg-deb --raw-extract "$directory/$deb" "$root"
said=$("$root/usr/bin/cg-agent" --version)
[ "$said" = "cg-agent $version" ] || refuse "the executable says that it is $said"
cmp -s "$root/usr/share/doc/cyberguard-agent/copyright" "$directory/$notices" || refuse "the notices are not the package's copyright"

expected='DEBIAN/control DEBIAN/postinst DEBIAN/postrm DEBIAN/prerm etc/cyberguard usr/bin/cg-agent usr/lib/systemd/system/cg-agent.service usr/lib/sysusers.d/cyberguard-agent.conf usr/share/cyberguard-agent/agent.toml usr/share/doc/cyberguard-agent/copyright '
# Its files, and the folders with nothing in them.
found=$(cd "$root" && find . \( ! -type d -o -empty \) -printf '%P\n' | LC_ALL=C sort | tr '\n' ' ')
[ "$found" = "$expected" ] || refuse "the package has $found"
echo "$deb and its notices: checked"

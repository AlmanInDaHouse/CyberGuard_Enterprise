#!/bin/sh
# What a release of the agent for Linux does not do (SPEC-043 Amendment 2027-01-01, item 9), read
# on the executable itself: sh check.sh <cg-agent>
#
# It has no console run. Without --service or --enroll it says so in one line, ends with 2, and
# leaves the configuration that a console takes, and the place of its identity, as they were.
set -eu
agent=$1
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
cd "$home"

# Sound for the console of a debug build, in the place where it looks without --config.
# Its anchor is a certificate of the agent's tests (TEST_CLIENT_CERT_PEM).
mkdir identity
cat > server-ca.pem <<EOF
-----BEGIN CERTIFICATE-----
MIIBczCCASWgAwIBAgIUNlfPyx/olnE258BmFTYeksUn77QwBQYDK2VwMC8xLTAr
BgNVBAMMJDAxOTM0YWJjLWRlZjAtNzAwMC04OWFiLTAwMDAwMDAwMDA5OTAeFw0y
NjA1MjEyMDU1NDhaFw0yNjA4MTkyMDU1NDhaMC8xLTArBgNVBAMMJDAxOTM0YWJj
LWRlZjAtNzAwMC04OWFiLTAwMDAwMDAwMDA5OTAqMAUGAytlcAMhANrgsIrWMwsR
kcYT4HYASqsfedvgJT1cuN4yO+6EWuVgo1MwUTAdBgNVHQ4EFgQUJREbBfjbOZLD
OZrxh0N6VmkEOZwwHwYDVR0jBBgwFoAUJREbBfjbOZLDOZrxh0N6VmkEOZwwDwYD
VR0TAQH/BAUwAwEB/zAFBgMrZXADQQAKUSegAHf/tARa/pLzs/dhkHaN/B2nnUht
XuDkz+eLU50kmGJUM68Sim/2RYfgeWxjPTGlJfjFOQTf9HXw0SMP
-----END CERTIFICATE-----
EOF
cat > agent.toml <<EOF
[server]
url = "https://127.0.0.1:9"
trust_anchor_path = "$home/server-ca.pem"

[agent]
id = "01934abc-def0-7000-89ab-000000000001"
hostname = "web-01"

[enrollment]
token = "made-up"
cert_path = "$home/identity/cert.pem"
key_path = "$home/identity/key.dat"
identity_path = "$home/identity/identity.json"
EOF
state() {
  find . -path ./said -prune -o -type f -exec sha256sum {} + | sort
  ls -laR --time-style=full-iso identity agent.toml server-ca.pem
}
mkdir said
before=$(state)

refused() {
  code=0
  timeout 20 "$agent" "$@" > said/out 2> said/err < /dev/null || code=$?
  lines=$(wc -l < said/err)
  if [ "$code" != 2 ] || [ "$lines" != 1 ] || [ -s said/out ] \
    || ! grep -q -e '--service' said/err || ! grep -q -e '--enroll' said/err; then
    echo "check.sh: cg-agent $*: code $code, and not 2 with one line that names --service and --enroll:"
    cat said/out said/err
    exit 1
  fi
  if [ "$(state)" != "$before" ]; then
    echo "check.sh: cg-agent $*: it changed what was there"
    exit 1
  fi
  echo "refused: cg-agent $*"
}
refused
refused --config "$home/agent.toml"
refused --config
refused --release-isolation
refused --service --config "$home/agent.toml"
refused --enroll --config "$home/agent.toml"
refused --service --enroll

# The two that it takes answer this machine, which is no server of an agent, in their own words.
"$agent" --service 2> said/err < /dev/null && exit 1
cat said/err
grep -q 'requires a start by systemd' said/err
"$agent" --enroll 2> said/err < /dev/null && exit 1
cat said/err
grep -q -e 'must not run as root' -e 'invalid config: /etc/cyberguard' said/err

"$agent" --help > said/help
if grep -q -e '--config' -e '--release-isolation' said/help; then
  echo "check.sh: --help tells of what it does not take"
  exit 1
fi
grep -e '--service' said/help
grep -e '--enroll' said/help

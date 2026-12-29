#!/usr/bin/env bash
# Downloads Microsoft's Windows 11 Enterprise evaluation, 64-bit, English (United States).
#   bash fetch-iso.sh <where to write the .iso>
# It follows the link of the evaluation centre's own page, stops at any host that is not Microsoft's,
# and then asks that the file's digest be on Microsoft's page about how to verify it. It fills in no
# form. On its output: the address without its query, the size and the digest.
set -euo pipefail

iso=$1
page='https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise'
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

stop() {
  printf '%s\n' "$*" >&2
  exit 1
}
only_microsoft() {
  local host=${1#https://}
  host=${host%%[/:?]*}
  case "$1" in https://*) ;; *) stop 'not an https address' ;; esac
  case "$host" in microsoft.com | *.microsoft.com) ;; *) stop "not a host of Microsoft's: $host" ;; esac
}
get() { curl -fsSL --proto '=https' --retry 3 "$@"; }
# The first link of the page whose tag has the first pattern and has not the second.
link_of() {
  grep -oE '<a [^>]*>' "$work/page.html" | sed -e 's/&amp;/\&/g' -e 's/&#61;/=/g' >"$work/links.txt"
  grep -iE "$1" "$work/links.txt" | grep -viE "$2" | sed -nE 's/.* href="(https:[^"]*)".*/\1/p' | sed -n 1p
}

only_microsoft "$(get -o "$work/page.html" -w '%{url_effective}' "$page")"
link=$(link_of 'culture=en-us.*(64-bit|x64)|(64-bit|x64).*culture=en-us' 'ltsc|arm') || true
[ -n "$link" ] || stop 'the page has no link for the 64-bit edition in English (United States)'
only_microsoft "$link"
address=$(get -I -o /dev/null -w '%{url_effective}' "$link")
only_microsoft "$address"

get -o "$iso" "$address"
digest=$(sha256sum "$iso" | cut -d' ' -f1)
printf 'address: %s\nbytes: %s\nsha256: %s\n' "${address%%\?*}" "$(stat -c %s "$iso")" "$digest"

verify=$(link_of 'verify the authenticity' '^$') || true
[ -n "$verify" ] || stop 'the page has no link about how to verify the file'
only_microsoft "$verify"
says=$(get -o "$work/verify.html" -w '%{url_effective}' "$verify")
only_microsoft "$says"
grep -qiF "$digest" "$work/verify.html" || stop "the digest is not on Microsoft's page: ${says%%\?*}"
printf 'the digest is on: %s\n' "${says%%\?*}"

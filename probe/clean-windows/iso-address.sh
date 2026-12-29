#!/usr/bin/env bash
# Prints the address of Microsoft's Windows 11 Enterprise evaluation, 64-bit, English (United States).
# It reads the evaluation centre's own page and follows its own link, and stops at any host that is
# not Microsoft's. Nothing is filled in and nothing is sent.
set -euo pipefail

page='https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise'
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$*" >&2; }
host_of() { sed -E 's#^https://([^/:?]+).*#\1#' <<<"$1"; }
only_microsoft() {
  case "$(host_of "$1")" in
    microsoft.com | *.microsoft.com) ;;
    *) say "not a host of Microsoft's: $(host_of "$1")"; exit 1 ;;
  esac
}

landed=$(curl -fsSL --proto '=https' --retry 3 -o "$work/page.html" -w '%{url_effective}' "$page")
only_microsoft "$landed"
say "page: ${landed%%\?*} ($(stat -c %s "$work/page.html") bytes)"

# Each download is a link of its own, with the language and the architecture in its label.
grep -oE '<a [^>]*href="https://[^"]*(fwlink|\.iso)[^"]*"[^>]*>' "$work/page.html" |
  sed -e 's/&amp;/\&/g' >"$work/links.txt" || true
say "download links on the page: $(wc -l <"$work/links.txt")"
sed -E 's/.*href="([^"]*)".*aria-label="([^"]*)".*/  \2 | \1/' "$work/links.txt" | head -60 >&2

link=$(grep -iE 'culture=en-us' "$work/links.txt" | grep -iE '64-bit|x64' | grep -viE 'ltsc|arm' |
  sed -E 's/.*href="([^"]*)".*/\1/' | head -1 || true)
if [ -z "$link" ]; then
  say 'no link for the 64-bit edition in English (United States)'
  exit 1
fi
only_microsoft "$link"
address=$(curl -fsSIL --proto '=https' --retry 3 -o "$work/head.txt" -w '%{url_effective}' "$link")
only_microsoft "$address"
say "medium: ${address%%\?*}"
grep -iE '^(HTTP/|content-length|last-modified|content-type)' "$work/head.txt" | tr -d '\r' | tail -4 >&2
printf '%s\n' "$address"

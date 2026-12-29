#!/usr/bin/env bash
# Runs fetch-iso.sh with a curl that writes a few bytes instead of the medium. The script has to find
# the address and Microsoft's page of digests, and to refuse those bytes, which that page does not list.
set -euo pipefail
script=$(realpath "$1")
bin=$(mktemp -d)
cat >"$bin/curl" <<'EOF'
#!/usr/bin/env bash
out='' last='' head=0
args=("$@")
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift ;; -I) head=1 ;; esac
  last=$1
  shift
done
case "$last" in
  *.iso*) if [ "$head" = 0 ]; then echo 'not the medium' >"$out"; exit 0; fi ;;
esac
exec /usr/bin/curl "${args[@]}"
EOF
chmod +x "$bin/curl"
code=0
PATH="$bin:$PATH" bash "$script" "$bin/windows.iso" 2>&1 | tee "$bin/said.txt" || code=$?
echo "exit $code"
[ "$code" = 1 ]
grep -q '^address: https://[a-z.-]*\.microsoft\.com/.*CLIENTENTERPRISEEVAL.*x64.*en-us\.iso$' "$bin/said.txt"
grep -q "^the digest is not on Microsoft's page: https://support\.microsoft\.com/" "$bin/said.txt"
# The digest of the medium that was installed is on that page: the check would have let it by.
page=$(sed -n "s/^the digest is not on Microsoft's page: //p" "$bin/said.txt")
/usr/bin/curl -fsSL "$page" | grep -ciF bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38

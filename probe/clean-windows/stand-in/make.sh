#!/usr/bin/env bash
# Runs make.sh with a QEMU that starts nothing: it lists the exchange disk and the machine's options.
set -euo pipefail
script=$(realpath "$1")
bin=$(mktemp -d)
cat >"$bin/qemu-system-x86_64" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" | grep -vE '^-' | sed -e 's#/[^ ,]*/##g'
image=$(printf '%s\n' "$@" | sed -n 's/^id=exchange,.*file=//p')
mdir -i "$image" -/ -b ::/
EOF
chmod +x "$bin/qemu-system-x86_64"
echo 'not the medium' >"$bin/windows.iso"
code=0
PATH="$bin:$PATH" bash "$script" "$bin/windows.iso" "$bin/result" 1 2>&1 | tee "$bin/said.txt" || code=$?
echo "exit $code"
[ "$code" = 1 ]
for name in Autounattend.xml gathering/gather.ps1 gathering/gather-services.ps1 gathering/gather-takes.ps1 gathering/at-first-logon.ps1; do
  grep -qiF "$name" "$bin/said.txt"
done
grep -q 'the scripts did not reach their end' "$bin/said.txt"

#!/usr/bin/env bash
# Runs the overlay-only decoder probes: each *_audit_test.go.txt is injected into
# its package with go test -overlay, so nothing in the tree changes.
# Usage (from the repository root): repro/issue-131/audit/run-audit.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
ov="$(mktemp)"; trap 'rm -f "$ov"' EXIT
cat > "$ov" <<JSON
{"Replace": {
 "$root/interpreter/php/zz_audit_test.go": "$here/php_audit_test.go.txt",
 "$root/interpreter/python/zz_audit_test.go": "$here/python_audit_test.go.txt",
 "$root/libc/zz_audit_test.go": "$here/libc_audit_test.go.txt",
 "$root/asm/amd/zz_audit_test.go": "$here/amd_audit_test.go.txt",
 "$root/asm/arm/zz_audit_test.go": "$here/arm_audit_test.go.txt",
 "$root/interpreter/nodev8/zz_audit_test.go": "$here/nodev8_audit_test.go.txt"
}}
JSON
cd "$root"
go test -count=1 -p 2 -overlay "$ov" -run '^TestAudit(Decoders|ReadBytecodeLength)$' -v \
	./interpreter/php/ ./interpreter/python/ ./libc/ ./asm/amd/ ./asm/arm/ ./interpreter/nodev8/ 2>&1 |
	/usr/bin/grep -aE "AUDIT|^(ok|FAIL|---)" | cut -c1-400

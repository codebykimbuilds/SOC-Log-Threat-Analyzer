#!/bin/bash

# SOC Log & Threat Analyzer
# Automated syslog regression tests
# Author: Kim Källström

set -euo pipefail

# Navigate to project root
cd "$(dirname "$0")/.."

# Create temporary test log
log=$(mktemp)

# Remove temporary file when finished
trap 'rm -f -- "$log"' EXIT

# Create synthetic SSH events
cat > "$log" <<'EOF'
Dec  9 10:00:00 lab sshd[1]: Failed password for demo from 192.0.2.1 port 50000 ssh2
Dec  9 10:01:00 lab sshd[2]: Accepted password for demo from 192.0.2.1 port 50001 ssh2
Feb 30 10:01:00 lab sshd[3]: Failed password for demo from 192.0.2.1 port 50002 ssh2
2026-12-09T10:02:00Z lab sshd[4]: Failed password for demo from 192.0.2.2 port 50003 ssh2
EOF

echo "Starting automated tests..."

# Test 1: Original ISO 8601 support
echo "Test 1: ISO 8601"

bash analyzer.sh "$log" 10 5 offline |
    grep -Fx 'Recognized events: 1'

echo "PASS"

# Test 2: Traditional syslog support
echo "Test 2: Syslog parsing"

bash analyzer.sh --syslog-year 2026 "$log" 10 5 offline |
    grep -Fx 'Recognized events: 3'

echo "PASS"

# Test 3: Invalid year handling
echo "Test 3: Invalid year"

status=0

bash analyzer.sh --syslog-year abc "$log" 10 5 offline \
    2>/dev/null || status=$?

if [[ "$status" -ne 2 ]]; then
    echo "FAIL: Expected exit code 2"
    exit 1
fi

echo "PASS"

echo "=================================="
echo "All automated tests passed!"
echo "=================================="

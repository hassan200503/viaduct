#!/bin/bash
# End-to-end verification inside the Docker topology. Every check uses the real
# client SOCKS5 listener with remote DNS; nothing shortcuts the tunnel.
set -euo pipefail

DASH="${DASHBOARD_URL:-http://client:8787}"
SOCKS="${SOCKS_ADDR:-socks5h://client:1080}"
ORIGIN="${ORIGIN_URL:-http://origin:9000}"
fail=0

pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; fail=1; }

wait_ready() {
    for _ in $(seq 1 300); do
        body=$(curl -fsS "$DASH/api/status" 2>/dev/null || true)
        if printf '%s' "$body" | grep -q '"session_active":true' \
            && printf '%s' "$body" | grep -q '"paired":true'; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

echo "== waiting for paired end-to-end session =="
if wait_ready; then pass "dashboard reports connected + paired session"; else fail "tunnel never became ready"; fi

echo "== origin through the tunnel (domain name, remote DNS) =="
health=$(curl -fsS --max-time 20 --socks5-hostname "${SOCKS#socks5h://}" "$ORIGIN/healthz" || true)
if [ "$health" = "origin ok" ]; then pass "origin /healthz through SOCKS5"; else fail "origin health got: $health"; fi

echo "== 8 MiB download integrity =="
# The origin serves a 32 KiB chunk of repeating a..z, restarted per chunk.
expect=$(awk 'BEGIN{s="abcdefghijklmnopqrstuvwxyz"; for(c=0;c<256;c++) for(i=0;i<32768;i++) printf "%s", substr(s,(i%26)+1,1)}' | sha256sum | cut -d' ' -f1)
got=$(curl -fsS --max-time 300 --socks5-hostname "${SOCKS#socks5h://}" "$ORIGIN/bytes?n=8388608" | sha256sum | cut -d' ' -f1)
if [ "$expect" = "$got" ]; then pass "8 MiB payload byte-exact ($got)"; else fail "payload mismatch"; fi

echo "== 4 MiB upload echo integrity =="
tmp=$(mktemp)
head -c 4194304 /dev/urandom > "$tmp"
sum_in=$(sha256sum "$tmp" | cut -d' ' -f1)
sum_out=$(curl -fsS --max-time 300 --socks5-hostname "${SOCKS#socks5h://}" -H 'Content-Type: application/octet-stream' --data-binary @"$tmp" "$ORIGIN/echo" | sha256sum | cut -d' ' -f1)
rm -f "$tmp"
if [ "$sum_in" = "$sum_out" ]; then pass "upload echo byte-exact"; else fail "upload echo mismatch"; fi

echo "== 24 concurrent channels =="
# 24 simultaneous opens on a 1%-loss netem link can lose an individual
# connection to a transient reset; retry those, but a broken path still fails
# the whole batch.
seq 1 24 | xargs -P 24 -I{} sh -c 'curl -fsS --max-time 120 --retry 2 --retry-delay 1 --retry-all-errors --socks5-hostname '"${SOCKS#socks5h://}"' "'"$ORIGIN"'/bytes?n=262144" -o /dev/null' \
    && pass "24 parallel transfers" || fail "parallel transfers failed"

echo "== relay health/status =="
relay_status=$(curl -fsS "http://relay:8081/status" || true)
if printf '%s' "$relay_status" | grep -q '"paired":true'; then pass "relay reports paired"; else fail "relay status: $relay_status"; fi
if printf '%s' "$relay_status" | grep -qi 'e2e_key'; then fail "relay status leaks e2e key"; else pass "relay status carries no key material"; fi

echo "== dashboard reflects reality =="
dash=$(curl -fsS "$DASH/api/status" || true)
if printf '%s' "$dash" | grep -q '"connected":true'; then pass "dashboard reports client connected"; else fail "dashboard state"; fi
if printf '%s' "$dash" | grep -q '"history"'; then pass "dashboard exposes throughput history"; else fail "dashboard history missing"; fi

echo "== throughput sample =="
# Sanity floor only; byte-exact checks above prove correctness. Clean
# topology uses 0.50 MiB/s; the impaired overlay sets 0.10 MiB/s because
# 1% loss at 45ms one-way caps samples near 0.2 MiB/s.
start=$(date +%s%N)
curl -fsS --max-time 300 --socks5-hostname "${SOCKS#socks5h://}" "$ORIGIN/bytes?n=8388608" -o /dev/null
end=$(date +%s%N)
elapsed_ms=$(( (end - start) / 1000000 ))
mibps=$(awk "BEGIN{printf \"%.2f\", 8 / ($elapsed_ms / 1000.0)}")
min_mibps="${MIN_MIBPS:-0.50}"
echo "info  8 MiB in ${elapsed_ms} ms (${mibps} MiB/s, floor ${min_mibps} MiB/s)"
if awk "BEGIN{exit !($mibps < $min_mibps)}"; then
    fail "throughput ${mibps} MiB/s below floor ${min_mibps} MiB/s"
else
    pass "throughput ${mibps} MiB/s meets floor ${min_mibps} MiB/s"
fi

if [ "$fail" -ne 0 ]; then
    echo "== result: FAILED =="
    exit 1
fi
echo "== result: ALL CHECKS PASSED =="

#!/bin/sh
# Start the client dashboard + SOCKS proxy in the background for a quick local
# trial, writing logs and a pidfile under ./run.
# Usage: ./scripts/dev-client.sh [config]
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
config="${1:-$root/run/client.json}"
log="$root/run/client.log"
pid="$root/run/client.pid"

mkdir -p "$root/run"
if [ -f "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null; then
    echo "client already running (pid $(cat "$pid"))"
    exit 0
fi

go run "$root/cmd/viaduct" client -config "$config" >"$log" 2>&1 &
echo $! > "$pid"
echo "client started (pid $(cat "$pid")), log: $log"
echo "dashboard: http://127.0.0.1:8787  socks5: 127.0.0.1:1080"

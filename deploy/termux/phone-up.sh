#!/data/data/com.termux/files/usr/bin/bash
# Start, keep alive, inspect, or stop the Viaduct phone side.
#
# Phone-hosted mode (relay.json plus relay.pem and relay-key.pem present):
#   starts the relay (listening on the hotspot) AND the agent, each in its own
#   restart loop. This is the "Viaduct" hotspot design.
# Agent-only mode (no relay files): starts just the agent, as before.
#
# Usage:
#   bash ~/.viaduct/phone-up.sh            start (or say it is already running)
#   bash ~/.viaduct/phone-up.sh --restart  stop, then start fresh
#   bash ~/.viaduct/phone-up.sh --status   show processes and local endpoints
#   bash ~/.viaduct/phone-up.sh --stop     stop loops and processes
set -u

BASE="${VIADUCT_HOME:-$HOME/.viaduct}"
ACTION="${1:-start}"

for f in viaduct agent.json ca.pem agent.pem agent-key.pem; do
  if [ ! -f "$BASE/$f" ]; then
    echo "missing $BASE/$f" >&2
    echo "Run the one-time installer first: bash /sdcard/Download/viaduct-phone/install-phone.sh" >&2
    exit 1
  fi
done

STACK=0
if [ -f "$BASE/relay.json" ] && [ -f "$BASE/relay.pem" ] && [ -f "$BASE/relay-key.pem" ]; then
  STACK=1
elif [ -f "$BASE/relay.json" ]; then
  echo "relay.json found but relay.pem or relay-key.pem is missing; refusing to guess" >&2
  exit 1
fi

find_pid() {
  pattern="$1"
  if command -v pgrep >/dev/null 2>&1; then
    pgrep -f "$pattern" 2>/dev/null | head -n 1
    return 0
  fi
  return 0
}

agent_pid() {
  pid="$(find_pid "$BASE/viaduct agent" || true)"
  if [ -n "$pid" ]; then
    echo "$pid"
    return 0
  fi
  if [ -f "$BASE/agent.pid" ]; then
    p="$(cat "$BASE/agent.pid" 2>/dev/null || true)"
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      echo "$p"
    fi
  fi
}

relay_pid() {
  if [ "$STACK" -ne 1 ]; then
    return 0
  fi
  pid="$(find_pid "$BASE/viaduct relay" || true)"
  if [ -n "$pid" ]; then
    echo "$pid"
    return 0
  fi
  if [ -f "$BASE/relay.pid" ]; then
    p="$(cat "$BASE/relay.pid" 2>/dev/null || true)"
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      echo "$p"
    fi
  fi
}

show_status() {
  ap="$(agent_pid || true)"
  rp="$(relay_pid || true)"
  echo "mode: $( [ "$STACK" -eq 1 ] && echo 'phone-hosted relay + agent' || echo 'agent-only' )"
  echo "agent pid: ${ap:-not running}"
  if [ "$STACK" -eq 1 ]; then
    echo "relay pid: ${rp:-not running}"
  fi
  if command -v curl >/dev/null 2>&1; then
    if [ "$STACK" -eq 1 ]; then
      echo ""
      echo "relay local health:"
      curl -s --max-time 3 http://127.0.0.1:8081/status || true
      echo
    fi
    echo "agent local stats:"
    curl -s --max-time 3 http://127.0.0.1:8082/stats || true
    echo
  fi
  echo ""
  echo "non-loopback IPv4 addresses (the hotspot address is usually 192.168.x.1):"
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show 2>/dev/null | awk '{print "  " $2 " " $4}' | grep -v ' lo ' || true
  elif command -v ifconfig >/dev/null 2>&1; then
    ifconfig 2>/dev/null | awk '/^[a-zA-Z0-9]/ { iface=$1 } /inet / { print "  " iface " " $2 }' | grep -v '^  lo ' || true
  else
    echo "  (ip/ifconfig not found)"
  fi
  if [ "$STACK" -eq 1 ]; then
    echo ""
    echo "Relay dashboard from the PC: http://<hotspot-address>:48451/ (token required)"
    echo "Relay log:   $BASE/relay.log"
    echo "Dashboard token file on the PC: secrets/hotspot-dashboard-token.txt"
  fi
  echo "Agent log:   $BASE/agent.log"
}

stop_all() {
  # Kill the old agent-only supervisor pid file too, if present.
  for pf in "$BASE/stack.pid" "$BASE/agent.pid" "$BASE/relay.pid" "$BASE/agent-loop.pid" "$BASE/relay-loop.pid"; do
    if [ -f "$pf" ]; then
      p="$(cat "$pf" 2>/dev/null || true)"
      if [ -n "$p" ]; then
        kill "$p" 2>/dev/null || true
      fi
      rm -f "$pf"
    fi
  done
  if command -v pkill >/dev/null 2>&1; then
    pkill -f "$BASE/viaduct agent" 2>/dev/null || true
    pkill -f "$BASE/viaduct relay" 2>/dev/null || true
  fi
  sleep 1
  if command -v pkill >/dev/null 2>&1; then
    pkill -9 -f "$BASE/viaduct agent" 2>/dev/null || true
    pkill -9 -f "$BASE/viaduct relay" 2>/dev/null || true
  fi
  sleep 1
}

case "$ACTION" in
  --status|status)
    show_status
    exit 0
    ;;
  --stop|stop)
    stop_all
    echo "Viaduct phone processes stopped."
    exit 0
    ;;
  --restart|restart)
    stop_all
    ;;
  start|--start|"")
    ap="$(agent_pid || true)"
    rp="$(relay_pid || true)"
    if [ -n "$ap" ] && { [ "$STACK" -ne 1 ] || [ -n "$rp" ]; }; then
      echo "Viaduct phone side is already running (agent ${ap}$( [ "$STACK" -eq 1 ] && echo ", relay $rp" ))."
      show_status
      exit 0
    fi
    # Partial start: stop the leftover half so the supervisor owns both.
    if [ -n "$ap" ] || [ -n "$rp" ]; then
      stop_all
    fi
    ;;
  *)
    echo "usage: $0 [--restart|--status|--stop]" >&2
    exit 2
    ;;
esac

if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock
else
  echo "note: termux-wake-lock is not installed; Android may sleep the CPU. Install Termux:API for a wake lock." >&2
fi

# One supervisor loop. Each service has its own restart loop so a crash in one
# never stops the other. The phone stays online while these processes live.
nohup sh -c '
  BASE="$1"
  STACK="$2"
  if [ "$STACK" = "1" ]; then
    (
      while true; do
        echo "$(date -u +%FT%TZ) starting relay" >> "$BASE/relay.log"
        "$BASE/viaduct" relay -config "$BASE/relay.json" >> "$BASE/relay.log" 2>&1
        echo "$(date -u +%FT%TZ) relay exited; restart in 3s" >> "$BASE/relay.log"
        sleep 3
      done
    ) &
    echo $! > "$BASE/relay-loop.pid"
  fi
  while true; do
    echo "$(date -u +%FT%TZ) starting agent" >> "$BASE/agent.log"
    "$BASE/viaduct" agent -config "$BASE/agent.json" >> "$BASE/agent.log" 2>&1
    echo "$(date -u +%FT%TZ) agent exited; restart in 3s" >> "$BASE/agent.log"
    sleep 3
  done
' sh "$BASE" "$STACK" >/dev/null 2>&1 &
SUP_PID=$!
echo "$SUP_PID" > "$BASE/stack.pid"

# Give both processes a moment to bind and authenticate.
sleep 4
if [ -f "$BASE/relay.log" ] && [ "$STACK" -eq 1 ]; then
  echo "relay pid (child): $(relay_pid || true)"
fi
echo "agent pid (child): $(agent_pid || true)"
echo "supervisor pid: $SUP_PID"
echo ""
show_status

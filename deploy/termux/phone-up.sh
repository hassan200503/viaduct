#!/data/data/com.termux/files/usr/bin/bash
# Start, keep alive, inspect, or stop the Viaduct phone side.
#
# Phone-hosted mode (relay.json plus relay.pem and relay-key.pem present):
#   starts the relay AND the agent under one supervisor. The supervisor
#   restarts either process within seconds if it exits, keeps a heartbeat
#   file, renews the Termux wake lock, and rotates large logs.
# Agent-only mode (no relay files): supervises just the agent.
#
# Auto-start paths use "--auto": they start only if the user has not stopped
# Viaduct with "--stop". "start" (or no argument) always starts, even after a
# previous stop, so one command is enough to bring it back.
#
# Usage:
#   viaduct-phone                     start (or report already running)
#   bash phone-up.sh --start          same as start
#   bash phone-up.sh --auto           start only if not stopped by the user
#   bash phone-up.sh --restart        stop, then start fresh
#   bash phone-up.sh --status         show supervisor, heartbeat and endpoints
#   bash phone-up.sh --stop           stop and stay stopped until --start
set -u

BASE="${VIADUCT_HOME:-$HOME/.viaduct}"
ACTION="${1:-start}"
SUP_PIDFILE="$BASE/supervisor.pid"
HEARTBEAT="$BASE/heartbeat"
STOPPED="$BASE/stopped.flag"
SUPERVISOR_LOG="$BASE/supervisor.log"

log_line() {
  printf '%s %s\n' "$(date -u +%FT%TZ 2>/dev/null || date)" "$*"
}

pid_alive() {
  p="${1:-}"
  case "$p" in
    ""|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$p" 2>/dev/null || return 1
  if [ -r "/proc/$p/stat" ]; then
    line=""
    IFS= read -r line 2>/dev/null < "/proc/$p/stat" || true
    if [ -n "$line" ]; then
      rest="${line##*) }"
      state="${rest%% *}"
      [ "$state" = "Z" ] && return 1
    fi
  fi
  return 0
}

sup_pid() {
  if [ -f "$SUP_PIDFILE" ]; then
    p="$(cat "$SUP_PIDFILE" 2>/dev/null || true)"
    if pid_alive "$p"; then
      echo "$p"
      return 0
    fi
  fi
  if command -v pgrep >/dev/null 2>&1; then
    p="$(pgrep -f "$BASE/phone-up.sh --supervise" 2>/dev/null | head -n 1 || true)"
    if pid_alive "$p"; then
      echo "$p"
      return 0
    fi
  fi
  return 0
}

acquire_wakelock() {
  if command -v termux-wake-lock >/dev/null 2>&1; then
    termux-wake-lock >/dev/null 2>&1 || true
  fi
}

kill_children() {
  for name in relay agent; do
    pf="$BASE/$name.pid"
    if [ -f "$pf" ]; then
      p="$(cat "$pf" 2>/dev/null || true)"
      if pid_alive "$p"; then
        kill "$p" 2>/dev/null || true
      fi
      rm -f "$pf"
    fi
  done
  # Give children a moment, then force any that ignored TERM.
  sleep 1
  if command -v pkill >/dev/null 2>&1; then
    pkill -f "$BASE/viaduct relay" 2>/dev/null || true
    pkill -f "$BASE/viaduct agent" 2>/dev/null || true
    sleep 0.3
    pkill -9 -f "$BASE/viaduct relay" 2>/dev/null || true
    pkill -9 -f "$BASE/viaduct agent" 2>/dev/null || true
  fi
  for name in relay agent; do
    pf="$BASE/$name.pid"
    if [ -f "$pf" ]; then
      p="$(cat "$pf" 2>/dev/null || true)"
      if pid_alive "$p"; then
        kill -9 "$p" 2>/dev/null || true
      fi
      rm -f "$pf"
    fi
  done
}

rotate_log() {
  log="$1"
  [ -f "$log" ] || return 0
  sz="$(wc -c < "$log" 2>/dev/null || echo 0)"
  case "${sz:-0}" in *[!0-9]*) sz=0 ;; esac
  if [ "$sz" -gt 1048576 ]; then
    mv -f "$log" "$log.1" 2>/dev/null || true
  fi
}

start_child() {
  name="$1"
  log="$BASE/$name.log"
  rotate_log "$log"
  log_line "starting $name" >> "$log"
  "$BASE/viaduct" "$name" -config "$BASE/$name.json" >> "$log" 2>&1 &
  CHILD_PID=$!
  echo "$CHILD_PID" > "$BASE/$name.pid"
}

cleanup_children() {
  for pid_var in RELAY_PID AGENT_PID; do
    eval "p=\${$pid_var:-}"
    if pid_alive "$p"; then
      kill "$p" 2>/dev/null || true
    fi
  done
  i=0
  while [ "$i" -lt 6 ]; do
    any=0
    for pid_var in RELAY_PID AGENT_PID; do
      eval "p=\${$pid_var:-}"
      pid_alive "$p" && any=1
    done
    [ "$any" -eq 0 ] && break
    sleep 0.5
    i=$((i + 1))
  done
  for pid_var in RELAY_PID AGENT_PID; do
    eval "p=\${$pid_var:-}"
    if pid_alive "$p"; then
      kill -9 "$p" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  rm -f "$BASE/relay.pid" "$BASE/agent.pid" "$HEARTBEAT" "$SUP_PIDFILE"
}

supervise() {
  echo "$$" > "$SUP_PIDFILE"
  STOP_REQUESTED=0
  RELAY_PID=""
  AGENT_PID=""
  last_wake=""
  trap 'STOP_REQUESTED=1' TERM INT
  log_line "supervisor started pid=$$ stack=$STACK" >> "$SUPERVISOR_LOG"
  while [ "$STOP_REQUESTED" -eq 0 ] && [ ! -f "$STOPPED" ]; do
    now="$(date +%s 2>/dev/null || echo 0)"
    if [ -z "$last_wake" ] || [ $((now - last_wake)) -ge 60 ]; then
      acquire_wakelock
      last_wake="$now"
    fi

    if [ "$STACK" -eq 1 ] && ! pid_alive "$RELAY_PID"; then
      if [ -n "$RELAY_PID" ]; then
        wait "$RELAY_PID" 2>/dev/null || true
        log_line "relay exited; restarting" >> "$SUPERVISOR_LOG"
      fi
      start_child relay
      RELAY_PID="$CHILD_PID"
    fi
    if ! pid_alive "$AGENT_PID"; then
      if [ -n "$AGENT_PID" ]; then
        wait "$AGENT_PID" 2>/dev/null || true
        log_line "agent exited; restarting" >> "$SUPERVISOR_LOG"
      fi
      start_child agent
      AGENT_PID="$CHILD_PID"
    fi

    if printf '%s supervisor ok relay=%s agent=%s\n' "$(log_line)" "${RELAY_PID:-none}" "${AGENT_PID:-none}" > "$HEARTBEAT.tmp" 2>/dev/null; then
      mv -f "$HEARTBEAT.tmp" "$HEARTBEAT" 2>/dev/null || true
    fi
    sleep 2
  done
  cleanup_children
  log_line "supervisor stopped pid=$$" >> "$SUPERVISOR_LOG"
}

stop_all() {
  # The flag is created first: the supervisor exits, and "--auto" will not
  # bring Viaduct back until the user explicitly starts it again.
  touch "$STOPPED"
  sup="$(sup_pid || true)"
  if [ -n "$sup" ]; then
    kill -TERM "$sup" 2>/dev/null || true
    i=0
    while pid_alive "$sup" && [ "$i" -lt 16 ]; do
      sleep 0.5
      i=$((i + 1))
    done
    if pid_alive "$sup"; then
      kill -9 "$sup" 2>/dev/null || true
    fi
  fi
  kill_children
  rm -f "$SUP_PIDFILE" "$HEARTBEAT"
  log_line "stopped by user" >> "$SUPERVISOR_LOG"
}

show_status() {
  sup="$(sup_pid || true)"
  echo "mode: $( [ "$STACK" -eq 1 ] && echo 'phone-hosted relay + agent' || echo 'agent-only' )"
  if [ -f "$STOPPED" ]; then
    echo "user stop flag: SET (auto-start is paused until you run viaduct-phone)"
  else
    echo "user stop flag: clear"
  fi
  echo "supervisor pid: ${sup:-not running}"
  if [ -f "$HEARTBEAT" ]; then
    echo "heartbeat: $(cat "$HEARTBEAT" 2>/dev/null || true)"
  else
    echo "heartbeat: none"
  fi
  for name in relay agent; do
    if [ "$name" = "relay" ] && [ "$STACK" -ne 1 ]; then
      continue
    fi
    pid=""
    [ -f "$BASE/$name.pid" ] && pid="$(cat "$BASE/$name.pid" 2>/dev/null || true)"
    if pid_alive "$pid"; then
      echo "$name pid: $pid (alive)"
    else
      echo "$name pid: ${pid:-none} (not running)"
    fi
  done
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
  echo "Supervisor log: $SUPERVISOR_LOG"
}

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

case "$ACTION" in
  --supervise|supervise)
    supervise
    exit 0
    ;;
  --status|status)
    show_status
    exit 0
    ;;
  --stop|stop)
    stop_all
    echo "Viaduct phone side stopped. Auto-start is paused; run viaduct-phone to start again."
    exit 0
    ;;
  --restart|restart)
    stop_all
    rm -f "$STOPPED"
    ACTION="start"
    ;;
  --auto|auto)
    if [ -f "$STOPPED" ]; then
      echo "Viaduct was stopped by the user; not auto-starting."
      exit 0
    fi
    ACTION="start"
    ;;
  start|--start|"")
    rm -f "$STOPPED"
    ACTION="start"
    ;;
  *)
    echo "usage: $0 [--start|--auto|--restart|--status|--stop]" >&2
    exit 2
    ;;
esac

# Explicit start from here.
sup="$(sup_pid || true)"
if [ -n "$sup" ]; then
  echo "Viaduct phone side is already running (supervisor pid $sup)."
  show_status
  exit 0
fi

# Remove leftovers from an unclean shutdown before starting fresh.
kill_children
rm -f "$SUP_PIDFILE" "$HEARTBEAT" "$HEARTBEAT.tmp" "$STOPPED"

acquire_wakelock
if command -v termux-wake-lock >/dev/null 2>&1; then
  :
else
  echo "note: termux-wake-lock is not installed; Android may sleep the CPU. Install Termux:API and run: pkg install termux-api" >&2
fi

# Detach from the terminal so closing Termux does not send SIGHUP.
if command -v setsid >/dev/null 2>&1; then
  setsid nohup bash "$BASE/phone-up.sh" --supervise >> "$SUPERVISOR_LOG" 2>&1 < /dev/null &
else
  nohup bash "$BASE/phone-up.sh" --supervise >> "$SUPERVISOR_LOG" 2>&1 < /dev/null &
fi

# Wait for the supervisor to write its PID and first heartbeat.
i=0
while [ "$i" -lt 20 ]; do
  sup="$(sup_pid || true)"
  if [ -n "$sup" ] && [ -f "$HEARTBEAT" ]; then
    break
  fi
  sleep 0.5
  i=$((i + 1))
done
sleep 1
if [ -z "$(sup_pid || true)" ]; then
  echo "supervisor failed to start; see $SUPERVISOR_LOG" >&2
  tail -n 20 "$SUPERVISOR_LOG" 2>/dev/null || true
  exit 1
fi
echo "Viaduct phone side started."
show_status

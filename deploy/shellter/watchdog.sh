#!/bin/sh
# Restart the relay when its local health endpoint stops answering twice.
PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
export PATH
cd "$HOME/viaduct" || exit 1

health() {
  curl -fsS --max-time 5 http://127.0.0.1:8081/status >/dev/null 2>&1 || return 1
  curl -fsS --max-time 5 http://127.0.0.1:48451/healthz >/dev/null 2>&1 || return 1
}

health && exit 0
sleep 3
health && exit 0

echo "[watchdog] health check failed at $(date)" >> relay.log
tmux kill-session -t viaduct 2>/dev/null
./start.sh

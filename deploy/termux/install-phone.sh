#!/data/data/com.termux/files/usr/bin/bash
# Install the Viaduct phone side from /sdcard/Download/viaduct-phone.
# Run inside Termux: bash /sdcard/Download/viaduct-phone/install-phone.sh
#
# Phone-hosted package: copies relay and agent configs, starts one supervisor
# that keeps both alive, takes a wake lock, installs the boot hook, and
# creates widget shortcuts. No periodic Android job is scheduled.
# Agent-only package: copies only the agent files and starts the agent.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
BASE="${VIADUCT_HOME:-$HOME/.viaduct}"

for f in viaduct agent.json ca.pem agent.pem agent-key.pem phone-up.sh; do
  if [ ! -f "$SRC/$f" ]; then
    echo "missing $f in $SRC" >&2
    exit 1
  fi
done

STACK=0
if [ -f "$SRC/relay.json" ] || [ -f "$SRC/relay.pem" ] || [ -f "$SRC/relay-key.pem" ]; then
  for f in relay.json relay.pem relay-key.pem; do
    if [ ! -f "$SRC/$f" ]; then
      echo "incomplete relay payload: missing $f in $SRC" >&2
      exit 1
    fi
  done
  STACK=1
fi

mkdir -p "$BASE"

# Stop the previous install cleanly (old agent-only or new supervisor).
if [ -f "$BASE/phone-up.sh" ]; then
  bash "$BASE/phone-up.sh" --stop >/dev/null 2>&1 || true
fi
for pf in "$BASE/agent.pid" "$BASE/stack.pid" "$BASE/supervisor.pid"; do
  if [ -f "$pf" ]; then
    kill "$(cat "$pf" 2>/dev/null || true)" 2>/dev/null || true
  fi
done
if command -v pkill >/dev/null 2>&1; then
  pkill -f "$BASE/viaduct agent" 2>/dev/null || true
  pkill -f "$BASE/viaduct relay" 2>/dev/null || true
fi
sleep 1

cp "$SRC/viaduct" "$BASE/viaduct"
chmod 700 "$BASE/viaduct"
for f in agent.json ca.pem agent.pem agent-key.pem; do
  cp "$SRC/$f" "$BASE/$f"
done
chmod 600 "$BASE/agent.json" "$BASE/agent-key.pem"
if [ "$STACK" -eq 1 ]; then
  for f in relay.json relay.pem relay-key.pem; do
    cp "$SRC/$f" "$BASE/$f"
  done
  chmod 600 "$BASE/relay.json" "$BASE/relay-key.pem"
fi
cp "$SRC/phone-up.sh" "$BASE/phone-up.sh"
chmod 700 "$BASE/phone-up.sh"

if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
  ln -sf "$BASE/phone-up.sh" "$PREFIX/bin/viaduct-phone"
fi

# Auto-start wrapper: runs only when the user has not stopped Viaduct.
AUTO="$BASE/phone-auto.sh"
cat > "$AUTO" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
exec /data/data/com.termux/files/usr/bin/bash "$BASE/phone-up.sh" --auto
EOF
chmod 700 "$AUTO"

# Boot hook (built into Termux on Google Play; on F-Droid install and open
# Termux:Boot once): start after reboot unless the user stopped Viaduct.
mkdir -p "$HOME/.termux/boot"
cat > "$HOME/.termux/boot/viaduct.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock 2>/dev/null || true
nohup /data/data/com.termux/files/usr/bin/bash "$AUTO" >> "$BASE/boot.log" 2>&1 < /dev/null &
EOF
chmod 700 "$HOME/.termux/boot/viaduct.sh"

# Widget shortcuts (built into Termux on Google Play; on F-Droid install the
# Termux:Widget app): one tap on the home screen to start, check or stop.
mkdir -p "$HOME/.shortcuts"
cat > "$HOME/.shortcuts/Viaduct Start.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
exec /data/data/com.termux/files/usr/bin/bash "$BASE/phone-up.sh" --start
EOF
cat > "$HOME/.shortcuts/Viaduct Status.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
exec /data/data/com.termux/files/usr/bin/bash "$BASE/phone-up.sh" --status
EOF
cat > "$HOME/.shortcuts/Viaduct Stop.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
exec /data/data/com.termux/files/usr/bin/bash "$BASE/phone-up.sh" --stop
EOF
chmod 700 "$HOME/.shortcuts"/Viaduct*.sh

# Do not schedule a periodic Android job. On some Google Play Termux builds
# termux-job-scheduler briefly opens and closes the terminal UI. The
# supervisor, wake lock, battery exemption and boot hook keep Viaduct running
# without that visible flash. Cancel any old job from an earlier install.
JOB_STATUS="disabled (supervisor + wake lock + boot hook)"
if command -v termux-job-scheduler >/dev/null 2>&1; then
  termux-job-scheduler --cancel --job-id 4845 >/dev/null 2>&1 || true
fi

if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock
fi

echo "Viaduct binary: $("$BASE/viaduct" version 2>&1 || true)"
echo "Mode: $( [ "$STACK" -eq 1 ] && echo 'phone-hosted relay + agent' || echo 'agent-only' )"
echo "Periodic repair job: $JOB_STATUS"
echo ""
bash "$BASE/phone-up.sh" --restart

echo ""
echo "Boot hook: $HOME/.termux/boot/viaduct.sh (built into Termux on Google Play; on F-Droid install and open Termux:Boot once)."
echo "Widget shortcuts: $HOME/.shortcuts/Viaduct Start|Status|Stop.sh (built into Termux on Google Play; on F-Droid use Termux:Widget)."
echo "Keep Android from sleeping Termux: set battery usage to Unrestricted for Termux (and add-on apps on F-Droid)."
echo "Keep the phone charging and leave the Viaduct notification visible."
echo "Start/restart later with: viaduct-phone  (or: bash $BASE/phone-up.sh --start)"
echo "Stop and stay stopped with: bash $BASE/phone-up.sh --stop"
if [ "$STACK" -eq 1 ]; then
  echo "On the PC, join the phone hotspot named Viaduct and run: .\\scripts\\connect-pc.ps1"
fi

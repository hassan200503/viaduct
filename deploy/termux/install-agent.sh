#!/data/data/com.termux/files/usr/bin/sh
# Viaduct agent installer for Termux (Android) - the Plan A instant-activation
# path. Use this when a borrowed phone can sit on campus Wi-Fi.
#
# Prereqs (on the laptop, once a relay exists): run `viaduct init`, copy the
# agent file set (agent.json, ca.pem, agent.pem, agent-key.pem) plus the
# cross-compiled viaduct-linux-arm64 binary to the phone, or host the binary
# at a URL you control.
#
# Usage in Termux:
#   pkg install curl -y
#   VIADUCT_PKG=/path/to/agent-files ./install-agent.sh [binary-url]
#
# The agent config (Path 1) dials 127.0.0.1:7443, which is the local
# `zrok access private` endpoint forwarding to the relay on the home laptop.
set -eu

pkg="${VIADUCT_PKG:?Set VIADUCT_PKG to the directory containing agent.json, ca.pem, agent.pem, agent-key.pem}"
url="${1:-}"
base="$HOME/.viaduct"
bin="$base/viaduct"

for f in agent.json ca.pem agent.pem agent-key.pem; do
  if [ ! -f "$pkg/$f" ]; then
    echo "missing $f in $pkg" >&2
    exit 1
  fi
done

mkdir -p "$base/log"
for f in agent.json ca.pem agent.pem agent-key.pem; do
  cp "$pkg/$f" "$base/$f"
done

if [ -n "$url" ]; then
  curl -fsSL "$url" -o "$bin.tmp"
  chmod +x "$bin.tmp" && mv "$bin.tmp" "$bin"
elif [ -f "$pkg/viaduct-linux-arm64" ]; then
  cp "$pkg/viaduct-linux-arm64" "$bin"
  chmod +x "$bin"
else
  echo "Provide a binary URL argument, or place viaduct-linux-arm64 in $pkg" >&2
  exit 1
fi

echo "Provenance check:"
file "$bin" 2>/dev/null || head -c 20 "$bin" | od -An -tx1 | head -2

# Optional: auto-restart via termux-services (pkg install termux-services).
if command -v sv >/dev/null 2>&1 && [ -n "${PREFIX:-}" ]; then
  svc="$PREFIX/var/service/viaduct-agent"
  mkdir -p "$svc/log"
  printf '#!/data/data/com.termux/files/usr/bin/sh\nexec %s agent -config %s 2>&1\n' \
    "$bin" "$base/agent.json" > "$svc/run"
  chmod +x "$svc/run"
  printf '#!/data/data/com.termux/files/usr/bin/sh\nexec svlogd %s/log\n' "$svc" > "$svc/log/run"
  chmod +x "$svc/log/run"
  echo "Installed termux service: start with 'sv up viaduct-agent'."
fi

# Optional: zrok access service (Path 1 rendezvous, decision D13). Requires a
# zrok binary in the package and share-token.txt; the agent dials
# 127.0.0.1:7443, which this service forwards over zrok to the laptop relay.
ZBIN=""
if [ -f "$pkg/zrok2" ]; then ZBIN=zrok2; elif [ -f "$pkg/zrok" ]; then ZBIN=zrok; fi
if [ -n "$ZBIN" ] && [ -f "$pkg/share-token.txt" ]; then
  cp "$pkg/$ZBIN" "$PREFIX/bin/$ZBIN" 2>/dev/null || true
  chmod +x "$PREFIX/bin/$ZBIN" 2>/dev/null || true
  tok="$(tr -d ' \r\n' < "$pkg/share-token.txt")"
  zsvc="$PREFIX/var/service/zrok-access"
  mkdir -p "$zsvc/log"
  printf '#!/data/data/com.termux/files/usr/bin/sh\nexec %s access private %s --bind 127.0.0.1:7443 --headless 2>&1\n' \
    "$PREFIX/bin/$ZBIN" "$tok" > "$zsvc/run"
  chmod +x "$zsvc/run"
  printf '#!/data/data/com.termux/files/usr/bin/sh\nexec svlogd %s/log\n' "$zsvc" > "$zsvc/log/run"
  chmod +x "$zsvc/log/run"
  echo "Installed termux service: start with 'sv up zrok-access' (before viaduct-agent)."
fi

cat <<EOF

Done. Start order (Path 1):
  termux-wake-lock
  sv up zrok-access        # if installed
  sv up viaduct-agent

Manual start (v2 binary is zrok2; older releases are zrok):
  zrok2 access private <share-token> --bind 127.0.0.1:7443 --headless &
  $bin agent -config $base/agent.json &

Keep the phone plugged in, on campus Wi-Fi, with battery optimization
disabled for Termux. Verify with: curl -s http://127.0.0.1:18082/stats
EOF

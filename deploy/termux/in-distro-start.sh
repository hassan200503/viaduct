#!/bin/sh
# In-distro start script for the Viaduct phone stack (Ubuntu under proot).
# Supervised by termux-services: when the agent process exits, the whole
# proot session is restarted, which also re-establishes the zrok access.
set -x
date -u

# zrok environment (one-time enable; state persists in /root/.zrok)
if [ ! -d /root/.zrok ]; then
  if [ -f /sdcard/Download/viaduct-phone/account-token.txt ]; then
    tok="$(tr -d ' \r\n' < /sdcard/Download/viaduct-phone/account-token.txt)"
    /opt/viaduct/bin/zrok2 enable "$tok" && echo "zrok2 enabled"
  else
    echo "account-token.txt missing; enable later: zrok2 enable <token>"
  fi
fi

# deterministic origin for byte-exact end-to-end tests
(while true; do
  /opt/viaduct/bin/viaduct-origin -listen 127.0.0.1:19000 >> /opt/viaduct/log/origin.log 2>&1
  sleep 2
done) &

# zrok access frontend -> forwards 127.0.0.1:7443 (phone) to the laptop relay
/opt/viaduct/bin/zrok2 access private viaduct-relay --bind 127.0.0.1:7443 --headless \
  >> /opt/viaduct/log/zrok.log 2>&1 &
sleep 5

# the agent is the supervised foreground process
exec /opt/viaduct/bin/viaduct agent -config /opt/viaduct/agent.json

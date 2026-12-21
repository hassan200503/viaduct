#!/bin/sh
# Start the viaduct relay in a detached tmux session if it is not running.
# Rotate relay.log when it is larger than 5 MB and the relay is stopped.
PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
export PATH
cd "$HOME/viaduct" || exit 1

if ! tmux has-session -t viaduct 2>/dev/null; then
  if [ -f relay.log ] && [ "$(wc -c < relay.log)" -gt 5242880 ]; then
    mv -f relay.log relay.log.1
  fi
fi

tmux has-session -t viaduct 2>/dev/null && exit 0
tmux new-session -d -s viaduct "cd $HOME/viaduct && while true; do ./viaduct-freebsd-amd64 relay -config relay.json >> relay.log 2>&1; echo \"[loop] relay exited rc=\$? at \$(date)\" >> relay.log; sleep 3; done"

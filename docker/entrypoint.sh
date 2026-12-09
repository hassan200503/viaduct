#!/bin/sh
# Entrypoint for every Viaduct container role in the Docker test topology.
# The shared /config volume is populated once by the init role and then read by
# relay, agent and client.
set -eu

ROLE="${VIADUCT_ROLE:-help}"
CONF_DIR="${VIADUCT_CONF_DIR:-/config}"

wait_for_tcp() {
    host="$1"; port="$2"; name="$3"
    i=0
    while [ "$i" -lt 300 ]; do
        if nc -z "$host" "$port" 2>/dev/null; then
            echo "entrypoint: $name reachable at $host:$port"
            return 0
        fi
        i=$((i + 1))
        sleep 0.2
    done
    echo "entrypoint: timed out waiting for $name at $host:$port" >&2
    return 1
}

# VIADUCT_NETEM="delay|jitter|loss" adds WAN-like impairment to the container
# interface before the node starts, e.g. "45ms|10ms|1%". Requires NET_ADMIN.
apply_netem() {
    [ -n "${VIADUCT_NETEM:-}" ] || return 0
    delay=$(printf '%s' "$VIADUCT_NETEM" | cut -d'|' -f1)
    jitter=$(printf '%s' "$VIADUCT_NETEM" | cut -d'|' -f2)
    loss=$(printf '%s' "$VIADUCT_NETEM" | cut -d'|' -f3)
    iface="${VIADUCT_NETEM_IF:-eth0}"
    if tc qdisc add dev "$iface" root netem delay "${delay:-0ms}" "${jitter:-0ms}" loss "${loss:-0%}"; then
        echo "entrypoint: netem on $iface delay=$delay jitter=$jitter loss=$loss"
    else
        echo "entrypoint: WARN could not apply netem on $iface (NET_ADMIN?)" >&2
    fi
}

case "$ROLE" in
init)
    rm -rf "${CONF_DIR:?}"/*
    viaduct init \
        --out "$CONF_DIR" \
        --relay-host "${RELAY_HOST:-relay}" \
        --relay-addr "${RELAY_HOST:-relay}:7443" \
        --relay-listen "0.0.0.0:7443" \
        --relay-health-listen "0.0.0.0:8081" \
        --agent-stats-listen "0.0.0.0:8082" \
        --socks-listen "0.0.0.0:1080" \
        --dashboard-listen "0.0.0.0:8787" \
        --force
    # Containers run as root in this harness; keep keys readable by every role.
    chmod 0644 "$CONF_DIR"/*.pem "$CONF_DIR"/*.json
    echo "entrypoint: generated configuration in $CONF_DIR"
    touch "$CONF_DIR/.init-done"
    ;;
relay)
    while [ ! -f "$CONF_DIR/.init-done" ]; do sleep 0.1; done
    exec viaduct relay -config "$CONF_DIR/relay.json"
    ;;
agent)
    while [ ! -f "$CONF_DIR/.init-done" ]; do sleep 0.1; done
    wait_for_tcp "${RELAY_HOST:-relay}" 7443 relay
    apply_netem
    exec viaduct agent -config "$CONF_DIR/agent.json"
    ;;
client)
    while [ ! -f "$CONF_DIR/.init-done" ]; do sleep 0.1; done
    wait_for_tcp "${RELAY_HOST:-relay}" 7443 relay
    apply_netem
    exec viaduct client -config "$CONF_DIR/client.json"
    ;;
origin)
    exec viaduct-origin -listen "0.0.0.0:9000"
    ;;
test)
    while [ ! -f "$CONF_DIR/.init-done" ]; do sleep 0.1; done
    wait_for_tcp client 8787 client-dashboard
    wait_for_tcp client 1080 client-socks
    exec e2e-test.sh
    ;;
help|*)
    echo "VIADUCT_ROLE must be one of init, relay, agent, client, origin, test" >&2
    exit 2
    ;;
esac

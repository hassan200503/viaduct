# ADR 0004: Per-node end-to-end keys derived from a master key

Date: 2026-12-22
Status: Accepted

## Context

Enrolled nodes shared one `e2e_key` with the client. A compromised node could
derive every other node's session keys and decrypt traffic to those nodes, and
could read traffic after the client failed over to a different node.

## Decision

Keep the master key only on the client and in the relay's enrollment config.
When the enrollment service issues a node's credentials it derives a node key:

```
node_key = HKDF-SHA256(ikm = master_key,
                       salt = "viaduct-node-key-v1",
                       info = "viaduct-node-v1 <node-id>", 32)
```

The node config receives `e2e_key = node_key` and `key_id = <node-id>`. The
node itself never sees the master key.

At pairing, the relay sends `PEER_READY` with the active `node_id`. The client
derives that node's key and sends `SESSION_INIT` with `key_id`. An agent that
has a `key_id` requires an exact match and echoes it in `SESSION_ACK`. The old
session-key derivation is unchanged; it now runs on the node key.

Compatibility: legacy agents have no `key_id` and use the shared key. If the
client requested a node key and the agent's `SESSION_ACK` has no `key_id`, the
client retries once with the shared base key and no `key_id`. Legacy relays
send `PEER_READY` without `node_id`, so the client uses the shared key. An old
relay cannot pair with a new per-node agent; upgrade the relay before enrolling
new nodes.

## Consequences

- A compromised node learns only its own key. It cannot derive other nodes'
  keys or the master key.
- The client still holds the master key, so a compromised client exposes all
  nodes (unchanged trust level).
- Nodes enrolled before this change keep working through the legacy fallback.
  They can be upgraded by enrolling again or by rotating their key.
- Automated per-node key rotation with overlap is added in ADR 0006.
- Short-lived node certificates are added in ADR 0005.

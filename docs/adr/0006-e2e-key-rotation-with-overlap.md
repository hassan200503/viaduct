# ADR 0006: Per-node E2E key rotation with one-epoch overlap

- Status: Accepted
- Date: 2026-12-22

## Context

ADR 0004 gave each enrolled node its own HKDF-derived E2E key and a `key_id`
equal to the node id. A leaked node key could only be replaced by re-enrolling
the node, and there was no way to retire an old key without breaking a node
that had not yet picked up the change. Operators need a rotation command, an
automatic agent update path, and a short overlap window so rotation does not
cause an outage.

## Decision

- **Epochs.** Each node stores `key_epoch` (default 1) in the enrollment state.
  Key derivation is:
  - epoch 1: `HKDF-SHA256(master, "viaduct-node-key-v1", "viaduct-node-v1 <node-id>")` (unchanged);
  - epoch N > 1: same, with info `"viaduct-node-v1 <node-id> e<N>"`.
- **Key ids.** A wire key id is `<node-id>` for epoch 1 and `<node-id>@<N>`
  for later epochs. `key_id` stays one string in the existing protocol fields
  (`HELLO.key_id`, `SESSION_INIT.key_id`, `SESSION_ACK.key_id`, and
  `PEER_READY.node_id`). No new frame types are needed.
- **Operator command.** `viaduct enroll -config relay.json -rotate-node <id>`
  advances the node's epoch and writes `enroll.node_rotated` to the audit log.
  The node id does not change.
- **Agent update.** The agent polls `POST /node-key` (token-authenticated,
  same listener as `/node-renew`) at startup and every 5 minutes. The response
  carries the current `key_id`, the derived node key for that epoch, and the
  epoch number. It never contains the master key. On a change, the agent
  updates its in-memory key and reconnects, presenting the new key id in
  `HELLO`. The agent does not rewrite `agent.json`; it fetches the current key
  again after a restart.
- **Relay advertisement.** The relay checks the presented key id against the
  enrollment state and accepts the current epoch or the immediately previous
  epoch. It echoes the presented key id to the client in `PEER_READY`.
- **Client derivation.** The client parses the advertised key id and derives
  the matching key. Old clients still handle plain node ids (epoch 1). An old
  client cannot derive an `@epoch` key, so upgrade clients before rotating
  nodes to epoch 2 or later.
- **Overlap window.** The previous epoch stays valid until the next rotation.
  A second rotation accepts epoch N and N-1 only, so the oldest key drops out
  automatically.

## Consequences

- A stolen node key can be revoked by rotating the node: the agent fetches
  the new key, reconnects, and the old epoch expires at the next rotation.
- Rotation causes one short reconnect for that node. Streams in flight fail
  cleanly, as with any reconnect.
- The agent needs a reachable `ping_url` to fetch its key. A node with no
  `ping_url` keeps its config key and must be re-enrolled after a rotation.
- Revoked nodes are refused by `/node-key`, `RotateNode` and `KeyIDAllowed`.
- Rotating the shared master key itself is not covered by this ADR. It still
  requires re-enrolling nodes (or a future epoch-aware master keyring).
- Denied `/node-key` attempts are audited as `enroll.key_denied`.
  Successful polling is not audited on every call to keep the audit log
  clean.

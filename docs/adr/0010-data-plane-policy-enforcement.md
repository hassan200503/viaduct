# ADR 0010: Data-plane egress policy enforcement

- Status: Accepted
- Date: 2026-12-24

## Context

ADR 0007 added a deny-by-default policy engine and ADR 0009 added the
OIDC/RBAC admin plane. Policy could be edited and saved, but client traffic
was not filtered. An operator could not bind a connection to an authenticated
subject, and no `policy.decision` audit event was written on the data path.

Enforcement must not let traffic bypass the policy. Two bypasses are obvious:
the client's `tunnel_fallback` direct path, and an outdated agent or client
that does not understand policy denials. The relay also must not see payloads
or hold the end-to-end key.

## Decision

### Authenticated subjects

- `relay.json` gains `client_subject` (default `user:default`) for the legacy
  shared `client_token`, and `client_identities`, a list of
  `{subjects, token}` entries. Each entry token is a normal client token
  envelope. Tokens are never logged.
- A client authenticates with any accepted client token. The relay records the
  matching subject list on the connection. `client_identities` tokens must not
  equal each other, `client_token` or `agent_token`. Limits: 10,000 entries;
  each subject list passes `policy.CleanSubjects` (1 to 32 subjects, 1 to 256
  bytes each, no control characters).
- The relay writes the authenticated subjects into `SESSION_INIT.Subjects`
  before forwarding it to the agent. Any `subjects` value sent by a client is
  overwritten. The agent uses the value from the authenticated relay link.

### Policy distribution

- `relay.json` gains `policy: {file, enforced}`. `enforced` defaults to true.
  If `policy` is absent and `admin` is set, the relay uses
  `admin.policy_file` with enforcement on. If both are set, both paths must
  name the same file. Any configured policy requires `audit_log`.
- A missing policy file is created as an empty deny-by-default policy. An
  invalid existing file fails startup.
- `Hello` gains an optional `features` list. New agents and clients advertise
  `policy-v1`. When enforcement is on, the relay rejects agents without it
  (`agent_update_required`) and clients without it
  (`client_update_required`). These rejections are audited as `auth.failed`
  and are not counted as credential failures.
- After `AUTH_OK`, the relay streams the policy snapshot to each agent as
  `POLICY` chunks (`seq`, `final`, `digest`, `data`). The agent verifies chunk
  order, size and SHA-256 digest, parses strictly, and swaps its live engine
  only after the complete snapshot is valid. An invalid snapshot leaves the
  previous engine in place.
- The relay pushes a new snapshot to every active and standby agent when the
  digest changes (for example after an admin policy update). An agent that
  cannot be pushed is closed and must reconnect. A failed push leaves the
  agent unsynced.
- `AuthOK` carries `policy_enforced`. `POLICY` and `POLICY_DECISION` are
  relay-to-peer/peer-to-relay only and are rejected in the other direction.

### Enforcement at the agent

- The active agent resolves the target hostname once, evaluates every resolved
  candidate IP, and dials the allowed resolved IP. A rule that explicitly
  denies any candidate blocks the whole connection.
- Explicit deny wins; otherwise the first matching allow rule allows; with no
  match the request is denied.
- Before dialing, the agent sends `POLICY_DECISION` to the relay with the
  session subjects, requested host, evaluated IP, port, protocol, allow flag,
  rule ID and reason. The report is sent before the target dial, so an allowed
  connection is audited even if the dial later fails. If the report cannot be
  sent, the channel is closed without dialing.
- A deny returns an encrypted `OPEN_ERR` with code `policy_denied` and the
  reason. The relay writes one `policy.decision` audit event per report and
  increments allow/deny counters. The audit actor is the authenticated subject
  list. DNS resolution failures return `dial_failed` and are not policy
  decisions.
- If policy is enforced but the agent has no compiled engine yet, the agent
  denies with `policy_denied` (`policy_not_ready`) rather than dialing.
- With enforcement off, the agent keeps the legacy direct dial path and does
  not report policy decisions.

### Client behavior and anti-bypass

- The client treats `OPEN_ERR` code `policy_denied` as final: it emits a
  warning event, returns the error to the proxy, and does not fall back to a
  direct connection. SOCKS5 returns reply code `0x02` (not allowed by rules);
  the HTTP proxy returns `403`.
- Relay status gains a `policy` object with `enforced`, `digest`, `rules`,
  `agent_digest`, `synced`, `allows` and `denies`. Agent stats report the
  loaded policy digest, rule count and enforcement state. `synced` is true
  only when the agent enforces policy and its digest matches the relay.
- While fresh relay status says policy is enforced, the client does not use
  direct fallback even if the tunnel is down. When relay status is stale or
  missing, the normal online-first fallback remains. This keeps the standing
  "client stays online when the relay is down" rule for non-enforced setups.
- Old clients are rejected at authentication by an enforcing relay, because
  an old client cannot recognize `policy_denied` and would fall back directly.
- Upgrade agents and clients before turning enforcement on.

### Admin simulation

- `POST /admin/api/policies/check` (session, `policy.read`, CSRF and Origin on
  writes, strict JSON, 16 KiB body cap) evaluates a proposed request against
  the live policy and returns `{dry_run: true, decision}`. It does not audit a
  decision and does not change traffic.
- The static console adds a "Test a connection" form for this endpoint. It
  uses `textContent`, not `innerHTML`.

## Not included

- No per-client software attestation or device posture. The subject list is
  bound to a token, not to a hardware key.
- No DNS pinning beyond the single resolution per open, no L7 or TLS
  inspection, and no UDP payload inspection.
- No policy simulation against historical traffic, and no audit read API.
- No per-rule console forms; the console still edits policy JSON.
- No automatic key rotation for the `client_identities` tokens.

## Consequences

- The active agent is the policy enforcement point. It learns the destination
  and subject list for each connection, which it already did as the egress
  node. The relay stays ciphertext-only and sees policy metadata and decisions.
- An enforcing relay refuses old agents and old clients. Operators must
  upgrade both roles first. A disabled policy (`enforced: false`) keeps old
  peers working.
- A policy denial never falls back to a direct connection. A tunnel outage
  while the relay reports enforced policy also fails closed, as intended.
- Tests cover config validation, snapshot chunk assembly and rejection,
  subject overwrite, allow and default-deny decisions, single audit records,
  counters, relay status sync, legacy peer rejection, proxy reply mapping and
  integration tests for allow, deny, forged subjects and tunnel-loss
  fallback.

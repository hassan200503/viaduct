# ADR 0007: Deny-by-default policy engine

- Status: Accepted
- Date: 2026-12-22

## Context

Viaduct has no notion of who may reach which destination. Any authenticated
client can ask the active node to open any TCP or UDP target. Enterprise and
agent-egress buyers need explicit, least-privilege rules with a predictable
decision and an audit record for every connection.

## Decision

- Add `internal/policy`, a pure Go policy engine. A policy set (`version: 1`)
  holds rules with:
  - `effect`: `allow` or `deny`;
  - `subjects`: glob patterns (`*` wildcard only) over identities. Reserved
    prefixes in docs: `user:`, `group:`, `workload:`, `agent:`;
  - `destinations`: lists of hosts (exact, leading `*.` wildcard subdomains,
    or `*`), CIDRs, ports/ranges and protocols (`tcp`, `udp`);
  - `enabled`, `id`, `description`.
- Evaluation is deterministic:
  1. Invalid requests fail closed.
  2. Any matching enabled deny rule wins.
  3. The first matching allow rule allows the request.
  4. Otherwise the request is denied (default deny).
- Destinations are evaluated as separate units inside a rule: a host from one
  destination cannot combine with a port from another.
- Host matching is case-insensitive and ignores a trailing dot. Wildcard
  domains match subdomains, not the apex. CIDRs match the resolved IP field
  or an IP-literal host.
- Every evaluation calls the audit logger with `policy.decision`, outcome
  `allow` or `deny`, the actor (subject), and destination metadata. Payloads
  and credentials are never logged.
- Policy files are strict JSON (unknown fields rejected), validated on load
  and save, and written atomically with mode 0600.
- Data-plane enforcement is not wired yet. Phase 3 will evaluate this engine
  at the enforcement point with the authenticated subject and resolved
  destination. The engine and audit path are tested now so the policy model
  is stable.

## Consequences

- Operators get an explicit, auditable allowlist model and a library that
  can be reused by the admin API, CLI and enforcement points.
- Explicit deny gives security teams a reliable emergency block.
- Subjects are plain strings today. OIDC login and workload identity will
  produce them; no identity provider is required for the engine itself.
- Logging every decision can grow the audit log; rotation at 8 MiB bounds
  disk use.

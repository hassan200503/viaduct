# ADR 0003: Per-IP failure rate limiting for relay auth and dashboard

- Status: Accepted
- Date: 2026-12-22

## Context

The relay authenticates peers with a token proof after mTLS. A hostile peer
with a trusted certificate or an exposed dashboard listener could make
unlimited guesses or exhaust CPU. Rate limiting must not lock out honest
peers that reconnect after a network change, and must not grow memory without
bound under a distributed flood.

## Decision

Use one in-process `failureLimiter` keyed by remote IP:

- Only failed attempts count. A successful authentication resets the key.
- Default: 10 failures per 300 seconds per IP. The window starts at the first
  failure. While blocked, `authenticate` rejects before sending a challenge
  and the dashboard API returns HTTP 429 with `Retry-After`.
- Keys are remote IP addresses, not node IDs, so an attacker cannot lock out a
  named node by guessing its ID. IPv6 hosts are keyed by exact address; NAT
  and IPv6 rotation remain limitations.
- The map is capped at 4096 entries; expired entries are swept first, then
  the map resets rather than growing.
- `relay.json` can tune the limit with `auth_max_failures` (negative disables)
  and `auth_failure_window_seconds`.
- Every rejection, rate limit and success is written to the audit log.

## Consequences

- Online guessing and dashboard token brute force become slow and visible.
- A shared NAT IP with many legitimate failed clients can be temporarily
  blocked; the default is generous and operators can tune or disable it.
- The limiter is per relay process and resets on restart. Distributed rate
  limiting is a later feature for multi-relay deployments.

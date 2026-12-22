# ADR 0001: Product direction is a self-hosted zero-trust access platform

- Status: Accepted
- Date: 2026-12-22

## Context

Viaduct started as a personal tunnel: one relay, one client, one active
egress node, with a shared E2E key and shared role tokens. That works for the
phone-hosted hotspot deployment, but it is not a multi-user or enterprise
product. The market and guidance (NIST SP 800-207, NCSC ZTNA guidance,
OWASP ASVS 5.0) all center on identity, device posture, policy decisions,
continuous verification, enforcement points and audit. The 2026 Versa ZTNA
survey shows adoption driven by user experience (47%) and security (37%),
while 54% of organizations still verify identity only once at login and best
practice lags across the measured capabilities.

## Decision

Position Viaduct as a self-hosted zero-trust access and egress platform for
small teams, labs and privacy-conscious operators. Keep the single-binary,
zero-cost deployment as the entry point. Add the missing enterprise
capabilities in phases, starting with foundation work, then identity and key
isolation, then policy and audit, then resilience and clients.

The data plane keeps the current strengths: mTLS to a relay, end-to-end
encryption so the relay sees ciphertext only, an egress-node queue with
automatic failover, and direct fallback so the client stays online.

## Consequences

- The project is not described as enterprise-ready until the exit criteria
  for identity, policy, audit, TLS dashboard and independent review are met.
- Phase 0 and Phase 1 work focuses on truth in docs, threat modeling, audit
  events, rate limits, privacy defaults and key separation.
- The personal phone-hosted deployment stays valid and keeps working while
  the platform grows.
- New features are judged by one question: does this help an operator grant,
  monitor and revoke access for a real team?

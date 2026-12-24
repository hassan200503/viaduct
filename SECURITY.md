# Security Policy

## Project status

Viaduct is pre-1.0 software. It has not had an independent security audit,
penetration test or certification. Do not describe it as "enterprise-ready",
ISO 27001 certified or SOC 2 compliant. The phased plan to close that gap is
in [`docs/enterprise-plan.md`](docs/enterprise-plan.md). The threat model is in
[`docs/threat-model.md`](docs/threat-model.md).

## Report a vulnerability

Do not open a public issue for a security problem.

- Use GitHub private vulnerability reporting on this repository
  (**Security -> Report a vulnerability**).
- Include: affected version or commit, role (relay, agent, client, tun,
  enrollment), steps to reproduce, impact, and any suggested fix.
- Do not attach private keys, tokens, real IP addresses or captured traffic.
- We aim to acknowledge within 3 business days and agree a disclosure date
  within 14 days. Please give us at least 90 days before public disclosure.

## Supported versions

| Version | Status |
| --- | --- |
| `main` (0.2.x) | Active; security fixes accepted |
| 0.1.x and older | Not supported |

## Security properties we claim today

- Mutual TLS with a private CA and role-bound certificates (common name must
  match the claimed role).
- HMAC-SHA256 challenge-response over a fresh relay challenge and peer nonce.
- End-to-end AES-256-GCM between client and agent with per-session keys and
  strict sequence numbers. The relay forwards ciphertext only.
- Per-node enrollment credentials; revoking a shared wizard link revokes its
  nodes.
- Enrolled node certificates are short-lived (default 30 days) and renew
  automatically with the per-node token. Renewal and denial are audited.
- The root CA can stay offline. The relay holds only an intermediate CA
  (path length 0) when the operator uses `viaduct ca`.
- Relay auth and dashboard token failures are limited per remote IP (default:
  10 failures per 5 minutes) and written to the audit log when `audit_log` is
  set.
- The optional admin plane (ADR 0009) uses OIDC authorization code + PKCE
  with state, nonce and a one-time state cookie. It accepts only RS256 ID
  tokens checked against the provider JWKS (`iss`, `aud`, `exp`, `iat`,
  `nonce`, `sub`), never follows redirects on back-channel calls, maps IdP
  claims to fixed roles, and denies login when no role maps and no default
  role is set.
- Admin sessions use random 256-bit IDs in `HttpOnly`, `SameSite=Lax`,
  `Path=/admin` cookies (`Secure` with TLS) with a bounded TTL. Writes require
  a per-session CSRF token in `X-CSRF-Token`, a same-host `Origin` when that
  header is present, and `application/json`. Non-loopback admin listeners
  require TLS; the admin block requires `audit_log`, and any configured
  data-plane policy requires `audit_log`. Admin actions are audited without
  logging tokens, secrets or codes.
- Data-plane egress policy (ADR 0010) is deny-by-default and enforced per open
  by the active agent. The relay maps client tokens to authenticated subjects,
  pushes digest-checked policy snapshots to agents, and rejects agents and
  clients that do not advertise `policy-v1` while enforcement is on. The agent
  resolves the target once, evaluates every candidate IP, audits each
  decision, and returns `policy_denied` for blocked traffic. Denied traffic
  never falls back direct, and the client suppresses direct fallback while
  fresh relay status says enforcement is on. The relay stays ciphertext-only.
- The optional relay geolocation lookup is off by default.

## Security properties we do not claim yet

- Tamper-proof completeness of the audit log. Lines are hash-chained and
  offline-verifiable (`viaduct audit verify`), but signed checkpoints and
  external anchoring that also detect truncation are still planned.
- Automated rotation of the shared master key. Per-node derived keys rotate
  with a one-epoch overlap (`viaduct enroll -rotate-node`, ADR 0006); legacy
  nodes keep the shared-key fallback until re-enrolled. Changing the master
  key still requires re-enrolling nodes.
- End-user IdP login or device attestation on client traffic. OIDC, RBAC and
  per-person admin audit apply to the optional admin plane only. Data-plane
  policy subjects come from client bearer tokens (`client_subject` and
  `client_identities`), not from a per-user login. Enforcement happens at the
  active agent, so a compromised agent can bypass policy or lie in its report.
- Local break-glass admin access, durable or multi-replica admin sessions,
  SCIM/group sync, or an audit read/node/role admin API. Admin sessions are in
  memory and end on relay restart; MFA is delegated to the identity provider.
  There is no per-IP rate limit on `/admin/login` or `/admin/callback` yet.
- Dashboard TLS is optional through `dashboard_tls_cert` / `dashboard_tls_key`.
  Plain HTTP is allowed only on loopback or with an explicit
  `dashboard_allow_plain_http: true` setting.
- High availability, multi-relay failover or backup/restore tooling.
- Traffic analysis resistance.
- Protection against a compromised endpoint.

## Hardening checklist for operators

1. Keep private keys and `secrets/` off version control. Never paste tokens
   into issues, chat or logs.
2. Keep the root CA private key offline. Create it with `viaduct ca root`,
   sign a two-year intermediate with `viaduct ca intermediate`, and configure
   the relay's `enroll.ca_cert` / `enroll.ca_key` with the intermediate files
   and `tls.ca` with the root certificate. Issue the relay server certificate
   from the intermediate with `viaduct ca leaf --server`.
3. Set `audit_log` in `relay.json`, ship the JSON Lines file to your SIEM or
   log store, and review `auth.failed`, `auth.rate_limited`,
   `dashboard.auth_failed`, `enroll.cert_renewed`, `enroll.renew_denied`,
   `node.*`, `admin.login`, `admin.logout`, `admin.policy_updated`,
   `admin.access_denied`, `admin.csrf_failed`, `admin.origin_denied` and
   `policy.decision` events. Policy events cover evaluated opens; a target
   DNS failure or a not-yet-synced agent can fail before a decision event.
4. Back up `/var/lib/viaduct` (including `policy.json`, `audit.jsonl`,
   `tokens.json`, `presence.json`) and `/etc/viaduct`. Keep `policy.json`
   deny-by-default: a missing file is recreated empty on startup.
5. Keep the systemd unit state path writable. Under `ProtectSystem=strict`,
   the relay needs `StateDirectory=viaduct` / `ReadWritePaths=/var/lib/viaduct`
   and the agent needs a writable certificate directory for renewal.
6. Leave `geo_lookup` off unless you accept that node public IPs are sent to a
   third-party service over plain HTTP.
7. Enable dashboard TLS (`dashboard_tls_cert` / `dashboard_tls_key`) on any
   untrusted network. Plain HTTP on a non-loopback address now fails config
   validation unless `dashboard_allow_plain_http: true` is set. Do not expose
   the dashboard to the internet.
8. Keep SOCKS5, HTTP proxy and client dashboard listeners on loopback.
9. Set `auth_max_failures` lower than the default for internet-facing relays
   if your clients retry slowly, and monitor `auth.rate_limited`.
10. Rotate tokens and the E2E key after any suspected compromise by
    re-running `viaduct init` into a new output directory and redeploying.
11. Set `policy.enforced: true` only after all clients and agents are on a
    `policy-v1` build. Enforcing relays reject older peers (`client_update_required`,
    `agent_update_required`). See [`RUNBOOK.md`](RUNBOOK.md) for the rollout order.

## Out of scope for this repository

- Legal or acceptable-use approval for any network. Get permission from the
  network operator before deploying a node.
- Third-party services, hosts or accounts described in deployment history.

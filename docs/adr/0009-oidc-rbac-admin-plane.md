# ADR 0009: OIDC, RBAC and the admin management plane

- Status: Accepted; durable sessions, local break-glass, admin rate limiting
  and the audit read/verify API were added by ADR 0011
- Date: 2026-12-23

## Context

The policy engine (ADR 0007) and hash-chained audit log (ADR 0008) existed, but
an operator could only edit policy JSON by hand. The relay dashboard is
read-only and uses one shared bearer token. There was no per-person identity,
no role separation and no audited management API. Another admin surface could
not simply reuse the dashboard token: that would give every operator full
write access, leave no person-level audit trail, and fail basic web-security
review (CSRF, session handling, TLS, cookie flags).

## Decision

### Listener and config

- `relay.json` gains an optional `admin` block:
  `listen`, `tls_cert`, `tls_key`, `policy_file`, `session_ttl_seconds`, and
  `oidc` (`issuer`, `client_id`, `client_secret`, `redirect_url`, `scopes`,
  `groups_claim`, `role_map`, `default_role`).
- `admin` requires `audit_log`. Startup fails without it.
- A non-loopback `admin.listen` requires `tls_cert` and `tls_key`; loopback
  may use plain HTTP for local testing and reverse-proxy setups.
- The OIDC issuer and redirect URL must use HTTPS, or plain HTTP on a loopback
  host. `openid` must be in `scopes` (default `openid profile email`).
- The policy store is loaded from `policy_file` on startup. A missing file is
  created as an empty deny-by-default policy. An existing invalid file fails
  startup instead of silently resetting policy.

### OIDC login

- Authorization Code flow with PKCE (`S256`), state, nonce and a one-time
  state cookie. Pending logins expire after 10 minutes.
- Provider metadata comes from
  `<issuer>/.well-known/openid-configuration` and is cached for 10 minutes
  (issuer with a path, such as a Keycloak realm, is supported). Back-channel
  requests never follow redirects, so the client secret or code cannot leak
  to another host.
- Token exchange sends `client_secret` in the form body
  (`client_secret_post`). Public clients with no secret are allowed.
- Only RS256 ID tokens are accepted. The signature key comes from the
  provider JWKS (RSA, at least 2048 bits, cached for 10 minutes). The token's
  `iss`, `aud`, `exp` (60 s leeway), `iat` (5 min future limit) and `nonce`
  are checked. `alg` values such as `none` or `HS256` are rejected.
- OIDC client is standard library only. Discovery and JWKS documents are
  size-limited (1 MiB).

### RBAC

- `internal/rbac` defines fixed roles: `viewer`, `auditor`, `operator`,
  `admin`, `owner`.
- Permissions: `status.read`, `policy.read`, `audit.read`, `node.manage`,
  `enrollment.manage`, `policy.write`, `config.write`, `role.manage`.
- The ID token claim named by `groups_claim` (default `groups`, string or
  string array) is mapped through `role_map` to roles. Multiple matching
  values are combined; unknown claim values are ignored. If nothing maps,
  `default_role` applies. If that is empty too, login is denied.
- The policy API currently enforces `policy.read` and `policy.write`.
  Permissions for nodes, enrollment, audit and roles are defined for later
  endpoints and are not yet wired.

### Sessions and CSRF

- Sessions are random 256-bit IDs kept in memory. Cookie is `HttpOnly`,
  `SameSite=Lax`, `Path=/admin`, and `Secure` when the listener has TLS.
- Default TTL is 8 hours; allowed range is 60 seconds to 7 days. At most
  10,000 sessions; expired sessions are pruned on login and lookup.
- Sessions are not persisted: a relay restart signs everyone out. Sessions are
  per process, so multiple relays do not share them.
- Each session has a random CSRF token, returned by `GET /admin/api/me`.
  Every state-changing request (`PUT /admin/api/policies`, `POST /admin/logout`)
  must send it in `X-CSRF-Token`. The request must also have a same-host
  `Origin` when that header is present, and the policy body must be
  `application/json`.

### Endpoints and console

- `GET /admin/` serves a small static console (HTML, JS, CSS) to read and
  save policy JSON. The console uses no inline script or style. Pages get a
  strict CSP (`default-src 'self'`, `frame-ancestors 'none'`); API responses
  get `default-src 'none'` and `Cache-Control: no-store`.
- `GET /admin/login`, `GET /admin/callback`, `POST /admin/logout`,
  `GET /admin/api/me`.
- `GET /admin/api/policies` returns the live policy snapshot.
- `PUT /admin/api/policies` accepts a strict policy document (unknown fields
  rejected, max 2 MiB). It validates with `policy.New`, writes atomically with
  `policy.SaveFile`, then calls `engine.Replace`. Updates are serialized.
- Audit events: `admin.login`, `admin.logout`, `admin.policy_updated`,
  `admin.access_denied`, `admin.csrf_failed`, `admin.origin_denied`. Tokens,
  secrets and authorization codes never enter the audit log.

## Not included

The gaps below were the state at acceptance. ADR 0011 closes local
break-glass, durable sessions and the audit read/verify API, and adds per-IP
admin failure limits. The remaining gaps are noted there.

- No local break-glass account. If the IdP is down, policy changes wait.
- No durable sessions, session revocation list or multi-replica session
  sharing.
- No console UI for individual rule editing; the console edits policy JSON.
- No audit read API, node/enrollment API or role management API yet.
- Data-plane enforcement was not part of this ADR; ADR 0010 added it later.
  The admin API changes the policy engine and file, and the relay then pushes
  the new snapshot to agents.
- No SCIM, group sync or workload identity login for the admin plane.

## Consequences

- Operators get per-person login, role separation and an audited policy write
  path without adding a third-party dependency.
- A stolen dashboard token can still read the dashboard; it cannot change
  policy. Admin writes need a valid IdP login, session cookie and CSRF token.
- Losing all IdP access or misconfiguring `role_map` locks out the console by
  design. Fix the IdP or config file on the relay host.
- Tests use a local fake OIDC provider to cover PKCE, token verification,
  RBAC, CSRF, Origin checks, session expiry, strict policy validation and
  audit events.

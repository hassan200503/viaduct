# ADR 0011: Durable admin sessions, local break-glass and audit read API

- Status: Accepted
- Date: 2026-12-24
- Builds on: ADR 0008 (hash-chained audit), ADR 0009 (OIDC/RBAC admin plane)

## Context

ADR 0009 shipped the OIDC/RBAC admin plane, but left three Phase 2 gaps:

- Sessions lived only in memory, so every relay restart signed all admins out.
- An identity provider outage locked the console because there was no local
  emergency path.
- Operators could not read or verify the audit log through the admin API or
  console; they had to open files on the relay host.

The admin listener also had no per-IP failure limit, while the data-plane and
dashboard listeners did.

## Decision

### Durable admin sessions

- `admin.session_store` is an optional path. Relative paths resolve against
  the relay config directory. When empty, sessions stay in memory as before.
- The server never writes a raw session cookie token to disk. It stores the
  hex SHA-256 hash of the token as the session key. A copy of the session
  store alone cannot be replayed as a bearer cookie.
- The session file is JSON with a version, a bounded list of sessions and
  their principal, roles, CSRF token and expiry. It is written atomically
  (0600 temp file in a 0700 directory, `fsync`, rename) after every session
  create and logout.
- Startup fails closed on unreadable, corrupt or unsupported stores, unknown
  roles, invalid hashes or duplicate session keys. Expired sessions are
  pruned on load and the pruned store is written back.
- Logout deletes the session from memory and disk together. If persisting the
  deletion fails, the in-memory session is kept and the request returns 500
  so the operator is not told a session ended when it still exists.
- This is a single-relay file store. It does not share sessions across
  replicas and does not add a revocation list.

### Local break-glass access

- `admin.break_glass_file` is an optional path, resolved like other config
  paths. Empty keeps break-glass disabled.
- `viaduct admin break-glass -config relay.json [-ttl 15m]` mints a random
  256-bit owner token. The file contains only the token hash, the `owner`
  role, `created_at` and `expires`, is written atomically with mode 0600, and
  locks the TTL to 1 minute through 1 hour. The token is printed once to
  stdout and never stored in plaintext.
- `POST /admin/break-glass` accepts `application/json` with a same-host
  `Origin` when present. It compares the token hash in constant time, removes
  the token file before creating a session, and sets the normal admin
  session cookie. A break-glass session has role `owner` and its lifetime is
  the smaller of the configured admin session TTL and one hour.
- Wrong, expired or replayed tokens are denied. A wrong token does not
  consume the issued file, so a mistyped paste does not force a new token.
- `admin` startup fails closed if a configured break-glass file has invalid
  JSON, an unsupported version, an unknown role, a bad hash or an invalid
  lifetime.
- Break-glass attempts are rate limited per remote IP (5 failures per 5
  minutes) with 429 and `Retry-After`. Successes and failures are audited as
  `admin.break_glass` without logging the token.
- The console adds a break-glass token form on the sign-in panel. It submits
  through `fetch`, clears the input, and renders with `textContent`.

### Admin login failure limiting

- OIDC discovery failures on `/admin/login` and failures on
  `/admin/callback` (provider error, invalid state, expired pending login,
  missing code, token exchange or verification failure, unmapped role) count
  per remote IP: 20 failures per 5 minutes. A successful login resets the
  counter. Blocked attempts return 429 with `Retry-After` and are audited as
  `admin.login` denied with `rate limited`.
- The limiter map is bounded like the relay limiter. It is per process and
  per IP, not a global or distributed lockout.

### Audit read and verification API

- `GET /admin/api/audit` requires `audit.read`. Query parameters: `event`,
  `outcome`, `actor`, `node` (each at most 256 characters), `since` and
  `until` (RFC 3339, inclusive; `since <= until`), `order` (`desc` default,
  or `asc`), `limit` (1 through 1000, default 100) and `offset` (0 or more).
- It reads the active log and its `.1` rotated predecessor, oldest segment
  first. Invalid JSON in a retained segment fails the read instead of
  silently skipping a record. The response contains events, total matches,
  offset, limit, order and `next_offset` when more matches remain. It never
  returns filesystem paths.
- `GET /admin/api/audit/verify` requires `audit.read`. It verifies the active
  log and, when present, the `.1` predecessor independently and returns
  segments with presence, entries, legacy count, head hash and error. Each
  rotated file starts a new chain.
- Both endpoints audit the actor (`admin.audit_read`, `admin.audit_verify`)
  and deny or failed reads without exposing secrets. Viewers are denied and
  the denial is audited as `admin.access_denied`.
- The console adds an audit panel to load recent events and verify the
  retained chains, escaping all fields with `textContent`.

## Not included

- No multi-replica or database-backed session store, no distributed session
  revocation, and no device binding for session cookies.
- No node, enrollment or role management admin API yet. RBAC permissions for
  those exist in `internal/rbac` but are not wired to endpoints.
- No signed audit checkpoints or external anchoring; the local hash chain
  still detects edits within the retained segments but not truncation of the
  whole log or deletion of older rotated files. Archive and ship audit logs
  to a separate store.
- No MFA factor specific to break-glass; physical or shell access to the
  relay host is the second factor. Keep `break_glass_file` disabled unless
  needed and delete an unused token file.

## Consequences

- A relay restart no longer signs admins out when `session_store` is set, at
  the cost of a state file that must be on protected local storage and in
  backups.
- An IdP outage no longer blocks emergency policy changes, but possession of
  a relay host shell or write access to the break-glass file is powerful.
  Operators must treat that access as owner-equivalent.
- Operators can read and verify recent audit state through RBAC without
  opening a shell, while full-log retention and tamper-proof completeness
  still depend on external archival and future signed checkpoints.
- `gofmt`, `go vet`, `go build`, unit tests and race tests cover the new
  paths. See `internal/admin`, `internal/audit` and `internal/config` tests.

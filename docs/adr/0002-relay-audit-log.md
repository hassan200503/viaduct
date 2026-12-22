# ADR 0002: Append-only JSON Lines audit log in the relay

- Status: Accepted
- Date: 2026-12-22

## Context

Operators need evidence for authentication, pairing, node promotion,
revocation, operator switches and dashboard access failures. OWASP ASVS 5.0
section 16 requires documented logging, safe log content and protection of
log data. The relay had structured application logs but no dedicated,
parseable security event stream and no rotation or field sanitization.

## Decision

Add `internal/audit`, a small append-only JSON Lines logger:

- Each event is one JSON object: `time`, `event`, `outcome`, `actor`, `role`,
  `node`, `remote`, `detail`. Empty fields are omitted.
- Files are created with mode 0600 and opened with `O_APPEND`. The parent
  directory is created with mode 0700.
- Free-form fields are stripped of control characters and bounded in length
  so a hostile peer cannot forge lines.
- The active file rotates to `<path>.1` at 8 MiB; one previous file is kept.
- Secrets, keys, tokens and payload are never logged. Tests assert that the
  dashboard token never appears.
- `relay.json` gains an optional `audit_log` path. When empty, auditing is
  off and the logger is nil (all calls are no-ops).

## Consequences

- Operators can ship the file to a SIEM or log collector without parsing
  human-readable text.
- The log is local and not hash-chained or write-once yet. A tamper-evident
  chain and remote shipping are later work.
- Rotation is simple and drops the oldest file after one backup. Long-term
  archival is the operator's responsibility.

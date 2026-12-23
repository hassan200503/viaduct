# ADR 0008: Hash-chained audit log with offline verification

- Status: Accepted
- Date: 2026-12-22

## Context

The audit log was append-only by convention, with 0600 permissions and
rotation. Anyone with write access could edit a line or delete events without
evidence. Security buyers and AI-agent auditors now expect tamper-evident
records that can be checked offline.

## Decision

- Each audit line now includes:
  - `seq`: 1-based line number within the file (and chain);
  - `prev_hash`: the previous line's `hash`, or the 64-zero genesis value;
  - `hash`: hex SHA-256 of the sanitized event JSON with `hash` cleared.
- `Logger.Open` resumes an existing chain from its last line. A leading block
  of legacy unchained lines is accepted: the first chained entry links to the
  raw SHA-256 of the last legacy line. Unchained lines after chained entries
  are rejected.
- Rotation closes the old file and starts a new self-contained chain.
- `audit.Verify(path)` and `viaduct audit verify FILE` recompute the chain
  and report the first edited, missing, inserted or reordered line. A JSON
  report is available with `-json`.
- The hash chain detects edits after verification and proves the chained
  history is intact. It does not, by itself, prove completeness: an attacker
  who controls the whole file can truncate it. Signed checkpoints (Ed25519)
  and external anchoring are the next step in Phase 3.
- Legacy logs verify with a `legacy` count; their unchained prefix is
  reported honestly.

## Consequences

- Existing logs continue to work without migration; new entries form a
  verifiable chain.
- Audit line size grows by about 150 bytes; the 8 MiB rotation limit still
  applies.
- The audit logger remains self-contained in the standard library.
- Offline verification gives operators and auditors a simple proof tool
  without giving them the running system or its keys.

# Threat Model

Updated: 2026-12-24. Scope: current `main` (0.2.x) and the planned v2 work.
This is a working engineering document, not a certification artifact.

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| Proxied traffic (payloads, destinations, DNS names) | User privacy and integrity |
| Client config, agent config, relay config | Contain tokens and the E2E key |
| `e2e_key` | Unlocks all client-agent sessions in one enrollment group |
| TLS private keys (CA, relay, agent, client) | Impersonation or MITM if leaked |
| Enrollment links and per-node tokens | Ability to add an egress node |
| Dashboard bearer token | Read access to relay status and node inventory |
| Relay state (`tokens.json`, `presence.json`) | Node inventory and diagnostics |
| Audit log | Evidence of security events |

## 2. Actors

- **Operator**: runs the relay, owns PKI and tokens.
- **Client user**: runs the client on a laptop.
- **Node contributor**: runs an agent on a network.
- **Network attacker**: on-path or on the same local network/Wi-Fi.
- **Malicious or compromised node**: valid credentials, hostile behavior.
- **Malicious or compromised relay host**: owns the rendezvous process.
- **Curious user / browser on the local network**: can reach open listeners.
- **External third-party service**: receives data only if an operator opts in.

## 3. Trust boundaries

1. Internet / local network link: untrusted; TLS and E2E protect the data plane.
2. Relay process: trusted for availability and metadata, not for plaintext.
3. Client endpoint and node endpoint: trusted for their own traffic.
4. Relay dashboard: TLS, loopback, or explicit plain-HTTP opt-in; bearer
   token only.
5. Control/config files on hosts: trusted; protected by file permissions.
6. Optional geolocation service: untrusted third party, opt-in only.

## 4. Threat register

| ID | Threat | Impact | Mitigation in current build | Residual risk / roadmap |
| --- | --- | --- | --- | --- |
| T1 | Passive on-path attacker reads traffic | Confidentiality loss | mTLS to relay plus AES-256-GCM end-to-end between client and agent; relay forwards ciphertext | Metadata (sizes, timing) visible; no obfuscation |
| T2 | Active MITM or relay impersonation | Traffic forgery | Private CA verification, server name check, role CN check, TLS 1.2 minimum | No certificate pinning; CA compromise breaks all |
| T3 | Stolen token or cert replay | Unauthorized peer | Both cert and token required; fresh 32-byte challenge; single-use proof; role-bound proof | Shared role tokens in single-agent mode; per-device identity in Phase 1 |
| T4 | Online token guessing / auth flood | DoS, credential risk | Challenge-response; per-IP failure limit (default 10 per 5 min); audit events | No global rate limit or account lockout; per-IP keyed on peer address |
| T5 | Compromised node reads or tampers with other clients' traffic | Confidentiality/integrity loss | Only one active node per pairing; per-node derived keys so a node holds only its own key; legacy shared-key fallback is explicit and logged | Compromised client still holds the master key; per-node rotation with one-epoch overlap is available (`viaduct enroll -rotate-node`, ADR 0006); master-key rotation is not automated yet |
| T6 | Compromised relay reads payloads | Confidentiality loss | Relay has no E2E key and forwards ciphertext only | Relay can deny service, drop frames or lie in status; cannot decrypt |
| T7 | Malicious node adds itself via leaked wizard link | Unauthorized egress | Single-use or capped shared links, per-node tokens, revocation | Link is a bearer secret; no user auth yet |
| T8 | Dashboard token theft or brute force | Read-only info disclosure | Constant-time compare, per-IP failure limit, strict CSP, read-only API, no secrets in payload, optional TLS (`dashboard_tls_cert` / `dashboard_tls_key`) with HSTS; plain HTTP is allowed only on loopback or with explicit `dashboard_allow_plain_http: true` | Operators who opt in to plain HTTP on another address accept token exposure to that network; use dashboard TLS when possible |
| T9 | Node public IP sent to third party | Privacy leak | `geo_lookup` is off by default (changed in 0.2.0) | If enabled, lookup uses plain HTTP to ip-api.com |
| T10 | Log injection or secret leakage in logs | Integrity/confidentiality | Audit sanitizer strips control chars and bounds field length; no tokens/payloads logged; every line is SHA-256 hash-chained and checked by `viaduct audit verify`; test asserts token never appears | Hash chain detects edits after verification but not whole-file truncation; signed checkpoints and external anchoring are planned |
| T19 | Unrestricted egress from the active node | Data exfiltration / policy breach | Deny-by-default policy enforced by the active agent (ADR 0010): relay maps client tokens to authenticated subjects, pushes digest-checked snapshots, rejects outdated agents and clients, and audits one `policy.decision` per evaluated open. Agent resolves the target once, evaluates every candidate IP and dials the allowed resolved IP. Policy denials return `policy_denied` and never fall back direct; direct fallback is also disabled while fresh relay status says policy is enforced | Enforcement is per connection at the active agent, not per packet. A compromised agent is the enforcement point (T23). Policy covers TCP and UDP open requests, not data inside a stream |
| T23 | Compromised active agent ignores policy or lies in decision reports | Data exfiltration / false audit evidence | Relay keeps no E2E key and cannot see payloads; agent reports allow/deny with subjects and target before dialing; relay compares the agent digest and shows `synced`; relay rejects agents without `policy-v1`; audit chain detects later edits | A compromised agent can dial any destination and report false allow decisions. The relay cannot verify target dials without breaking the ciphertext-only invariant. Treat the active node as trusted enforcement infrastructure and monitor its health and digest |
| T24 | Outdated client falls back direct after a policy denial | Policy bypass | Enforcing relays reject clients that do not advertise `policy-v1` (`client_update_required`) and agents without it (`agent_update_required`); new clients treat `policy_denied` as final and suppress direct fallback while fresh relay status says enforced | Operators must upgrade agents and clients before enabling enforcement. A stale or missing relay status leaves the online-first fallback active; an enforcing relay pushes status on every status tick |
| T20 | Stolen admin session cookie or CSRF bypass | Unauthorized policy change | Server-side random 256-bit session IDs stored/looked up only by SHA-256 hash; `HttpOnly`/`SameSite=Lax` cookies (`Secure` with TLS); bounded TTL; optional atomic 0600 `session_store` holds only hashes, roles, CSRF and expiry; logout must persist deletion; per-session CSRF token on writes; same-host `Origin` check; strict JSON only; audit of every write | No distributed revocation list or device binding; a stolen cookie is valid until TTL or logout. The durable store is one local file per relay, so sessions do not span replicas, and store loss or corruption fails startup. Use HTTPS and keep admin hosts patched |
| T21 | Forged or replayed OIDC ID token | Admin impersonation | Authorization code + PKCE, state and nonce checks, RS256-only verification against provider JWKS (RSA >= 2048 bits), `iss`/`aud`/`exp`/`iat`/`nonce` checks, one-time state cookie, back-channel redirects disabled, per-IP failure limit (20 per 5 min) | Trust in the IdP and its JWKS. Role mapping errors can over- or under-grant roles; review `role_map`. An IdP outage blocks OIDC logins; break-glass covers that case (T25) |
| T22 | Admin login or admin endpoint abused for DoS | Availability loss | Bounded state/pending/session maps, 1 MiB discovery/JWKS limit and 10 s back-channel timeout, 2 MiB policy body limit, limited admin audit filters/page size, per-IP login failure limit (20 per 5 min) and break-glass limit (5 per 5 min) with 429 and `Retry-After`, admin listener separate from data plane | Limits are per process and per IP, not global or distributed; a distributed source flood can still consume CPU. Put the listener behind TLS and a network allowlist or proxy rate limit. Each denied or rate-limited attempt still writes an audit line |
| T25 | Stolen, replayed or brute-forced local break-glass token | Owner-level admin impersonation | `break_glass_file` off by default; CLI writes only SHA-256 hash, 0600 file, 1 min to 1 h TTL (default 15 min); token printed once; POST-only JSON with same-origin check; constant-time hash compare; token file removed before session creation; one-time use; owner session capped at 1 h; per-IP failure limit (5 per 5 min); all attempts audited without the token | Anyone with shell or write access to the relay host can mint or consume a token; host access is owner-equivalent. No MFA beyond file possession. A copied token is usable until expiry or first use. Leave the path unset when unused and do not back up the file |
| T11 | Local unprivileged user reads config or keys | Credential theft | 0600 files created by `init`; secrets directory gitignored | Depends on host permissions; no OS keychain yet |
| T12 | Malicious local process on client uses loopback proxy | Traffic through tunnel | Loopback-only bindings | No auth on loopback SOCKS/HTTP/dashboard; OS-level isolation expected |
| T13 | Relay host outage | Availability loss | Service supervision (systemd/Docker restart), failover to standby nodes, direct fallback when policy is not enforced | Relay host is a single point of failure; no HA relay yet. While fresh relay status says egress policy is enforced, the client fails closed instead of falling back direct |
| T14 | Enrollment CA key on relay host | PKI compromise | Offline root CA; relay holds only a path-length-0 intermediate CA (`viaduct ca intermediate`); node certs are short-lived (default 30 days) and renew with per-node tokens; CA files are gitignored | Relay host compromise can still sign node certs with the intermediate until it is replaced; root key must stay offline |
| T18 | Stolen or long-lived node certificate | Unauthorized peer | Node certificates default to 30 days; agents renew when less than one third remains; renewal requires the per-node token and is audited; TLS still requires the token proof | A stolen certificate alone cannot authenticate without the node token; a node without a public wizard URL keeps its certificate until re-enrolled |
| T15 | Dependency vulnerability | Varies | Minimal dependencies; `go vet`, tests, govulncheck and CodeQL in CI | No SBOM/signing yet |
| T16 | Unauthorized network use | Legal/policy | Documentation requires operator permission | Not enforceable by software |
| T17 | Token in config accidentally committed | Credential leak | `.gitignore`, docs, secret scanning in CI | Operator discipline still required |

## 5. Security assumptions

- Hosts are not compromised at the OS level. Endpoint compromise defeats any
  tunnel.
- The relay is operated by someone trusted for availability and metadata, but
  not for payload confidentiality.
- A local network is trusted enough for a read-only dashboard over plain HTTP
  only when the operator explicitly accepts that risk.
- Clocks are roughly correct for log timestamps; TLS relies on certificate
  validity and the private CA, not a public timestamp authority.

## 6. Verification mapping

- Auth replay/role binding: `internal/auth`, `internal/relay` tests.
- Session key separation and sequence checks: `internal/secure` tests.
- Auth, dashboard and admin throttling plus audit content:
  `internal/relay/enterprise_test.go`, `internal/admin/admin_test.go`
  (`TestBreakGlassRateLimitPerIP`, `TestAdminLoginFailuresRateLimitedPerIP`).
- Audit formatting, rotation, sanitization, permissions: `internal/audit/audit_test.go`.
- No-secret-in-audit check: `TestDashboardAuditDoesNotLeakToken`.
- Policy engine: `internal/policy` tests (default deny, explicit deny, CIDR,
  ports, validation, audit of every decision).
- Data-plane policy enforcement: `internal/agent` chunk apply and candidate
  evaluation tests, `internal/relay` policy gate tests, `internal/admin`
  simulation tests, `internal/client` denial and fallback tests, and
  `integration/policy_test.go` (allow with authenticated subjects, default
  deny without fallback, forged subject overwrite, no fallback when the
  tunnel is lost).
- Hash-chained audit and offline verify: `internal/audit` tests and
  `viaduct audit verify`. Bounded audit read/verify API and tamper detection:
  `TestAuditReadFilteringPaginationAndVerify` and
  `TestVerifyRetainedDetectsTampering` in `internal/admin`.
- Durable hashed admin sessions (restart survival, logout persistence,
  corrupt-store rejection, expiry pruning): `TestDurableSessionsSurviveRestartAndLogout`
  and `TestDurableSessionStoreValidationAndExpiry`. Break-glass issue,
  one-time use, expiry, malformed files and rate limit:
  `TestBreakGlassIssueAndOneTimeLogin`,
  `TestBreakGlassExpiryMethodsOriginAndDisabled`,
  `TestBreakGlassRateLimitPerIP`.
- Intermediate CA chain, trust bundle and short validity: `TestIntermediateCAChain`.
- Renewal authorization and audit: `TestEnrollShortLivedCertAndRenew`,
  `TestNodeRenewHandler`.
- Agent renewal and certificate reload: `TestAgentRenewsShortLivedCertificate`,
  `TestCertReloaderUsesRenewedFile`.
- Dashboard TLS / plain-HTTP opt-in validation: `TestRelayDashboardTLSValidation`,
  `TestLoadRelayDashboardValidation`.
- Per-node key epochs, rotation overlap, node-key endpoint and reconnect:
  `TestNodeKeyRotationWithOverlap`, `TestNodeKeyRotationEndpointAndHello`,
  `TestRefreshNodeKeyPicksUpRotation`, `TestTunnelSessionUsesRotatedNodeKey`.

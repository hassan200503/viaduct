# Threat Model

Updated: 2026-12-22. Scope: current `main` (0.2.x) and the planned v2 work.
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
- **Network attacker**: on-path or on the same hotspot/Wi-Fi.
- **Malicious or compromised node**: valid credentials, hostile behavior.
- **Malicious or compromised relay host**: owns the rendezvous process.
- **Curious user / browser on the hotspot**: can reach open listeners.
- **External third-party service**: receives data only if an operator opts in.

## 3. Trust boundaries

1. Internet / hotspot link: untrusted; TLS and E2E protect the data plane.
2. Relay process: trusted for availability and metadata, not for plaintext.
3. Client endpoint and node endpoint: trusted for their own traffic.
4. Relay dashboard: plain HTTP on the local hotspot; bearer token only.
5. Control/config files on hosts: trusted; protected by file permissions.
6. Optional geolocation service: untrusted third party, opt-in only.

## 4. Threat register

| ID | Threat | Impact | Mitigation in current build | Residual risk / roadmap |
| --- | --- | --- | --- | --- |
| T1 | Passive on-path attacker reads traffic | Confidentiality loss | mTLS to relay plus AES-256-GCM end-to-end between client and agent; relay forwards ciphertext | Metadata (sizes, timing) visible; no obfuscation |
| T2 | Active MITM or relay impersonation | Traffic forgery | Private CA verification, server name check, role CN check, TLS 1.2 minimum | No certificate pinning; CA compromise breaks all |
| T3 | Stolen token or cert replay | Unauthorized peer | Both cert and token required; fresh 32-byte challenge; single-use proof; role-bound proof | Shared role tokens in single-agent mode; per-device identity in Phase 1 |
| T4 | Online token guessing / auth flood | DoS, credential risk | Challenge-response; per-IP failure limit (default 10 per 5 min); audit events | No global rate limit or account lockout; per-IP keyed on peer address |
| T5 | Compromised node reads or tampers with other clients' traffic | Confidentiality/integrity loss | Only one active node per pairing; per-node derived keys so a node holds only its own key; legacy shared-key fallback is explicit and logged | Compromised client still holds the master key; no key rotation yet |
| T6 | Compromised relay reads payloads | Confidentiality loss | Relay has no E2E key and forwards ciphertext only | Relay can deny service, drop frames or lie in status; cannot decrypt |
| T7 | Malicious node adds itself via leaked wizard link | Unauthorized egress | Single-use or capped shared links, per-node tokens, revocation | Link is a bearer secret; no user auth yet |
| T8 | Dashboard token theft or brute force | Read-only info disclosure | Constant-time compare, per-IP failure limit, strict CSP, read-only API, no secrets in payload, optional TLS (`dashboard_tls_cert` / `dashboard_tls_key`) with HSTS | Plain HTTP remains the default on the hotspot; enable dashboard TLS on untrusted networks |
| T9 | Node public IP sent to third party | Privacy leak | `geo_lookup` is off by default (changed in 0.2.0) | If enabled, lookup uses plain HTTP to ip-api.com |
| T10 | Log injection or secret leakage in logs | Integrity/confidentiality | Audit sanitizer strips control chars and bounds field length; no tokens/payloads logged; test asserts token never appears | Audit file local; no tamper-evident hash chain yet |
| T11 | Local unprivileged user reads config or keys | Credential theft | 0600 files created by `init`; secrets directory gitignored | Depends on host permissions; no OS keychain yet |
| T12 | Malicious local process on client uses loopback proxy | Traffic through tunnel | Loopback-only bindings | No auth on loopback SOCKS/HTTP/dashboard; OS-level isolation expected |
| T13 | Relay or phone host outage | Availability loss | Auto-restart supervisor, boot hook, wake lock, failover to standby nodes, direct fallback | Phone hotspot is a single point of failure; no HA relay yet |
| T14 | Enrollment CA key on relay host | PKI compromise | Key stays in gitignored secrets; phone package has no CA key | Relay host compromise can mint node certs; separate signer in Phase 1 |
| T15 | Dependency vulnerability | Varies | Minimal dependencies; `go vet`, tests, govulncheck and CodeQL in CI | No SBOM/signing yet |
| T16 | Unauthorized network use | Legal/policy | Documentation requires operator permission | Not enforceable by software |
| T17 | Token in config accidentally committed | Credential leak | `.gitignore`, docs, secret scanning in CI | Operator discipline still required |

## 5. Security assumptions

- Hosts are not compromised at the OS level. Endpoint compromise defeats any
  tunnel.
- The relay is operated by someone trusted for availability and metadata, but
  not for payload confidentiality.
- The local hotspot network is trusted enough for a read-only dashboard over
  plain HTTP only when the operator accepts that risk.
- Clocks are roughly correct for log timestamps; TLS relies on certificate
  validity and the private CA, not a public timestamp authority.

## 6. Verification mapping

- Auth replay/role binding: `internal/auth`, `internal/relay` tests.
- Session key separation and sequence checks: `internal/secure` tests.
- Auth and dashboard throttling plus audit content: `internal/relay/enterprise_test.go`.
- Audit formatting, rotation, sanitization, permissions: `internal/audit/audit_test.go`.
- No-secret-in-audit check: `TestDashboardAuditDoesNotLeakToken`.

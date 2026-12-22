# ADR 0005: Separated signer and short-lived node certificates

Date: 2026-12-22
Status: Accepted

## Context

The enrollment CA key lived on the relay host, and every enrolled node
certificate was valid for three years. A relay compromise could sign arbitrary
node certificates for years. A stolen node certificate stayed usable for a
long time, even though a node also needs its per-node token.

The relay authenticates a node with mTLS plus a challenge-response proof of
its per-node token. The certificate only has to prove "this peer is a node
the operator issued credentials to". Its common name is `agent`.

## Decision

1. **Offline root, intermediate on the relay.** `certgen` can create an
   intermediate CA signed by a root CA: `IsCA`, path length 0, two-year
   lifetime, signed by the root. `viaduct ca root`, `viaduct ca intermediate`
   and `viaduct ca leaf` provide the operator workflow. The relay's
   `enroll.ca_cert` file holds the intermediate certificate followed by the
   root; the intermediate key stays on the relay. The root key stays offline.
   Leaf certificate files include the intermediate so TLS peers can build the
   chain. Node configs trust the root certificate (`TrustBundlePEM`).
   A single self-signed CA file with no chain still works exactly as before.

2. **Short-lived node certificates.** Enrolled node certificates default to
   30 days (`enroll.cert_validity_days`, 1 to 3650). Relay, client and legacy
   `viaduct init` leaves keep the existing longer default, so existing
   deployments are unaffected.

3. **Token-authenticated renewal.** `POST /node-renew` on the relay
   health/wizard listener accepts `{node_id, token}`. The enrollment service
   verifies the per-node token in constant time for a non-revoked node and
   returns only a new leaf certificate, key bundle and CA bundle. It never
   returns wizard tokens, node tokens or the E2E key. The request and denial
   are audited as `enroll.cert_renewed` and `enroll.renew_denied`; neither
   audit event contains a token.

4. **Agent auto-renewal.** The agent checks its certificate twice a day and
   renews when less than one third of its lifetime remains. It retries every
   15 minutes after a failure. Renewed files are written atomically. The
   agent TLS config loads the certificate through a reloader that rereads the
   files when their modification time changes, so the next handshake uses the
   new certificate without a restart. Legacy agents and nodes without a
   `ping_url` skip renewal.

## Consequences

- A relay host compromise exposes the intermediate key, not the root key. The
  root can revoke the intermediate and issue a new one without changing the
  trust anchor on every client.
- A leaked node certificate is useful for at most the remaining short lifetime,
  and it still needs the per-node token for authentication.
- Operators get two new CLI groups (`viaduct ca ...`) and an optional
  `enroll.cert_validity_days` setting. Existing single-CA deployments continue
  to work; moving a deployment to an intermediate CA requires re-issuing the
  relay server certificate from the intermediate and updating relay config
  paths.
- The relay still needs a reachable public HTTPS wizard base (`PingURL`) for
  renewal. A node installed without one keeps its certificate until it is
  re-enrolled.
- Automated E2E key rotation with overlap is added in ADR 0006.

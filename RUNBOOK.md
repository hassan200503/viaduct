# Viaduct Runbook

Operational guide for a self-hosted Viaduct deployment: one relay, at least
one egress node, and one or more clients. It assumes Linux hosts with systemd
for the relay and node, and any OS for the client. All commands use the
`viaduct` binary built from this repository.

## 1. Prerequisites

- Go `1.26.12` or later (see `go.mod`), or the published Docker image.
- A relay host reachable by nodes and clients on a TCP port (default 7443).
- Server name (DNS name or IP) that matches the relay certificate.
- If you use the Node Wizard: an HTTPS URL in front of the relay's health
  listener, reachable by node devices.
- Keep `secrets/` and `run/` out of version control. Both are gitignored.

Build the binary:

```sh
go build -o viaduct ./cmd/viaduct
# Cross-compile all targets:
./scripts/build.sh          # or: pwsh scripts/build.ps1
```

## 2. PKI

### 2.1 Separate the signer (recommended)

Keep the root key offline. The relay holds only an intermediate CA.

```sh
./viaduct ca root --out root-ca.pem --key-out root-ca-key.pem
# Move root-ca-key.pem to offline storage now.
./viaduct ca intermediate --root root-ca.pem --root-key root-ca-key.pem \
  --out intermediate-ca.pem --key-out intermediate-ca-key.pem
./viaduct ca leaf --ca intermediate-ca.pem --ca-key intermediate-ca-key.pem \
  --cn relay.example.com --dns relay.example.com --ip 203.0.113.10 --server \
  --out relay.pem --key-out relay-key.pem
```

In `relay.json`: `tls.ca` = `root-ca.pem`, `tls.cert` = `relay.pem`,
`tls.key` = `relay-key.pem`, `enroll.ca_cert` = `intermediate-ca.pem`,
`enroll.ca_key` = `intermediate-ca-key.pem`.

### 2.2 Simple setup (one CA)

`viaduct init` generates a CA, leaf certificates, role tokens and the E2E key
for a quick deployment:

```sh
./viaduct init --out ./secrets --relay-host relay.example.com \
  --relay-addr relay.example.com:7443
```

Move `ca-key.pem` offline after setup if possible. Existing single-CA
deployments keep working.

## 3. Relay

`relay.json` key fields:

```json
{
  "role": "relay",
  "listen": "0.0.0.0:7443",
  "health_listen": "127.0.0.1:8081",
  "dashboard_listen": "127.0.0.1:48451",
  "dashboard_token": "<long random token>",
  "tls": {"ca": "root-ca.pem", "cert": "relay.pem", "key": "relay-key.pem"},
  "agent_token": "<envelope>",
  "client_token": "<envelope>",
  "audit_log": "/var/lib/viaduct/audit.jsonl",
  "dashboard_tls_cert": "/etc/viaduct/dashboard.pem",
  "dashboard_tls_key": "/etc/viaduct/dashboard-key.pem"
}
```

- Keep `health_listen` on loopback unless you run the Node Wizard through a
  reverse proxy or tunnel that you control.
- The relay dashboard is read-only. It requires TLS or a loopback listen.
  Plain HTTP on any other address needs explicit
  `"dashboard_allow_plain_http": true` on a trusted network.
- Set `audit_log` to enable the append-only JSONL security log (0600, 8 MiB
  rotation). Events never include tokens, keys or payloads.
- Optional: `auth_max_failures` and `auth_failure_window_seconds` tune the
  per-IP failure limit; `geo_lookup: true` enables city/country labels via
  plain HTTP to `ip-api.com` (off by default).

Run with systemd (unit: `deploy/systemd/viaduct-relay.service`):

```sh
sudo useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
sudo install -m 0755 viaduct /usr/local/bin/viaduct
sudo install -d -o viaduct -g viaduct /etc/viaduct /var/lib/viaduct
# copy relay.json and certificates to /etc/viaduct (mode 0640, owned by viaduct)
sudo systemctl daemon-reload
sudo systemctl enable --now viaduct-relay
curl -fsS http://127.0.0.1:8081/healthz
```

The systemd unit runs the relay as an unprivileged user with a read-only
config directory, bounded capabilities and `Restart=always`. Open only the
tunnel port in the host firewall; keep the health and dashboard ports on
loopback or behind TLS.

### 3.1 Admin console and policy API (optional)

The admin plane is off unless `admin` is set in `relay.json`. It needs an
OIDC provider (for example Google Workspace, Microsoft Entra, Okta or
Keycloak) and `audit_log`. Register a confidential OIDC client with the
provider and set its redirect URI to
`https://<admin-host>/admin/callback`.

```json
"admin": {
  "listen": "127.0.0.1:48500",
  "policy_file": "/var/lib/viaduct/policy.json",
  "session_ttl_seconds": 28800,
  "oidc": {
    "issuer": "https://idp.example.com/realms/viaduct",
    "client_id": "viaduct-admin",
    "client_secret": "<client secret>",
    "redirect_url": "https://admin.example.com/admin/callback",
    "groups_claim": "groups",
    "role_map": {"viaduct-admins": "admin", "viaduct-auditors": "auditor"},
    "default_role": "viewer"
  }
}
```

- A non-loopback `admin.listen` needs `admin.tls_cert` and `admin.tls_key`.
  A loopback listener may sit behind a TLS reverse proxy; forward the original
  `Host` header and keep the proxy path as `/admin/...`.
- `role_map` maps IdP group names to `viewer`, `auditor`, `operator`, `admin`
  or `owner`. If no group maps and `default_role` is empty, login is denied.
  MFA is controlled by the identity provider.
- `policy_file` is created as an empty deny-by-default policy on first start.
  An existing invalid file stops relay startup; fix the file before restart.
- Open `https://<admin-host>/admin/`, sign in, edit the policy JSON and press
  Save. `PUT /admin/api/policies` validates, saves atomically and then swaps
  the live policy. Every write needs the session cookie, `X-CSRF-Token` from
  `/admin/api/me`, and a same-host `Origin`.
- Admin actions are audited as `admin.login`, `admin.logout`,
  `admin.policy_updated`, `admin.access_denied`, `admin.csrf_failed` and
  `admin.origin_denied`. Verify the log with `viaduct audit verify`.
- Limits: policy is saved but not enforced on traffic yet (Phase 3); sessions
  are in memory and end on restart; there is no local break-glass login and
  no per-IP login rate limit on the admin listener. Restrict the listener by
  network or reverse-proxy policy.

## 4. Egress node (agent)

Add an agent with a one-time enrollment payload (`viaduct node-init`), or add
an `enroll` section to `relay.json` and use the Node Wizard.

```sh
./viaduct node-init -config node.json -dir /etc/viaduct
./viaduct agent -config /etc/viaduct/agent.json
```

Agent config fields include `relay`, `server_name`, `tls`, `token`,
`e2e_key`, optional `node_id`, `key_id`, `ping_url`, `relay_candidates`,
`egress_probe` and `dns_server`. The enrollment installer writes these for
you. `ping_url` is required for certificate renewal and key rotation.

Run with `deploy/systemd/viaduct-agent.service` (dedicated `viaduct` user,
no capabilities, strict filesystem protection). The agent needs outbound
network access only.

## 5. Client

```sh
./viaduct client -config client.json
```

Defaults: SOCKS5 on `127.0.0.1:1080`, HTTP proxy optional, dashboard on
`127.0.0.1:8787`. `connect_policy` is `tunnel_fallback` by default: if the
tunnel path fails, the client dials directly. Set `tunnel` to forbid direct
fallback, or `direct` to disable the tunnel.

Windows extras:

- Per-user system proxy: set `system_proxy: true`; the client restores
  previous settings on clean stop.
- Environment proxy: `system_env_proxy: true` for new processes.
- TUN front end: download Wintun with `scripts/fetch-wintun.ps1`, then run
  `viaduct tun -config tun.json` elevated (see `scripts/run-tun.ps1`).

The client dashboard is read-only and loopback-only; do not expose it.

## 6. Node Wizard

Add an `enroll` section to `relay.json`:

```json
{
  "enroll": {
    "base_url": "https://relay.example.com",
    "relay_addr": "relay.example.com:7443",
    "server_name": "relay.example.com",
    "e2e_key": "<same E2E master key envelope as the client>",
    "ca_cert": "intermediate-ca.pem",
    "ca_key": "intermediate-ca-key.pem",
    "state_file": "/var/lib/viaduct/tokens.json",
    "bin_dir": "/var/lib/viaduct/bin",
    "cert_validity_days": 30,
    "max_nodes": 64
  }
}
```

`base_url` must be HTTPS. Put the downloadable node binaries in `bin_dir`
(`scripts/build-node-bins.ps1` builds the default set). Restart the relay;
`/wizard` and the queue view `/q` are served on the health listener.

Mint and manage links:

```sh
./viaduct enroll -config relay.json               # one single-use link
./viaduct enroll -config relay.json -n 5          # five links
./viaduct enroll -config relay.json -shared       # one shared link, 25 devices
./viaduct enroll -config relay.json -shared -uses 20
./viaduct enroll -config relay.json -list
./viaduct enroll -config relay.json -revoke <token-or-node-id>
```

The running relay reloads the token store automatically. Each device that
opens a link becomes its own node with its own certificate, token and derived
E2E key.

## 7. Operations

### 7.1 Rotate a node's E2E key

```sh
./viaduct enroll -config relay.json -rotate-node node-2
```

- The node id stays the same; the key id becomes `node-2@2`.
- Both the previous and new epoch are accepted until the next rotation.
- The agent fetches the new key from `POST /node-key` on its next 5-minute
  poll (or at startup), updates in memory and reconnects.
- The relay advertises the presented key id to the client. Upgrade clients
  before rotating to a new epoch.
- Rotate twice to retire an older epoch. A node without `ping_url` cannot
  fetch keys; re-enroll it instead.
- Audit events: `enroll.node_rotated` (success/denied) and
  `enroll.key_denied`.

### 7.2 Revoke

```sh
./viaduct enroll -config relay.json -revoke <token-or-node-id>
```

Revoking a node closes its live connection and blocks renewal, key fetch and
re-authentication. Revoking a shared link revokes every node it enrolled.

### 7.3 Certificate renewal

Enrolled node certificates default to 30 days. Agents renew when less than
one third of the lifetime remains via `POST /node-renew`, authenticated with
the per-node token, and reload the certificate without a restart. Audit
events: `enroll.cert_renewed`, `enroll.renew_denied`.

### 7.4 Audit and monitoring

- Audit log: hash-chained JSON Lines at `audit_log`. Search for
  `auth.failed`, `dashboard.auth_failed`, `node.failover`, `node.revoked`,
  `enroll.*`, `policy.decision`. Verify a log offline with
  `viaduct audit verify /var/lib/viaduct/audit.jsonl` (`-json` for scripts).
  The command names the first modified, missing or reordered line. Rotation
  starts a new self-contained chain, so verify the active file and `.1`.
- Status endpoints: `/healthz` on the relay health listener, local client
  dashboard `/api/status`, client TUN status as configured.
- Readiness: `GET /healthz` returns 200 when the relay is running.

### 7.5 Backup and restore

Back up `relay.json`, the CA files, `tokens.json`, `presence.json` (optional
diagnostics) and `audit.jsonl`. `tokens.json` holds node tokens and key
epochs: restore it with the same `enroll.e2e_key` and client `e2e_key`, or
existing nodes cannot authenticate. Keep backups encrypted and offline; they
contain secrets.

### 7.6 Upgrade

1. Back up state and secrets.
2. Upgrade the relay first, then clients, then nodes.
3. Existing single-CA certs, legacy agents and plain `key_id`s remain
   compatible. New per-node key features require clients and nodes that
   understand `key_id`; old relays cannot pair with new per-node nodes.
4. After upgrade, run `/healthz`, check the dashboard and tail the audit log.

## 8. Validation and troubleshooting

Run the automated checks on a change or before a release:

```sh
gofmt -l .
go vet ./...
go test ./... -count=1
go test -race ./...
```

Symptom checklist:

- **Relay rejects auth:** check clock, certificate chain (`tls.ca` must trust
  the relay cert), role tokens and `server_name`.
- **Client connects but no session:** check `e2e_key` matches the relay's
  `enroll.e2e_key` master and that the node config is enrolled in this relay.
  Check for a `key_id` mismatch after rotation; see audit `auth.failed`.
- **Node never becomes active:** another node holds the active slot. Use the
  dashboard switch or wait for failover.
- **Certificate renewal fails:** verify `ping_url` reaches the relay health
  listener over HTTPS and that the node is not revoked.
- **Key rotation does not apply:** confirm `ping_url` is set on the agent and
  wait up to 5 minutes; check relay logs and the audit log for
  `enroll.key_denied`.
- **Dashboard returns 403/400 on startup:** a non-loopback dashboard needs TLS
  or `dashboard_allow_plain_http: true`.
- **Windows proxy not captured:** the client only sets the per-user proxy;
  apps that ignore system proxy need SOCKS5, HTTP proxy or TUN mode.

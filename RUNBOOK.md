# Viaduct Runbook

Operational guide for a self-hosted Viaduct deployment: one relay, at least
one egress node, and one or more clients. It assumes Linux hosts with systemd
for the relay and node, and any OS for the client. All commands use the
`viaduct` binary built from this repository.

## 1. Prerequisites

- Go `1.26.12` or later (see `go.mod`), or a prebuilt `viaduct` binary.
- A relay host reachable by nodes and clients on a TCP port (default 7443).
- Server name (DNS name or IP) that matches the relay certificate.
- If you use the Node Wizard: an HTTPS URL in front of the relay's health
  listener, reachable by node devices.
- Keep `secrets/` and `run/` out of version control. Both are gitignored.

The `docker/Dockerfile` builds a test and demo image used by the Docker
topologies. There is no published production image; build the binary from
this repository or package it yourself.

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
deployments keep working. `viaduct init` does not write a policy file or
client identity entries; add them as shown in section 3 before enabling
policy enforcement.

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
  "client_subject": "user:default",
  "audit_log": "/var/lib/viaduct/audit.jsonl",
  "policy": {"file": "/var/lib/viaduct/policy.json", "enforced": true},
  "dashboard_tls_cert": "/etc/viaduct/dashboard.pem",
  "dashboard_tls_key": "/etc/viaduct/dashboard-key.pem"
}
```

- Keep `health_listen` on loopback unless you run the Node Wizard or node
  renewal endpoint through a reverse proxy or tunnel that you control.
- The relay dashboard is read-only. It requires TLS or a loopback listen.
  Plain HTTP on another address needs explicit
  `"dashboard_allow_plain_http": true` on a trusted network.
- Set `audit_log` to enable the append-only JSONL security log (0600, 8 MiB
  rotation). Any configured policy requires `audit_log`. Events never include
  tokens, keys or payloads.
- Optional: `auth_max_failures` and `auth_failure_window_seconds` tune the
  per-IP failure limit; `geo_lookup: true` enables city/country labels via
  plain HTTP to `ip-api.com` (off by default).
- `policy` is optional. If it is absent and `admin` is also absent, egress
  policy is off and legacy peers are accepted. If `admin` is set without
  `policy`, the relay uses `admin.policy_file` with enforcement on. Set
  `"enforced": false` only during a staged rollout or rollback; the store is
  still loaded and checked, but traffic is not filtered.

Run the relay with systemd (unit: `deploy/systemd/viaduct-relay.service`):

```sh
sudo useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
sudo install -m 0755 viaduct /usr/local/bin/viaduct
sudo install -d -o root -g viaduct -m 0750 /etc/viaduct
sudo install -d -o viaduct -g viaduct -m 0750 /var/lib/viaduct
# Copy relay.json and certificates to /etc/viaduct:
sudo install -o root -g viaduct -m 0640 relay.json ca.pem relay.pem relay-key.pem /etc/viaduct/
sudo systemctl daemon-reload
sudo systemctl enable --now viaduct-relay
curl -fsS http://127.0.0.1:8081/healthz
```

The systemd unit runs the relay as unprivileged user `viaduct`, reads
`/etc/viaduct` as read-only, and keeps `/var/lib/viaduct` writable through
`StateDirectory=viaduct` and `ReadWritePaths=/var/lib/viaduct` under
`ProtectSystem=strict`. The relay writes `audit.jsonl`, `policy.json`,
`tokens.json`, `presence.json`, any admin `session_store` and the temporary
`break_glass_file` there. Do not remove those writable-path settings: the
relay cannot start or save policy without them.
`CAP_NET_BIND_SERVICE` is present in the unit for ports below 1024 and is not
needed for the default port 7443.

Open only the tunnel port (default `7443/tcp`) in the host firewall, and
restrict it to the client and node addresses when possible. Keep the health,
dashboard and admin listeners on loopback or behind TLS; see section 7.7.

### 3.1 Admin console and policy API (optional)

The admin plane is off unless `admin` is set in `relay.json`. It needs an
OIDC provider (for example Google Workspace, Microsoft Entra, Okta or
Keycloak) and `audit_log`. Register a confidential OIDC client with the
provider and set its redirect URI to `https://<admin-host>/admin/callback`.

```json
"admin": {
  "listen": "127.0.0.1:48500",
  "policy_file": "/var/lib/viaduct/policy.json",
  "session_ttl_seconds": 28800,
  "session_store": "/var/lib/viaduct/admin-sessions.json",
  "break_glass_file": "/var/lib/viaduct/break-glass.json",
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
- `policy_file` and `policy.file` must name the same file when both are set.
  An admin block alone enables data-plane policy enforcement with
  `admin.policy_file`. See section 3.2 before you upgrade an existing admin
  deployment.
- `session_store` is optional. When set, admin sessions survive a relay
  restart in an atomic 0600 file that holds only hashed session IDs (never
  the raw cookie tokens), roles, CSRF tokens and expiry. Keep it on local
  state storage writable by the relay service user and include it in backups.
  Startup fails on a corrupt or invalid store; remove the file to sign every
  admin out. Without `session_store`, sessions stay in memory. The store is
  per relay, not shared across replicas.
- `break_glass_file` is optional. When set, it enables a one-time local
  emergency owner login. Leave it unset if you do not need that path.
- Open `https://<admin-host>/admin/`, sign in, edit the policy JSON and press
  Save. `PUT /admin/api/policies` validates, saves atomically and pushes the
  new snapshot to agents. Every write needs the session cookie, `X-CSRF-Token`
  from `/admin/api/me`, and a same-host `Origin`. The console also has a
  dry-run connection test (`POST /admin/api/policies/check`).
- The console audit panel calls `GET /admin/api/audit` and
  `GET /admin/api/audit/verify` (role permission `audit.read`). Query
  parameters: `event`, `outcome`, `actor`, `node`, `since`, `until` (RFC 3339),
  `order` (`desc` default or `asc`), `limit` (1 to 1000, default 100) and
  `offset`. The API reads the active `audit.jsonl` and its one rotated
  predecessor `audit.jsonl.1`. Older segments must be archived and checked
  offline with `viaduct audit verify`.
- Admin actions are audited as `admin.login`, `admin.logout`,
  `admin.policy_updated`, `admin.access_denied`, `admin.csrf_failed`,
  `admin.origin_denied`, `admin.break_glass`, `admin.audit_read` and
  `admin.audit_verify`. Verify the log offline with `viaduct audit verify`.
- Login failures on `/admin/login` and `/admin/callback` are limited per IP
  to 20 per 5 minutes; break-glass failures are limited to 5 per 5 minutes.
  Both return HTTP 429 with `Retry-After`. The limits are per process and per
  IP; keep the listener behind TLS, a network allowlist or proxy rate limits
  as well.
- Limits: there is no node/enrollment/role admin API yet, the console edits
  policy JSON rather than per-rule forms, and the session store is not shared
  across relays.

#### Break-glass procedure

Use break-glass only when the identity provider is unavailable and an owner
must change policy or inspect the console. Anyone with shell access to the
relay host is already owner-equivalent; protect that access accordingly.

1. Keep `break_glass_file` unset unless you need this path. When enabled, use
   a path writable by the relay service user (for example
   `/var/lib/viaduct/break-glass.json`). The relay rejects a file with broad
   permissions on Unix.
2. On the relay host, as a user that can read `relay.json` and write the
   break-glass path:

   ```sh
   viaduct admin break-glass -config /etc/viaduct/relay.json
   # Optional: -ttl 5m (allowed range 1m to 1h; default 15m)
   ```

   The command writes only the SHA-256 hash of the token, sets its expiry and
   prints the token once. Do not paste it into logs, chat or tickets.
3. Open the admin console, find **Local break-glass** on the sign-in panel,
   paste the token and submit. Or send `POST /admin/break-glass` with
   `Content-Type: application/json` and body `{"token":"..."}` from the same
   origin.
4. The server compares the hash, removes the token file before creating the
   session, and logs `admin.break_glass` with actor `local:break-glass` and
   role `owner`. The session expires after the smaller of the admin session
   TTL and one hour. The token cannot be reused.
5. To cancel an unused token, delete the break-glass file and check the audit
   log. A wrong token does not consume the file, so a mistyped paste does not
   force a new token; repeated failures are rate limited per IP.
6. After the incident, sign out, leave `break_glass_file` unset or delete the
   file, and review `admin.break_glass`, `admin.login`, `admin.policy_updated`
   and `admin.audit_read` events. Do not back up or copy the break-glass file.

### 3.2 Data-plane egress policy

When `policy` is configured with enforcement on, the relay is the policy
administrator and the active agent is the enforcement point:

- `client_subject` (default `user:default`) is the policy subject for the
  shared `client_token`.
- `client_identities` adds per-client tokens, each bound to one or more
  policy subjects. All subjects for the presented token are attached to the
  session; a rule matches when any subject matches.

```json
"client_subject": "user:default",
"client_identities": [
  {
    "subjects": ["user:alice@example.com", "group:engineering"],
    "token": "<client token envelope>"
  }
],
"policy": {"file": "/var/lib/viaduct/policy.json", "enforced": true}
```

The relay overwrites any subjects a client puts in `SESSION_INIT`, pushes a
digest-checked policy snapshot to each agent (including standbys), and records
one `policy.decision` audit event per decision reported by the agent. A
missing policy file is created as an empty deny-by-default policy. An invalid
existing policy file stops relay startup; validate before restart. Policy
requires `audit_log`.

Minimal policy example:

```json
{
  "version": 1,
  "rules": [
    {
      "id": "allow-example-https",
      "description": "Alice may reach example.com over HTTPS",
      "effect": "allow",
      "subjects": ["user:alice@example.com", "group:engineering"],
      "destinations": [
        {"hosts": ["example.com"], "ports": ["443"], "protocols": ["tcp"]}
      ]
    },
    {
      "id": "deny-ssh-any",
      "effect": "deny",
      "subjects": ["*"],
      "destinations": [
        {"hosts": ["*"], "ports": ["22"], "protocols": ["tcp", "udp"]}
      ]
    }
  ]
}
```

Evaluation rules:

- Default deny. Explicit deny wins. Otherwise the first matching allow rule
  allows the request.
- The active agent resolves the target hostname once, evaluates every
  resolved candidate IP, and dials the allowed resolved IP. If any candidate
  matches an explicit deny rule, the whole open is denied.
- The agent reports allow and deny decisions before dialing. A DNS failure or
  a `policy_not_ready` error can fail before a decision is reported.
- Blocked traffic returns `policy_denied` (SOCKS5 reply `0x02`, HTTP proxy
  `403`). The client never falls back direct for `policy_denied`, and it
  suppresses direct fallback while fresh relay status says enforcement is
  on (the status window is 10 seconds).
- An enforcing relay rejects agents and clients that do not advertise
  `policy-v1` (`agent_update_required`, `client_update_required`, audited as
  `auth.failed`).

#### Rollout and rollback

Upgrade in this order so policy enforcement cannot lock out old peers:

1. Back up `relay.json`, the PKI, `/var/lib/viaduct` and client/node configs.
2. Upgrade the relay with enforcement off. If the old relay had an `admin`
   block and you upgrade directly to ADR 0010 behavior, add
   `"policy": {"file": "<same path as admin.policy_file>", "enforced": false}`
   before restart; otherwise the admin block enables enforcement as soon as
   the new relay starts.
3. Upgrade every client and every agent to a build that advertises
   `policy-v1`. Confirm agents connect and show `policy-v1` support.
4. Create or review `policy.json` (use the admin console or write the file as
   user `viaduct`). Confirm the intended allow rules with the dry-run check or
   a test client.
5. Set `policy.enforced` to `true` (or remove the false override) and restart
   the relay. Confirm the relay dashboard/status shows policy enforced and
   agents synced, then run the smoke tests in section 8.
6. Check `policy.decision` events in the audit log for expected allows and
   denies.

Rollback: set `"enforced": false` and restart the relay. The policy store
stays loaded, but agents stop filtering. Check audit and relay logs before
re-enabling; do not roll back to an old binary that does not understand
policy while clients or agents present `policy-v1`.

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
you. `ping_url` must point to the relay's HTTPS health endpoint; it is
required for certificate renewal and key rotation.

Install with `deploy/systemd/viaduct-agent.service`:

```sh
sudo useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
sudo install -m 0755 viaduct /usr/local/bin/viaduct
sudo install -d -o viaduct -g viaduct -m 0750 /etc/viaduct
sudo install -d -o viaduct -g viaduct -m 0750 /var/lib/viaduct
sudo install -o viaduct -g viaduct -m 0600 agent.json ca.pem agent.pem agent-key.pem /etc/viaduct/
sudo systemctl daemon-reload
sudo systemctl enable --now viaduct-agent
```

The agent unit runs as unprivileged user `viaduct` with no capabilities,
`ProtectSystem=strict`, `StateDirectory=viaduct` and
`ReadWritePaths=/etc/viaduct`. Certificate renewal rewrites `agent.pem` and
`agent-key.pem` atomically in the directory that holds `tls.cert` /
`tls.key`, so that directory must be owned by `viaduct` and writable. Do not
set `/etc/viaduct` read-only for the agent, or renewal fails. The agent needs
outbound network access to the relay and `ping_url` only; it needs no inbound
ports.

Run relay and agent on separate hosts (or at least separate unprivileged
users) because the relay requires `/etc/viaduct` read-only while the agent
requires its certificate directory writable. If `agent.json` stores
certificates under `/var/lib/viaduct` instead, `StateDirectory` already makes
that path writable and `/etc/viaduct` can stay read-only.

## 5. Client

```sh
./viaduct client -config client.json
```

Defaults: SOCKS5 on `127.0.0.1:1080`, HTTP proxy optional, dashboard on
`127.0.0.1:8787`. `connect_policy` is `tunnel_fallback` by default: if the
tunnel path fails, the client dials directly. Set `tunnel` to forbid direct
fallback, or `direct` to disable the tunnel. A `policy_denied` error is final
even with `tunnel_fallback`.

The client does not enforce policy itself. It receives policy status from the
relay, fails closed while fresh status says policy is enforced, and expects
the relay to reject it if it does not support `policy-v1`. Upgrade clients
before enabling enforcement on the relay.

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
`/wizard` and the queue view `/q` are served on the health listener. The
same HTTPS endpoint receives `/node-renew` and `/node-key` from enrolled
nodes, so `ping_url` must reach it.

Because `base_url` is public, put an HTTPS reverse proxy in front of the
loopback health listener. Forward only the routes the wizard and enrolled
nodes need (`/wizard`, `/q`, `/enroll`, `/node-ping`, `/install-diag`,
`/a.sh`, `/w.bat`, `/bin/`, `/node-renew`, `/node-key`) plus optional
`/healthz`; do not expose `/status` publicly.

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
Active clients move to the next node in the queue.

### 7.3 Certificate renewal

Enrolled node certificates default to 30 days. Agents renew when less than
one third of the lifetime remains via `POST /node-renew`, authenticated with
the per-node token, and reload the certificate without a restart. The agent
must be able to write the certificate and key files next to `tls.cert` and
`tls.key`. Audit events: `enroll.cert_renewed`, `enroll.renew_denied`.

### 7.4 Audit and monitoring

- Audit log: hash-chained JSON Lines at `audit_log`. Search for
  `auth.failed`, `auth.rate_limited`, `dashboard.auth_failed`, `node.failover`,
  `node.revoked`, `enroll.*`, `admin.*` and `policy.decision`. Verify a log
  offline with `viaduct audit verify /var/lib/viaduct/audit.jsonl` (or
  `viaduct audit verify -json /var/lib/viaduct/audit.jsonl` for scripts). The
  command names the first modified, missing or reordered line. Rotation starts
  a new self-contained chain, so verify the active file and `.1`.
- `policy.decision` records one event per decision report: actor subjects,
  host, evaluated IP, port, protocol, allow/deny, rule id and reason. DNS
  failures and `policy_not_ready` errors happen before a decision and appear
  elsewhere or not at all.
- Status endpoints: `/healthz` on the relay health listener, local client
  dashboard `/api/status`, client TUN status as configured. Relay and client
  dashboards show policy enforcement state and whether the agent is synced.
- Readiness: `GET /healthz` returns 200 when the relay is running. It is a
  liveness check, not a policy or agent readiness check.

### 7.5 Backup and restore

Back up `relay.json`, the CA files (including the intermediate key), the
policy file (`policy.json`), `tokens.json`, `presence.json` (optional
diagnostics) and `audit.jsonl`. Back up client and node configs and keys
separately. `tokens.json` holds node tokens and key epochs: restore it with
the same `enroll.e2e_key` and client `e2e_key`, or existing nodes cannot
authenticate. Keep backups encrypted and offline; they contain secrets.
Restore `/etc/viaduct` and `/var/lib/viaduct` with the ownership and modes
from sections 3 and 4, then verify the audit chain and run the smoke tests.
A missing `policy.json` is recreated as deny-all, so a restore that omits it
blocks all traffic when enforcement is on.

### 7.6 Upgrade

1. Back up state and secrets (section 7.5).
2. Upgrade the relay. If the old relay had an `admin` block and policy was
   not enforced before ADR 0010, stage `"policy": {"file": "...", "enforced":
   false}` before restart (section 3.2).
3. Upgrade clients and agents to builds that advertise `policy-v1`; agents
   need `ping_url` for renewal and rotation.
4. Enable enforcement when all peers are updated, then check policy status,
   `policy.decision` events and the smoke tests.
5. Existing single-CA certs, legacy agents and plain `key_id`s remain
   compatible while enforcement is off. New per-node key features require
   clients and nodes that understand `key_id`; old relays cannot pair with new
   per-node nodes.

### 7.7 Firewall and exposure checklist

- Public: TCP `7443` (tunnel) from clients and nodes. Restrict by source
  address or firewall rules when possible.
- Loopback only: `health_listen` (`8081`), `dashboard_listen` (`48451`/`8787`)
  and the client SOCKS5/HTTP proxy listeners. Never expose the client
  dashboard or proxy beyond loopback.
- HTTPS reverse proxy only if needed: wizard/ping URL routes from section 6
  to the relay health listener, and the admin listener to a restricted
  admin host. Do not expose `/status` or the whole health listener.
- Outbound from nodes: TCP `7443` to the relay and HTTPS to `ping_url`.
  Targets are resolved and dialed by the node.
- Outbound from the relay: none required except DNS and optional `geo_lookup`
  (leave off).
- Keep `ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, write-only
  state paths and root-owned relay config as shipped in `deploy/systemd/`.

## 8. Validation and troubleshooting

Run the automated checks on a change or before a release:

```sh
gofmt -l .
go vet ./...
go build ./...
go test ./... -count=1
go test -race -count=1 ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Smoke tests after first start, policy rollout or restore:

1. `curl -fsS http://127.0.0.1:8081/healthz` on the relay.
2. Confirm the relay dashboard shows one active node and, with enforcement
   on, that agents are synced to the policy digest.
3. Through the client SOCKS5/HTTP proxy, open an allowed destination and
   confirm success plus a `policy.decision` allow event.
4. Open a denied destination and confirm `policy_denied`, SOCKS5 reply `0x02`
   or HTTP `403`, a deny audit event, and no direct fallback.
5. Check `viaduct audit verify /var/lib/viaduct/audit.jsonl`.
6. For an enrolled node, confirm renewal works by checking `ping_url` reachability
   and the audit log for `enroll.cert_renewed` after the renewal window.

Symptom checklist:

- **Relay rejects auth:** check clock, certificate chain (`tls.ca` must trust
  the relay cert), role tokens and `server_name`.
- **Relay rejects agent/client with `agent_update_required` or
  `client_update_required`:** policy enforcement is on and the peer is older
  than `policy-v1`. Upgrade the peer or set `policy.enforced: false` while
  upgrading. Check audit `auth.failed`.
- **All connections denied after enabling policy:** the policy may be empty
  (missing file is recreated deny-all) or subjects do not match the client
  token mapping. Check `client_subject` / `client_identities`, use the
  admin dry-run check, and inspect `policy.decision` deny reasons.
- **Agent denies with `policy_not_ready`:** the agent has not received and
  validated a policy snapshot yet. Wait for reconnect/push and check relay
  logs for snapshot push errors.
- **Client connects but no session:** check `e2e_key` matches the relay's
  `enroll.e2e_key` master and that the node config is enrolled in this relay.
  Check for a `key_id` mismatch after rotation; see audit `auth.failed`.
- **Node never becomes active:** another node holds the active slot. Use the
  dashboard switch or wait for failover.
- **Relay exits at startup:** check `audit_log` is set when `policy` or
  `admin` is configured, the policy file is valid, `policy.file` matches
  `admin.policy_file`, and `/var/lib/viaduct` is writable.
- **Certificate renewal fails:** verify `/etc/viaduct` is writable by the
  agent user, `ping_url` reaches the relay health listener over HTTPS, and
  the node is not revoked.
- **Key rotation does not apply:** confirm `ping_url` is set on the agent and
  wait up to 5 minutes; check relay logs and the audit log for
  `enroll.key_denied`.
- **Dashboard returns 403/400 on startup:** a non-loopback dashboard needs TLS
  or `dashboard_allow_plain_http: true`.
- **Windows proxy not captured:** the client only sets the per-user proxy;
  apps that ignore system proxy need SOCKS5, HTTP proxy or TUN mode.

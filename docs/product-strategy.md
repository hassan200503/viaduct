# Viaduct Product Strategy

Date: 2026-12-22. This document records a five-round research loop, the
resulting product thesis, and the plan to make Viaduct a genuinely valuable,
widely used, self-hosted security product. Market figures and vendor claims
come from public sources listed at the end; they are directional, not a
guarantee.

## North star

**Viaduct is the self-hosted zero-trust egress platform for people, workloads
and AI agents.** It turns networks and devices you already own into
policy-controlled exit points with verifiable proof. One binary. No VPN
driver needed on clients. No public inbound ports. The relay sees ciphertext
only.

One sentence for a buyer: *"All your outbound connections leave through
infrastructure you control, are allowed by identity and destination policy,
and are recorded in a tamper-evident log - without a cloud vendor seeing your
traffic or metadata."*

## Research loop

### Round 1 - Market and demand

- ZTNA is a large, growing category. Public estimates vary by scope: about
  USD 2.0B in 2025 growing to USD 11.0B by 2033 (24.2% CAGR), and other
  reports put the market at USD 39.6B in 2025 with 18.2% CAGR.
- Demand drivers: VPN replacement, security, simpler infrastructure and user
  experience. A 2025 study found 26% of firms already deployed ZTNA and 37%
  planned to within a year; 78% cite security, 63% simpler management and 51%
  better application performance.
- The biggest gaps are operational: 54% of ZTNA adopters still verify identity
  only at login, and only 35% revoke access immediately when risk changes.
  Practitioners complain about policy sprawl across consoles, firewalls and
  clientless portals, contractor and legacy-client coverage, and "ZTNA
  exception sprawl".
- Self-hosted ZTNA is a real but under-served category. Buyers choose it for
  data sovereignty, compliance, air-gapped networks and third-party risk
  rules. The trade-off is that operations become their job.
- **Refinement 1:** do not build another "VPN but in the cloud". Build the
  self-hosted control point for teams that must keep traffic, metadata and
  policy decisions inside their own boundary, and make operations simple.

### Round 2 - Competitor gaps and the egress wedge

- Tailscale: WireGuard mesh with exit nodes. Policy controls exit use, but
  new tailnets are open by default and resource rules traditionally use IPs.
  Self-hosted control exists via Headscale but without commercial backing.
- Twingate: closed-by-default SaaS ZTNA with outbound connectors and
  resources defined by hostname/IP. Exit Networks are plan-limited, static
  IPs are Enterprise-only, and the control plane is a vendor service.
- Teleport: strong privileged access and audit for infrastructure (SSH, K8s,
  databases), but heavyweight and not an egress path for arbitrary workload
  traffic.
- Pomerium: identity-aware reverse proxy for HTTP apps. Good ingress control,
  not a general egress control for arbitrary TCP/UDP workloads.
- A separate, urgent need is **stable egress** for CI runners, serverless
  functions and AI agents. Partner APIs, banks and databases allowlist source
  IPs; GitHub-hosted runners and many sandboxes use changing shared pools.
  Managed static-IP proxy vendors exist, but self-hosted options are mostly
  single-purpose scripts or Kubernetes-only gateways.
- **Refinement 2:** the sharpest wedge is *policy-controlled egress through
  hardware the customer already owns*: an office server, a cloud VPC host, a
  lab machine or a spare device becomes an exit node with a known IP. Combine
  that with Viaduct's relay that never sees payloads and one-click node
  enrollment.

### Round 3 - AI agents and workload identity

- Regulators and standards now treat agent egress as a first-class control:
  CISA/ACSC guidance on agentic AI, OWASP DevSecOps guidance, and cloud
  vendors (Google, AWS, Microsoft) all recommend default-deny egress,
  identity-bound policy, enforcement outside the agent trust boundary, and
  attribution of every flow.
- The hard lesson from practitioners: a global allowlist at a shared exit
  collapses into one permission set for every workload, so a single
  compromised agent inherits everyone's reach. Policy must bind a specific
  workload identity and its owner to specific destinations.
- Workload identity is converging on OIDC tokens (GitHub Actions, Kubernetes
  service accounts), mTLS certificates and short-lived credentials. Audit
  must attribute traffic to the agent, its owner and the user it acts for.
- Many point tools are appearing (agent egress firewalls, L7 proxies with key
  injection, prompt-injection scanners). They are mostly HTTP/L7 gateways,
  often tied to a sandbox runtime, and several are not self-hosted.
- **Refinement 3:** make policy subjects first-class for humans *and*
  workloads: `user:`, `group:`, `workload:` (CI OIDC claims), `agent:`.
  Enforce at the network boundary with the existing blind-relay design, and
  never inspect or decrypt TLS payloads. Be the privacy-preserving L4 egress
  layer that complements L7 agent firewalls.

### Round 4 - Trust proof and adoption model

- Verifiable audit is becoming the bar for agent and access logs: a SHA-256
  hash chain per entry, an Ed25519 signature over checkpoints, and an
  offline verifier that needs only the log (or a receipt) and a public key.
  A log stored only where an attacker has full write access cannot prove
  completeness by itself; checkpoints must be exported, signed or anchored
  outside that trust domain.
- Open-source security adoption comes from free, well-documented, fast
  installs that solve a painful problem immediately. Self-hosted vendors win
  on sovereignty and trust, then monetize support, HA, compliance evidence
  and convenience. Open-core works when the community edition is the mature
  core, not a crippled demo.
- **Refinement 4:** ship a verifiable audit trail as a product primitive:
  hash-chained JSONL, `viaduct audit verify`, signed checkpoints and
  per-decision receipts. Keep the free core complete; make money later from
  support, certified builds, policy packs and managed operation, not from
  hiding security basics.

### Round 5 - Final idea validation and competition

- The AI-agent egress niche is getting crowded fast: agent egress firewalls,
  L7 gateways, key-injecting proxies, NetBird Agent Network, Google Agent
  Gateway, Microsoft Foundry egress controls, Neuwerk, OpenWAF Egress and
  managed static-IP gateways such as Proofbound and QuotaGuard.
- **Testable hypothesis (2026-12-26):** Developers running apps on serverless,
  PaaS, or hosted CI who call IP-allowlisted APIs (such as payment providers
  and banks) may prefer a single self-hosted binary that combines a fixed
  outbound IP, per-app destination allowlisting, and hash-chained audit logs
  over managed static-IP proxies or hand-configured Squid. This claim is
  **unproven** until Gate G1 passes (see `docs/validation.md`). Earlier
  wording claiming "none combines all of..." was too broad to prove and has
  been replaced with this testable hypothesis.
- One naming risk: an unrelated GraphQL project called Viaduct by Airbnb
  exists on GitHub. Search terms and branding need a clear qualifier
  ("Viaduct access/egress") or a future rename; this is an owner decision.
- **Final refinement:** Viaduct is not "another mesh VPN", "another prompt
  firewall" or "another web reverse proxy". It is the **self-hosted
  zero-trust egress platform** for people, workloads and AI agents. It owns
  the exit, the identity-aware policy decision, and the verifiable proof;
  it integrates with identity providers and L7 security tools instead of
  competing with them.

## Who it is for

1. **Platform and DevOps teams (10-200 engineers)** that need stable egress
   for CI, deployments and vendor allowlists, and want it on infrastructure
   they control.
2. **AI platform teams** that need default-deny, identity-bound egress for
   agents with audit evidence, without giving a vendor their payloads.
3. **Security and compliance leads at small/mid organizations** under
   sovereignty or third-party risk rules who want self-hosted access and
   egress without a full-time ZTNA administrator.
4. **Labs, research groups and MSPs** that connect contractors and spare
   devices without opening inbound ports.

## Product pillars

1. **Own the exit.** Any authorized host can be a node. Clients use SOCKS5,
   HTTP proxy or Windows TUN. Nodes dial out only. The relay is blind.
2. **Deny by default.** Subjects (user, group, OIDC workload, agent) map to
   hosts, wildcard domains, CIDRs, ports and protocols. Explicit deny wins.
   Every decision is audited.
3. **Prove it.** Hash-chained audit log with offline verification, signed
   checkpoints and portable receipts for decisions. Operators can prove a
   block or allow to an auditor without sharing their database or payloads.
4. **Make it effortless.** One binary. One link to enroll a node. Ten
   minutes from download to first policy-controlled connection. Free and
   complete core.

## What not to build

- A full mesh VPN (compete with Tailscale/NetBird) or a generic WireGuard
  wrapper.
- TLS interception, DLP, prompt-injection filtering or model firewalls.
  Those break the blind-relay promise and are already crowded.
- A cloud SaaS control plane as the default. A hosted option may come later
  for convenience, never as the only way to run the product.

## Capability roadmap

- **Phase 2 (in progress):** policy engine (done), hash-chained audit and
  offline verify (done), OIDC login, RBAC, admin API and console (done; every
  admin action audited), durable hashed sessions, one-time local break-glass,
  per-IP admin failure limits and audit read/verify API (done, ADR 0011),
  data-plane egress policy enforcement with authenticated bearer-token
  subjects, relay-pushed snapshots and audited decisions (done, ADR 0010).
  Remaining: per-user/per-device data-plane credentials and node/enrollment/
  role admin APIs.
- **Phase 3:** workload identity tokens (CI OIDC/mTLS), per-user or
  per-device data-plane credentials, subject-to-destination receipts, signed
  checkpoints, static egress verification from the client, and multi-relay
  resilience.
- **Phase 4:** simple installers, guided onboarding, policy simulation
  ("would this be allowed?"), one-command self-host setup, OpenTelemetry and
  SIEM export.
- **Phase 5:** published scale and soak numbers, external pentest, SBOM,
  signed releases, deployment templates for common clouds.
- **Phase 6 (only if commercial):** paid support and certified builds,
  HA/enterprise features, policy packs, managed hosting. Keep the core open.

## Success measures

- Time from download to first allowed connection: under 10 minutes.
- 100% of policy decisions audited and chain-verifiable.
- Revocation effective in under 1 minute; key rotation with zero downtime.
- Works on 3 operating systems with one binary; no inbound port required.
- Public, reproducible benchmarks for throughput, 1,000 nodes, and failover.
- Every security claim backed by a test or an external audit.

## Key risks

- **Crowded agent-egress market.** Mitigate by owning the self-hosted L4
  layer and verifiable audit, and by integrating with L7 agent gateways.
- **Operations burden for self-hosters.** Mitigate with excellent docs,
  single-binary install, health checks, backups and upgrade guides.
- **Trust depends on identity.** OIDC/RBAC and admin security must be
  finished before any enterprise claim.
- **Naming.** Resolve before wide promotion.
- **Audit completeness.** Hash chains prove history integrity after
  verification; checkpoints must be exported or anchored to also detect
  truncation. Ship signed checkpoints in Phase 3.

## Sources

- ZTNA market: [Grand View Research](https://www.grandviewresearch.com/industry-analysis/zero-trust-network-access-market-report),
  [Mordor Intelligence](https://www.mordorintelligence.com/industry-reports/zero-trust-network-access-market).
- Identity checks stop at login: [Versa 2026 ZTNA survey](https://versa-networks.com/news/2026/zero-trust-stops-at-login-for-more-than-half-of-ztna-adopters-versa-survey-finds).
- VPN replacement drivers: [Netskope 2025 VPNs Under Siege](https://www.netskope.com/wp-content/uploads/2025/04/2025-Netskope-VPNs-Under-Siege-Report-by-CSI.pdf).
- Practitioner pain: [Universal ZTNA and contractors](https://www.reddit.com/r/sysadmin/comments/1vy23ly/universal_ztna_sounded_simple_until_it_had_to/),
  [SSLVPN/ZTNA small company](https://www.reddit.com/r/sonicwall/comments/1mwmjxs).
- Self-hosted category and sovereignty: [OpenVPN self-hosted ZTNA](https://blog.openvpn.net/self-hosted-ztna-category),
  [Buy, build or self-host ZTNA](https://blog.openvpn.net/buy-build-or-self-host-ztna-vendor-europe).
- Competitor docs: [Tailscale exit nodes](https://tailscale.com/docs/features/exit-nodes/configure),
  [Twingate vs Tailscale](https://www.twingate.com/compare/tailscale),
  [Twingate Exit Networks](https://www.twingate.com/docs/exit-networks),
  [Twingate static IP is Enterprise-only](https://help.twingate.com/articles/1198271128-allowlist-for-outbound-connections-to-twingate-infrastructure),
  [Teleport networking](https://goteleport.com/docs/reference/deployment/networking),
  [Pomerium ingress and egress](https://www.pomerium.com/learn/ingress-and-egress).
- Static egress demand: [GetAStatic](https://getastatic.com/static-ip-proxy),
  [ITCC stable egress for CI](https://itccai.com/posts/stable-ip-for-ci-and-staging-allowlist),
  [Proofbound](https://www.proofbound.io/),
  [Mastra static outbound IPs](https://mastra.ai/blog/introducing-static-outbound-ips).
- Agent egress security: [ACSC agentic AI guidance (PDF)](https://www.cyber.gov.au/sites/default/files/2026-11/Careful%20adoption%20of%20agentic%20AI%20services.pdf),
  [CSA zero trust microsegmentation](https://cloudsecurityalliance.org/blog/2026/10/06/securing-agentic-ai-with-zero-trust-microsegmentation),
  [OWASP AI agent and MCP security](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security),
  [Google Agent Gateway](https://cloud.google.com/blog/products/networking/govern-ai-agents-for-gke-with-agent-gateway),
  [AWS EKS agent networking](https://docs.aws.amazon.com/eks/latest/userguide/agents-networking.html),
  [Microsoft Foundry egress controls](https://devblogs.microsoft.com/foundry/egress-controls-hosted-agent),
  [Identity-aware egress for agents](https://leader.nextsteps.idaho.gov/news/the-egress-security-your-environment-needs-for-safe-agent-conduct).
- Agent-egress tools: [NetBird Agent Network](https://docs.netbird.io/agent-network),
  [Neuwerk](https://www.neuwerk.io/),
  [OpenWAF Egress](https://github.com/openwaf-dev/egress),
  [agent-egress](https://github.com/bugyal/agent-egress),
  [Warden](https://github.com/ethosagent/warden),
  [Open source AI firewall comparison](https://pipelab.org/learn/open-source-ai-firewall).
- Verifiable audit: [Microsoft AI agents: signed receipts](https://microsoft.github.io/ai-agents-for-beginners/18-securing-ai-agents),
  [Audit checkpoints and receipts](https://docs.theauth.dev/audit-checkpoints),
  [Docket receipt spec](https://github.com/docket-dev-org/docket/blob/main/spec/docket-receipt-1.md),
  [GoLogX tamper-evident Go logs](https://github.com/AyoubTadlaoui/GoLogX).
- Open-source adoption: [Defguard investment note](https://hard2beat.vc/insights-resources/why-we-invested-in-defguard),
  [Prusa adoption story](https://defguard.net/stories/prusa-vpn-scaling-with-defguard),
  [Pangolin evaluation](https://www.gavinj.net/post/pangolin-zero-trust-production-evaluation),
  [Open-source vs managed ZTNA](https://www.quickztna.com/blog/open-source-vs-managed-ztna),
  [Firezone lessons](https://dryga.com/projects/firezone).

# Research Log

Chronological log of market, competitor, API, and technical claims used to
steer Viaduct. Every entry records its date, claim, source URL, source type
(`primary`, `independent`, `vendor`, or `self-reported`), and confidence.

| Date | Claim | Source | Type | Confidence |
| --- | --- | --- | --- | --- |
| 2026-12-26 | Vercel Static IPs costs $100/month per project plus data transfer on Pro plan, using shared IP addresses. | https://vercel.com/docs/networking/static-ips | primary (vendor docs) | High (re-check before publishing) |
| 2026-12-26 | QuotaGuard Static tiers start at $19/mo (20k req, 10 GB), $49 (100k, 50 GB), $89 (250k, 200 GB), $219 (1M, 1 TB). | https://www.quotaguard.com/products/pricing | primary (vendor pricing) | High (re-check before publishing) |
| 2026-12-26 | Render dedicated IPs cost $100/month plus $25 workspace; Railway includes static outbound IPs on Pro ($20 min usage). | https://gregale.dev/articles/static-outbound-ip-cost-vercel-railway-render | vendor (competing host) | Medium (confirm on Render/Railway docs) |
| 2026-12-26 | Supabase Edge Functions have no static egress IP; Supabase suggests routing through a user-operated proxy. | https://github.com/orgs/supabase/discussions/42490 | primary (official discussion) | High |
| 2026-12-26 | Small IPv4 VPS listed around EUR 5.49/month (excluding operator maintenance time). | https://cloudtally.eu/hetzner-cloud-prices | independent (tracker) | Medium (re-check before publishing) |
| 2026-12-26 | Flutterwave mandates static server IP whitelisting for balance-impacting API calls including transfers, virtual cards, and bill payments (configured in Settings -> Whitelisted IP addresses). | https://developer.flutterwave.com/ (via web search 2026-12-26) | primary (vendor docs) | High |
| 2026-12-26 | Safaricom Daraja production API documentation publishes inbound callback IP blocks (`196.201.214.0/24`, `196.201.213.0/24`, `196.13.107.0/24`); multiple Kenyan developer guides also report outbound server IP whitelisting is required on production apps (Error 1004). | https://developer.safaricom.co.ke/ ; https://dev.to/msnmongare/how-to-go-live-with-m-pesa-daraja-api-production-environment-4h96 | primary + independent | Medium-High (verify directly inside a live Daraja portal app during Phase 1) |
| 2026-12-26 | Airbnb publishes an unrelated open-source GraphQL project named Viaduct (past 1.0), dominating search results. | https://airbnb.tech/?p=800 | primary | High |
| 2026-12-26 | `iron-proxy` (Apache-2.0, ~830 stars) and `pipelock` (~990 stars) already occupy AI agent egress control with default-deny and receipts/injection. | https://github.com/paradigmxyz/iron-proxy ; https://github.com/pipelab-org/pipelock | primary (GitHub repos) | High |
| 2026-12-26 | A VM study measured a QUIC tunnel at ~4.6x plain TCP sender throughput at 20% loss, with plain TCP slightly ahead at low loss. Not Viaduct-specific; measure Viaduct TCP under loss first. | https://arxiv.org/html/2504.10054v2 | independent (preprint) | Medium (requires Viaduct-specific measurement) |
| 2026-12-26 | Study of 46,138 Show HN posts (Oct 2025–Sep 2026): median score 2, 8.2% reached 10, 1.7% reached 100. | https://codetrendy.com/blog/show-hn-data-study | independent | Medium |
| 2026-12-26 | Viaduct baseline (commit `862527e`, Windows `go1.27.5`, pipelined FIFO delay proxy): 1-stream throughput is 85.46 Mbps (40 ms), 36.24 (100 ms), 18.18 (200 ms), 12.23 (300 ms), 9.19 (400 ms). Fixed 16x32 KiB window confirmed as bottleneck. | `docs/baseline.md` | primary (measured) | High |
| 2026-12-26 | Viaduct baseline run caught default `tunnel_fallback` silently switching to `pc_direct` at 200 ms+ RTT (`reason="tunnel is not ready"`), masking exit-IP breaks. | `docs/baseline.md` | primary (measured) | High |

## Candidate features scored (RICE — initial estimates, guesses marked)

Formula: `(Reach × Impact × Confidence) / Effort` (Reach = users/quarter,
guess; Impact = 0.25–3.0; Confidence = 0.5–1.0; Effort = person-weeks).

| Candidate | Reach (guess) | Impact | Confidence | Effort (pw) | RICE | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Byte-based auto-tuned flow control | 200 | 2.0 | 0.9 | 1.5 | 240 | Required regardless of G1; removes 512 KiB/RTT ceiling |
| Signed releases + install script | 300 | 3.0 | 0.9 | 1.0 | 810 | Adoption blocker (P6); no Go toolchain needed |
| Built-in sensitive-destination deny | 200 | 2.0 | 0.9 | 0.5 | 720 | Security baseline (P7); prevents SSRF/IMDS |
| Authenticated HTTPS CONNECT gateway (`viaduct up`) | 150 | 3.0 | 0.6 | 4.0 | 68 | **Gated on G1** and maintainer approval |
| Second exit failover + allowlist pack | 80 | 2.0 | 0.5 | 2.0 | 40 | Post-v1 candidate |
| Signed Ed25519 audit checkpoints | 60 | 2.0 | 0.6 | 2.0 | 36 | Post-v1 trust candidate |

### Top 3 right now (Phase 2, independent of G1)

1. Signed releases + checksums + SBOM + install script (unblocks installation).
2. Built-in sensitive-destination deny (safe default before exposing any egress).
3. Byte-based auto-tuned flow control (fixes 8x throughput shortfall at 300 ms RTT).

Dropped/deferred to make room: mesh VPN, TLS interception, DLP/prompt filtering,
hosted SaaS control plane, billing, mobile apps, and QUIC migration (until TCP
loss benchmarks show a need).

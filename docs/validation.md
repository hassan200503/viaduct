# Phase 1 — Demand Validation Kit

Status: **Ready for maintainer outreach** (no one has been contacted yet).
Written: 2026-12-26.

## Goal

Test the first wedge hypothesis before building the remote HTTPS `CONNECT`
gateway:

> **Give your app a fixed address you own, allow only the destinations it needs,
> and prove every call.**

## Gate G1 (decision rule)

- Talk to **20 developers** who deploy to serverless, PaaS, or hosted CI and
  call IP-allowlisted APIs (Kenyan payment/fintech developers first, then
  international).
- **Pass criteria:** at least **12 of 20** hit this problem in the last
  6 months **AND** at least **8 of 20** agree to try a build.
- **Uncertainty note:** 12/20 = 60%, 95% Wilson confidence interval is roughly
  **39% to 78%**. This small sample indicates direction, not market size.
- **If G1 fails:** do not build the gateway anyway. Interview to find a sharper
  pain and test the next hypothesis the same way.

## Internal check first

- Does the maintainer's own rental-payment product hit outbound IP allowlisting
  (e.g., M-Pesa Daraja, bank APIs, Flutterwave)?
  - Status: _pending maintainer answer_.
  - If yes, make it the first real dogfood user before chasing strangers.

## Pre-checked API claims

- **Flutterwave:** **Confirmed** in primary Flutterwave documentation.
  Static IP whitelisting is required for balance-impacting calls including
  transfers, virtual cards, and bill payments (Dashboard -> Settings ->
  Whitelisted IP addresses).
- **Safaricom Daraja (M-Pesa):** **Partially confirmed.** Safaricom's portal
  documents inbound callback IP blocks (`196.201.214.0/24`,
  `196.201.213.0/24`, `196.13.107.0/24`). Multiple independent Kenyan
  developer guides also report mandatory outbound server IP whitelisting on
  production apps (Error 1004). **Action:** verify directly inside a live
  Daraja production app or with 2–3 developers who went live in 2026.

## Neutral interview script (15 minutes — do NOT pitch first)

1. **Context:** "What stack and hosting platform do you currently deploy your
   backend or payment integrations to?"
2. **Last occurrence:** "Think of the last time an external API, bank,
   payment provider, or database blocked you because of your server's IP
   address. When was that, and what happened?"
3. **Current workaround:** "How did you solve it? Did you use a managed proxy,
   a NAT gateway, a VPS, platform static IPs, or switch hosts?"
4. **Cost & pain:** "What does that workaround cost you today in money, setup
   time, or outages when an IP changes?"
5. **Security & proof:** "Has a partner, auditor, or teammate ever asked
   which outbound calls your app made or which destinations it can reach?
   What did you send them?"
6. **Switching bar:** "If you kept your own $5/mo VPS, what would make you
   trust a small self-hosted proxy binary over Squid, Tinyproxy, or a managed
   service like QuotaGuard?"
7. **Close (only after steps 1–6):** "I'm building an open-source single
   binary for this. Would you be willing to try an early build on a test app
   and tell me where setup breaks? (No cost, no commitment.)"

## Competitor friction audit checklist

Run a timed clean-start test of each alternative before publishing any
comparison:

| Option | Time to first allowed call | Steps / pain points | Published price (re-check) | Notes |
| --- | --- | --- | --- | --- |
| Vercel Static IPs | _TBD_ | _TBD_ | $100/mo per project + transfer (Pro) | Shared IPs |
| QuotaGuard Static | _TBD_ | _TBD_ | $19–$219/mo | Managed |
| Render Dedicated IPs | _TBD_ | _TBD_ | $100/mo + $25 workspace | Shared free |
| Self-hosted Squid / Tinyproxy on VPS | _TBD_ | _TBD_ | ~EUR 5.49/mo VPS + operator time | No per-app allowlist/audit chain |
| Tailscale exit node | _TBD_ | _TBD_ | Personal free (up to 6 users, non-commercial) | Requires client daemon on app host |

## Anonymised interview log (20 slots)

| # | Segment (KE fintech / Intl) | Hosting | API needing allowlist | Hit in last 6 mo? | Current workaround & cost | Agreed to try build? | Key quote / surprise |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | | | | | | | |
| 2 | | | | | | | |
| 3 | | | | | | | |
| 4 | | | | | | | |
| 5 | | | | | | | |
| 6 | | | | | | | |
| 7 | | | | | | | |
| 8 | | | | | | | |
| 9 | | | | | | | |
| 10 | | | | | | | |
| 11 | | | | | | | |
| 12 | | | | | | | |
| 13 | | | | | | | |
| 14 | | | | | | | |
| 15 | | | | | | | |
| 16 | | | | | | | |
| 17 | | | | | | | |
| 18 | | | | | | | |
| 19 | | | | | | | |
| 20 | | | | | | | |

## Totals & recommendation

- Hit problem in last 6 months: `0 / 20` (pending interviews)
- Agreed to try a build: `0 / 20` (pending interviews)
- Recommendation: **Pending G1 evidence.** Do not start Phase 3 until G1
  passes and the maintainer approves.

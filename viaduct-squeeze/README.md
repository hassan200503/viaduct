# viaduct-squeeze

Server-side HTML weight reduction for metered links — the D15 multiplier.
When the home link is a trickle (paid-out hotspot, congested campus uplink),
every byte saved upstream is a byte that never crosses the meter. The engine
strips `<script>`, `<iframe>` and speculative `<link rel=preload/prefetch>`
elements, keeps stylesheets/text/UTF-8 intact, and blocks ~24 known ad and
tracker hosts. It never rewrites document structure and fails open: any parse
or ABI error returns the raw input unchanged.

Two runtimes, one engine:

- **Cloudflare Worker (WASM)** — the zero-cost path. `worker/` holds the
  proxy; deploy with `scripts\deploy-worker.ps1` (free tier: 100k requests/day,
  no card). See `worker/README.md`.
- **Native Rust library** — for a future local proxy beside a Viaduct agent.

## Verification record (2026-12-11)

| Check | Command | Result |
| --- | --- | --- |
| Engine unit tests (native) | `cargo test` | 5/5 PASS |
| WASM artifact builds | `cargo build --target wasm32-unknown-unknown --release` | 41 KB `.wasm` |
| WASM ABI executed (real bytes, Node) | `node tests\wasm-abi.mjs` | 14/14 PASS |
| Worker helper units (Node) | `node worker\test-worker.mjs` | 13/13 PASS |
| Full worker HTTP round-trip | `wrangler dev` (workerd, localhost) | PASS |
| Real page, upstream live | tmu.ac.ke through the worker | 97,447→85,421 B, 12% saved, 0 scripts, 1.8 s |
| Blocklist through the worker | pagead2.googlesyndication.com | HTTP 403 |

The ABI test in `tests/wasm-abi.mjs` executes the exact `.wasm` bytes a
Worker would load: scripts/iframes dropped, stylesheets kept, UTF-8
multibyte preserved, invalid UTF-8 returns the fail-open `(0,0)` signal,
blocklist hits and false-positive avoidance both correct, empty-input
sentinel handled.

## Layout

```text
src/lib.rs            engine: squeeze(), is_blocked(), wasm32 C ABI (vs_*)
tests/wasm-abi.mjs    real-WASM ABI execution test (Node)
worker/               Cloudflare Worker proxy (see worker/README.md)
```

## Honest limits

- Stripping scripts degrades JS-dependent sites; that is the compression
  trade, applied only when the user chooses the proxy.
- The blocklist is a fixed snapshot; add hosts in `src/lib.rs` (`is_blocked`).
- The Worker is a page proxy, not a VPN: forms POST fine, but large uploads
  and non-HTTP traffic do not pass through.

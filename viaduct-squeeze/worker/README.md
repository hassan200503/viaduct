# viaduct-squeeze Worker

Server-side HTML weight reduction for metered links: a Cloudflare Worker that
fetches a page, strips `<script>`, `<iframe>` and speculative `<link>`
elements and blocks ad/tracker hosts using the Rust `squeeze` engine compiled
to WASM, then returns a lighter document with `<base href>` injected so
relative subresources still resolve against the origin site.

Typical savings: scripts are commonly 30-60% of a modern page's bytes; the
blocklist removes most of the rest. The engine fails open — any parse or ABI
error returns the raw upstream body.

## Layout

```text
worker/
  wrangler.toml        wrangler config (CompiledWasm rule)
  src/worker.js        the proxy (pure helpers exported for unit tests)
  wasm/                viaduct_squeeze.wasm — copied here by the deploy script
  test-worker.mjs      node unit tests for the pure helpers
../../scripts/deploy-worker.ps1   build wasm + copy + npx wrangler deploy
```

## Local verification (no account needed)

```powershell
# engine unit tests (native)
cargo test

# real WASM ABI execution through Node
node tests\wasm-abi.mjs

# worker helper unit tests
node worker\test-worker.mjs

# full HTTP worker on localhost (workerd, no Cloudflare login required)
powershell -File ..\..\scripts\deploy-worker.ps1 -Dev
# then: curl "http://127.0.0.1:8787/?u=https%3A%2F%2Fexample.com"
```

## Deploy to the free tier (100 000 requests/day, no card)

```powershell
powershell -File ..\..\scripts\deploy-worker.ps1
# first time: npx wrangler login (browser OAuth, free account)
```

Client use from home on a metered link: prefix any URL with the worker:

```text
https://viaduct-squeeze.<account>.workers.dev/?u=https%3A%2F%2Fstudent.tmu.ac.ke%2Fportal
```

## Honest limits

- The proxy changes HTML, so sites that checksum their own markup (rare) or
  require JS for core content will degrade; that is the compression trade.
- POST bodies are forwarded (portal logins work), but multi-part uploads
  larger than the request limit do not pass through a Worker.
- Cloudflare Workers free tier caps request size/response size at 100 MB and
  CPU at 10 ms — generous for HTML squeezing, but not a general VPN.

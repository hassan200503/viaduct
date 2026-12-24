// viaduct-squeeze Cloudflare Worker — server-side HTML weight reduction for
// metered links. Fetches a target URL, strips <script>/<iframe>/speculative
// <link> elements and ad/tracker hosts using the Rust squeeze engine compiled
// to WASM (viaduct_squeeze.wasm, C ABI, no third-party crates), injects
// <base href> so relative subresources resolve against the origin, and
// returns the lighter document. Everything fails open: any error returns the
// raw upstream body.
//
// Usage:  GET|POST  /?u=https%3A%2F%2Fexample.edu%2Flibrary
// Deploy: see README.md (cargo build wasm -> copy -> npx wrangler deploy)

import squeezeWasm from '../wasm/viaduct_squeeze.wasm';
import { parseTarget, squeezable, injectBase } from './lib.js';

// --- WASM engine (module-scope singleton; Workers reuse isolates) -----------
const instance = new WebAssembly.Instance(squeezeWasm);
const e = instance.exports;

function writeBuf(str) {
  const bytes = new TextEncoder().encode(str);
  const ptr = e.vs_alloc(bytes.length);
  if (!ptr) throw new Error('vs_alloc failed');
  new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}

/// Returns squeezed HTML, or null when the engine signals fail-open.
function engineSqueeze(text) {
  const [p, n] = writeBuf(text);
  let packed;
  try {
    packed = e.vs_squeeze(p, n); // i32 args; i64 return -> BigInt
  } finally {
    e.vs_dealloc(p, n);
  }
  const rptr = Number(packed >> 32n);
  const rlen = Number(packed & 0xffffffffn);
  if (rptr === 0 && rlen === 0) return null;
  try {
    return new TextDecoder().decode(
      new Uint8Array(e.memory.buffer, rptr, rlen),
    );
  } finally {
    e.vs_dealloc(rptr, rlen);
  }
}

function engineBlocked(url) {
  const [p, n] = writeBuf(url);
  try {
    return e.vs_is_blocked(p, n) === 1;
  } finally {
    e.vs_dealloc(p, n);
  }
}

// --- Pure helpers live in src/lib.js (unit-testable without a runtime) ------

/// Cap for buffering HTML in memory; larger documents pass through raw.
const MAX_BUFFER = 4 * 1024 * 1024;

// --- Worker entrypoint -------------------------------------------------------

export default {
  async fetch(request) {
    const target = parseTarget(request.url);
    if (!target) {
      return new Response(
        'viaduct-squeeze proxy\n\nGET /?u=https%3A%2F%2Fexample.edu%2Flibrary\n',
        { status: 400, headers: { 'content-type': 'text/plain; charset=utf-8' } },
      );
    }

    if (engineBlocked(target.href)) {
      return new Response('blocked by viaduct-squeeze (ad/tracker host)', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }

    // Forward method/body; rewrite Referer so same-origin checks pass.
    const fwdHeaders = new Headers(request.headers);
    fwdHeaders.set('Referer', target.origin + '/');
    fwdHeaders.delete('Host');
    let upstream;
    try {
      upstream = await fetch(target.href, {
        method: request.method,
        headers: fwdHeaders,
        body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
        redirect: 'follow',
      });
    } catch (err) {
      return new Response(`upstream fetch failed: ${err}`, {
        status: 502,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }

    const contentType = upstream.headers.get('content-type') || '';
    if (!squeezable(contentType) || !upstream.body) {
      const passthrough = new Response(upstream.body, upstream);
      passthrough.headers.set('X-Viaduct-Squeeze', 'passthrough');
      return passthrough;
    }

    // Buffer (capped), squeeze, inject base, respond. Any failure -> raw.
    const raw = new Uint8Array(await upstream.arrayBuffer());
    if (raw.byteLength > MAX_BUFFER) {
      const rawResp = new Response(raw, upstream);
      rawResp.headers.set('X-Viaduct-Squeeze', 'too-large-passthrough');
      return rawResp;
    }
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: false }).decode(raw);
    } catch {
      const rawResp = new Response(raw, upstream);
      rawResp.headers.set('X-Viaduct-Squeeze', 'decode-fail-passthrough');
      return rawResp;
    }

    let out = text;
    let squeezed = false;
    try {
      const s = engineSqueeze(text);
      if (s !== null) {
        out = s;
        squeezed = true;
      }
    } catch {
      /* fail open: serve unsqueezed */
    }
    try {
      out = injectBase(out, target);
    } catch {
      /* cosmetic only */
    }

    const outBytes = new TextEncoder().encode(out);
    const headers = new Headers(upstream);
    headers.delete('content-length'); // body length changed
    headers.set(
      'X-Viaduct-Squeeze',
      `from=${raw.byteLength} to=${outBytes.byteLength} ` +
        `pct=${raw.byteLength ? Math.round(100 * (raw.byteLength - outBytes.byteLength) / raw.byteLength) : 0}` +
        `${squeezed ? '' : ' engine=fail-open'}`,
    );
    return new Response(outBytes, { status: upstream.status, headers });
  },
};

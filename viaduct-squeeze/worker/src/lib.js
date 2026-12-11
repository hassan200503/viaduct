// Pure, dependency-free helpers for the viaduct-squeeze worker. Kept separate
// from src/worker.js so they can be unit-tested in plain Node (the worker file
// itself imports a CompiledWasm module, which only wrangler/workerd provides).

/// Extract and validate the target URL from a proxy request URL. Returns null
/// when the request is not a proxy request or the target is unsafe.
export function parseTarget(requestUrl) {
  const u = new URL(requestUrl).searchParams.get('u');
  if (!u) return null;
  let target;
  try {
    target = new URL(u);
  } catch {
    return null;
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return null;
  return target;
}

/// True when the response body should be squeezed (HTML documents only).
export function squeezable(contentType) {
  return (contentType || '').toLowerCase().split(';')[0].trim() === 'text/html';
}

/// Inject <base href> so relative subresources (CSS, images) resolve against
/// the origin site instead of the worker. Idempotent: skips if a <base>
/// already exists in the first 4 KiB.
export function injectBase(html, targetUrl) {
  const head = html.slice(0, 4096).toLowerCase();
  if (head.includes('<base')) return html;
  const tag = `<base href="${targetUrl.origin}${targetUrl.pathname.replace(/[^/]*$/, '')}">`;
  const m = html.slice(0, 4096).match(/<head[^>]*>/i);
  if (m) {
    const at = m.index + m[0].length;
    return html.slice(0, at) + tag + html.slice(at);
  }
  return tag + html; // headless fragment: prepend
}

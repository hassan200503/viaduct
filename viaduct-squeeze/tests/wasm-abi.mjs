// Executes the real viaduct_squeeze.wasm through its C ABI — the exact code
// path a Cloudflare Worker will use. Run: node tests/wasm-abi.mjs
import { readFileSync } from 'node:fs';

const wasmPath = new URL(
  '../target/wasm32-unknown-unknown/release/viaduct_squeeze.wasm',
  import.meta.url,
);
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), {});
const e = instance.exports;

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${cond ? '' : '  ' + detail}`);
  if (!cond) failures++;
}

// --- ABI helpers (the Worker will do exactly this) -------------------------
function writeBuf(str) {
  const bytes = Buffer.from(str, 'utf8');
  const ptr = Number(e.vs_alloc(bytes.length));
  if (!ptr) throw new Error('vs_alloc returned null');
  new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
function squeezeViaAbi(text) {
  const [p, n] = writeBuf(text);
  const packed = e.vs_squeeze(p, n); // i64 -> BigInt
  const rptr = Number(packed >> 32n);
  const rlen = Number(packed & 0xffffffffn);
  e.vs_dealloc(p, n);
  if (rptr === 0 && rlen === 0) {
    e.vs_dealloc(0n, 0n);
    return null; // fail-open signal: invalid UTF-8
  }
  const out = Buffer.from(e.memory.buffer, rptr, rlen).toString('utf8');
  e.vs_dealloc(rptr, rlen);
  return out;
}
function isBlockedViaAbi(url) {
  const [p, n] = writeBuf(url);
  const r = e.vs_is_blocked(p, n);
  e.vs_dealloc(p, n);
  return r === 1;
}

// --- 1. scripts and iframes stripped, text kept -----------------------------
const page = '<html><head><script src="/x.js"></script></head>' +
  '<body><p>Homa Bay campus</p>' +
  '<iframe src="https://ads.example"></iframe></body></html>';
const squeezed = squeezeViaAbi(page);
check('script element dropped', squeezed !== null && !squeezed.includes('alert') && !squeezed.includes('<script'));
check('iframe element dropped', squeezed !== null && !squeezed.includes('<iframe'));
check('body text preserved', squeezed !== null && squeezed.includes('Homa Bay campus'));
const saved = page.length - (squeezed?.length ?? 0);
console.log(`      input ${page.length} B -> squeezed ${squeezed?.length} B (saved ${saved} B, ${page.length ? Math.round(100 * saved / page.length) : 0}%)`);

// --- 2. stylesheet link kept, speculative link dropped -----------------------
const withLinks = '<head><link rel="stylesheet" href="s.css">' +
  '<link rel="preload" href="f.wasm" as="fetch"></head>';
const sq2 = squeezeViaAbi(withLinks);
check('stylesheet link kept', sq2?.includes('s.css') === true);
check('preload link dropped', sq2 !== null && !sq2.includes('f.wasm'));

// --- 3. UTF-8 multibyte survives the round trip ------------------------------
const uni = '<p>Homa Bay — 2 km ✓ 中文</p>';
check('UTF-8 multibyte survives', squeezeViaAbi(uni)?.includes('Homa Bay — 2 km ✓ 中文') === true);

// --- 4. invalid UTF-8 fails open with the (0,0) signal -----------------------
{
  const ptr = Number(e.vs_alloc(4));
  new Uint8Array(e.memory.buffer, ptr, 4).set([0xff, 0xfe, 0x00, 0x41]);
  const packed = e.vs_squeeze(ptr, 4);
  e.vs_dealloc(ptr, 4);
  check('invalid UTF-8 -> (0,0) fail-open signal', packed === 0n, `got ${packed}`);
}

// --- 5. blocklist through the ABI --------------------------------------------
check('ads host blocked', isBlockedViaAbi('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js'));
check('analytics host blocked', isBlockedViaAbi('https://www.google-analytics.com/analytics.js'));
check('university site allowed', !isBlockedViaAbi('https://tmu.ac.ke/library'));
check('query-param false positive avoided', !isBlockedViaAbi('https://example.com/page?not_an_ad=1'));

// --- 6. empty input ----------------------------------------------------------
{
  const ptr = Number(e.vs_alloc(0));
  check('empty alloc sentinel non-null', ptr >= 1);
  const packed = e.vs_squeeze(ptr, 0);
  check('empty squeeze returns empty output', (Number(packed >> 32n) >= 1) && Number(packed & 0xffffffffn) === 0, `packed=${packed}`);
  e.vs_dealloc(ptr, 0);
  const rptr = Number(packed >> 32n);
  e.vs_dealloc(rptr, 0);
}

console.log(failures === 0 ? '\nALL WASM ABI CHECKS PASS' : `\n${failures} CHECK(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);

// Unit tests for worker.js pure helpers (no Worker runtime needed).
// Run: node worker/test-worker.mjs   (from viaduct-squeeze/)
import { parseTarget, squeezable, injectBase } from './src/lib.js';

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${cond ? '' : '  ' + detail}`);
  if (!cond) failures++;
}

// parseTarget
check('parses encoded target',
  parseTarget('https://w.workers.dev/?u=' + encodeURIComponent('https://example.edu/library'))?.href === 'https://example.edu/library');
check('rejects missing u', parseTarget('https://w.workers.dev/') === null);
check('rejects garbage u', parseTarget('https://w.workers.dev/?u=%00zz') === null);
check('rejects javascript scheme', parseTarget('https://w.workers.dev/?u=javascript:alert(1)') === null);
check('rejects file scheme', parseTarget('https://w.workers.dev/?u=file:///C:/secrets') === null);
check('accepts http target', parseTarget('http://w/?u=' + encodeURIComponent('http://origin.test:19000/'))?.href === 'http://origin.test:19000/');

// squeezable
check('text/html squeezable', squeezable('text/html; charset=utf-8') === true);
check('json not squeezable', squeezable('application/json') === false);
check('missing type not squeezable', squeezable(null) === false);

// injectBase
const target = new URL('https://example.edu/library/index.html');
const doc = '<html><head><title>T</title></head><body><p>x</p></body></html>';
const withBase = injectBase(doc, target);
check('base injected after <head>', withBase.startsWith('<html><head><base href="https://example.edu/library/">'));
check('document otherwise intact', withBase.endsWith('<title>T</title></head><body><p>x</p></body></html>'));
check('existing base respected', injectBase('<html><head><base href="/x"></head></html>', target).includes('<base href="/x">'));
check('headless fragment prepended', injectBase('<p>frag</p>', target).startsWith('<base href="https://example.edu/library/">'));

console.log(failures === 0 ? '\nALL WORKER HELPER CHECKS PASS' : `\n${failures} CHECK(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);

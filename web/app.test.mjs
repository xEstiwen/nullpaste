// Runs the browser code in Node: node --test web/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

function loadApp() {
  const ctx = vm.createContext({
    location: { pathname: '/', origin: 'http://localhost' },
    document: { getElementById: () => null, querySelector: () => null },
    crypto, btoa, atob, TextEncoder, TextDecoder,
  });
  vm.runInContext(readFileSync(new URL('./static/app.js', import.meta.url), 'utf8'), ctx);
  return ctx;
}

// 256 KiB is the default NULLPASTE_MAXBYTES; AES-GCM adds 28 bytes.
const MAX_CIPHERTEXT = 256 * 1024 + 28;

test('base64url round-trips a ciphertext of the maximum size', () => {
  const app = loadApp();
  const bytes = new Uint8Array(randomBytes(MAX_CIPHERTEXT));
  const back = app.base64url2buf(app.buf2base64url(bytes));
  assert.deepEqual(Buffer.from(back), Buffer.from(bytes));
});

test('base64url output matches Node for every length around a chunk boundary', () => {
  const app = loadApp();
  for (const n of [0, 1, 2, 3, 0x7fff, 0x8000, 0x8001, 0x10000 + 1]) {
    const bytes = new Uint8Array(randomBytes(n));
    assert.equal(app.buf2base64url(bytes), Buffer.from(bytes).toString('base64url'), `length ${n}`);
  }
});

test('a link-only paste of the maximum size encrypts and decrypts', async () => {
  const app = loadApp();
  const content = 'x'.repeat(256 * 1024);
  const { container, key } = await app.buildContainerLinkOnly(content);
  assert.equal(await app.decryptContainerLinkOnly(container, key), content);
});


// Runs the browser code in Node: node --test web/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

function loadApp(extra = {}) {
  const ctx = vm.createContext({
    location: { pathname: '/', origin: 'http://localhost' },
    document: { getElementById: () => null, querySelector: () => null },
    crypto, btoa, atob, TextEncoder, TextDecoder,
    ...extra,
  });
  vm.runInContext(readFileSync(new URL('./static/app.js', import.meta.url), 'utf8'), ctx);
  return ctx;
}

// Just enough of the index page for handleCreate and handleEncrypt.
function fakeIndexPage() {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) {
      els.set(id, { id, value: '', checked: false, disabled: false, textContent: '', style: { display: 'none' },
        addEventListener() {}, scrollIntoView() {} });
    }
    return els.get(id);
  };
  return { document: { getElementById: el, querySelector: () => null }, el };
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

test('a failed create does not leave the previous share link on screen', async () => {
  const page = fakeIndexPage();
  let fail = false;
  const app = loadApp({
    document: page.document,
    window: { scrollTo() {} },
    fetch: async () => fail
      ? { ok: false, text: async () => 'payload too large' }
      : { ok: true, json: async () => ({ id: 'first', delete_token: 'tok' }) },
  });
  page.el('content').value = 'first paste';
  page.el('ttl').value = '7d';

  await app.handleCreate();
  assert.equal(page.el('result').style.display, 'block');
  assert.match(page.el('share-url').value, /\/p\/first#k=/);

  fail = true;
  page.el('content').value = 'second paste';
  await app.handleCreate();
  assert.equal(page.el('error').style.display, 'block');
  assert.equal(page.el('result').style.display, 'none', 'the first paste\'s link is still shown');
});

test('a failed export does not leave the previous ciphertext on screen', async () => {
  const page = fakeIndexPage();
  const app = loadApp({ document: page.document });
  page.el('content').value = 'first';
  await app.handleEncrypt();
  assert.equal(page.el('result').style.display, 'block');

  page.el('content').value = '   ';
  await app.handleEncrypt();
  assert.equal(page.el('result').style.display, 'none');
});

test('delete sends the token in a header, not in the URL', async () => {
  const page = fakeIndexPage();
  let sent;
  const app = loadApp({
    document: page.document,
    fetch: async (url, init) => { sent = { url, init }; return { ok: true }; },
  });

  await app.deletePaste('abc', 'secret+tok/en');
  assert.equal(sent.url, '/api/paste/abc');
  assert.equal(sent.init.method, 'DELETE');
  assert.equal(sent.init.headers.Authorization, 'Bearer secret+tok/en');
});

test('the duress password never opens the real text', async () => {
  const app = loadApp();
  const container = await app.buildContainerPassword('real secret', '', 'real-pw', 'duress-pw');
  const opened = await app.decryptContainerPassword(container, 'duress-pw');
  assert.equal(opened.isDuress, true);
  assert.notEqual(opened.content, 'real secret');
});

for (const handler of ['handleCreate', 'handleEncrypt']) {
  test(`${handler} refuses a duress password without decoy text`, async () => {
    const page = fakeIndexPage();
    let sent = false;
    const app = loadApp({
      document: page.document,
      window: { scrollTo() {} },
      fetch: async () => { sent = true; return { ok: true, json: async () => ({ id: 'x' }) }; },
    });
    page.el('pw-section').style.display = 'block';
    page.el('content').value = 'real secret';
    page.el('password').value = 'real-pw';
    page.el('enable-duress').checked = true;
    page.el('duress-password').value = 'duress-pw';
    page.el('duress-content').value = '  ';
    page.el('ttl').value = '7d';

    await app[handler]();
    assert.equal(page.el('error').style.display, 'block');
    assert.match(page.el('error').textContent, /decoy/i);
    assert.equal(sent, false);
    assert.equal(page.el('result').style.display, 'none');
  });
}

// README: the default NULLPASTE_MAXBYTES (256 KiB) fits about 190 KiB of text,
// shared between the real and the decoy text when a duress password is set.
test('the default size limit fits 190 KiB of text, as the README says', async () => {
  const app = loadApp();
  const maxBytes = 256 * 1024;
  const text = (n) => 'a'.repeat(n * 1024);

  const linkOnly = await app.buildContainerLinkOnly(text(190));
  assert.ok(linkOnly.container.length <= maxBytes, `link-only: ${linkOnly.container.length} bytes`);

  const duress = await app.buildContainerPassword(text(95), text(95), 'real-pw', 'duress-pw');
  assert.ok(duress.length <= maxBytes, `duress: ${duress.length} bytes`);

  const tooBig = await app.buildContainerLinkOnly(text(193));
  assert.ok(tooBig.container.length > maxBytes, 'the README should not promise more than 192 KiB');
});
